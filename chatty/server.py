"""The relay server.

The relay's only job is to pass sealed envelopes between friends who are
online. It never sees plaintext or session keys; at most it learns *who* talks
to *whom* and *when* (metadata).

Defences built in:

* Login is a challenge-response signature over the relay's own name, so
  nobody can use your username without your private key, and a signature
  made for one relay is useless on another. An optional allowlist restricts
  the relay to known friends' keys.
* Every connection has login and idle timeouts, a message rate limit, and
  the server caps the number of simultaneous connections.
* Each client has an outbound queue with its own writer task, bounded in
  bytes. A client that stops reading is disconnected instead of blocking
  everyone else or filling the relay's memory.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import os
import time
from collections import Counter
from typing import Callable, Mapping

from .crypto import CryptoError, PublicIdentity
from .protocol import (
    Auth,
    Challenge,
    Connection,
    Error,
    Hello,
    Message,
    Ping,
    ProtocolError,
    Routed,
    SERVER_NAME,
    Undeliverable,
    Welcome,
    auth_payload,
)

log = logging.getLogger("chatty.server")


class LoginRefused(Exception):
    """Login failed; the message is safe to show to the client.

    ``log_as`` is what the operator's log says instead, when that differs
    (advice for the person refused would read oddly there).
    """

    def __init__(self, reason: str, *, log_as: str | None = None):
        super().__init__(reason)
        self.log_as = log_as or reason


class TokenBucket:
    """Allows ``rate`` events per second on average, with bursts up to ``burst``."""

    def __init__(self, rate: float, burst: int, clock: Callable[[], float] = time.monotonic):
        self._rate, self._burst, self._clock = rate, burst, clock
        self._tokens = float(burst)
        self._last = clock()

    def allow(self) -> bool:
        now = self._clock()
        self._tokens = min(self._burst, self._tokens + (now - self._last) * self._rate)
        self._last = now
        if self._tokens >= 1:
            self._tokens -= 1
            return True
        return False


_CLOSE = object()  # queue sentinel: flush what is queued, then close
MAX_QUEUE_BYTES = 1024 * 1024  # per client; with 100 connections at most ~100 MiB


class ClientHandle:
    """An authenticated client: an outbound queue drained by one writer task.

    All messages to the client go through ``deliver`` so writes never interleave,
    and a client that cannot keep up is dropped rather than slowing the server.
    The queue is bounded by the encoded size of what it holds, not by a message
    count: frames vary from a few bytes to 64 KiB, so only a byte budget really
    caps the memory each client (and so the whole relay) can pin.
    """

    def __init__(self, username: str, conn: Connection, max_queue_bytes: int = MAX_QUEUE_BYTES):
        self.username = username
        self._conn = conn
        self._queue: asyncio.Queue = asyncio.Queue()  # of (message, size), then _CLOSE
        self._queued_bytes = 0
        self._max_queue_bytes = max_queue_bytes
        self._writer: asyncio.Task | None = None
        self._closer: asyncio.Task | None = None
        self._dropped = False

    def start(self) -> None:
        self._writer = asyncio.create_task(self._write_loop())

    def deliver(self, message: Message) -> bool:
        """Queue a message. Returns False if the client is gone or too slow."""
        if self._dropped:
            return False
        size = len(message.encode())
        if self._queued_bytes + size > self._max_queue_bytes:
            log.warning("dropping %s: not reading its messages", self.username)
            self.close_now()
            return False
        self._queued_bytes += size
        self._queue.put_nowait((message, size))
        return True

    async def stop(self, flush_timeout: float = 1.0) -> None:
        """Send whatever is queued (bounded by a timeout), then close."""
        if self._writer and not self._writer.done() and not self._dropped:
            self._dropped = True
            self._queue.put_nowait(_CLOSE)
            try:
                await asyncio.wait_for(asyncio.shield(self._writer), flush_timeout)
            except asyncio.TimeoutError:
                pass
        self.close_now()
        if self._closer:
            await self._closer

    def close_now(self) -> None:
        """Close immediately, discarding anything still queued."""
        self._dropped = True
        if self._writer and self._writer is not asyncio.current_task():
            self._writer.cancel()
        if self._closer is None:
            self._closer = asyncio.create_task(self._conn.close())

    async def _write_loop(self) -> None:
        try:
            while (item := await self._queue.get()) is not _CLOSE:
                message, size = item
                self._queued_bytes -= size
                await self._conn.send(message)
        except (ProtocolError, ConnectionError, OSError):
            # A dead writer must not leave the client looking reachable, or
            # later messages would vanish without senders being told.
            self.close_now()


class RelayServer:
    def __init__(
        self,
        *,
        name: str,
        members: Mapping[str, PublicIdentity] | None = None,  # None: anyone; may change live
        on_refused: Callable[[str, PublicIdentity], None] | None = None,
        max_connections: int = 100,
        max_per_ip: int = 10,
        max_users: int = 1000,
        login_timeout: float = 10.0,
        idle_timeout: float = 600.0,
        rate: float = 10.0,
        burst: int = 30,
        max_queue_bytes: int = MAX_QUEUE_BYTES,
    ):
        try:
            SERVER_NAME.validate("name", name)
        except ProtocolError as exc:
            raise ValueError(f"invalid relay name {name!r}: use its lowercase hostname or IP") from exc
        self.name = name  # the address clients dial; they sign logins for it
        self._members = members
        # Told who was turned away for not being a member, with the key they
        # proved they hold: the operator can let them in (after comparing
        # safety numbers) without asking for their invite code.
        self._on_refused = on_refused
        self._max_connections = max_connections
        self._max_per_ip = max_per_ip
        self._max_users = max_users
        self._login_timeout = login_timeout
        self._idle_timeout = idle_timeout
        self._rate, self._burst = rate, burst
        self._max_queue_bytes = max_queue_bytes

        self._known: dict[str, PublicIdentity] = {}  # username -> key (no allowlist)
        self._online: dict[str, ClientHandle] = {}
        self._connections: set[Connection] = set()
        self._per_ip: Counter[str] = Counter()
        self._server: asyncio.Server | None = None

    @property
    def port(self) -> int:
        return self._server.sockets[0].getsockname()[1]

    async def start(self, host: str, port: int, ssl=None) -> None:
        self._server = await asyncio.start_server(self._handle, host, port, ssl=ssl)
        log.info("relay listening on %s:%d", host, self.port)

    async def serve_forever(self) -> None:
        await self._server.serve_forever()

    async def stop(self) -> None:
        self._server.close()
        for handle in list(self._online.values()):
            await handle.stop(flush_timeout=0)
        for conn in list(self._connections):
            await conn.close()
        await self._server.wait_closed()

    # --- per connection ---------------------------------------------------------

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = Connection(reader, writer, read_timeout=self._login_timeout)
        ip = (writer.get_extra_info("peername") or ("?",))[0]
        # Caps stop one host from holding every slot with idle, never-logged-in sockets.
        if len(self._connections) >= self._max_connections or self._per_ip[ip] >= self._max_per_ip:
            log.warning("refusing connection from %s: too many connections", ip)
            await conn.close()
            return
        self._connections.add(conn)
        self._per_ip[ip] += 1
        handle: ClientHandle | None = None
        try:
            username = await self._login(conn)
            handle = self._register(username, conn)
            await self._relay(handle, conn)
        except LoginRefused as exc:
            log.info("login refused: %s", exc.log_as)
            await self._try_send(conn, Error(reason=str(exc)))
        except (ProtocolError, ConnectionError, OSError) as exc:
            log.debug("connection ended: %s", exc)
        finally:
            self._connections.discard(conn)
            self._per_ip[ip] -= 1
            if not self._per_ip[ip]:
                del self._per_ip[ip]
            if handle:
                self._unregister(handle)
                await handle.stop()
            await conn.close()

    async def _login(self, conn: Connection) -> str:
        hello = await conn.receive()
        if not isinstance(hello, Hello):
            raise LoginRefused("expected hello")
        try:
            identity = PublicIdentity(hello.identity)
        except CryptoError as exc:
            raise LoginRefused("invalid identity key") from exc

        nonce = os.urandom(32)
        await conn.send(Challenge(nonce=nonce, server=self.name))
        auth = await conn.receive()
        if not isinstance(auth, Auth):
            raise LoginRefused("expected auth")
        try:
            identity.verify(auth.signature, auth_payload(nonce, hello.username, self.name))
        except CryptoError as exc:
            raise LoginRefused("authentication failed") from exc

        self._check_membership(hello.username, identity)
        return hello.username

    def _check_membership(self, username: str, identity: PublicIdentity) -> None:
        if self._members is not None:
            if self._members.get(username) != identity:
                if self._on_refused is not None:
                    self._on_refused(username, identity)
                raise LoginRefused("not a member of this relay: ask the relay's host to add you",
                                   log_as=f"{username} is not a member of this relay")
            return
        known = self._known.get(username)
        if known is None:
            if len(self._known) >= self._max_users:
                raise LoginRefused("relay is full")
            self._known[username] = identity
        elif known != identity:
            raise LoginRefused("username is taken by another key")

    def _register(self, username: str, conn: Connection) -> ClientHandle:
        old = self._online.get(username)
        if old:  # same user reconnecting: the newest connection wins
            log.info("%s reconnected; closing the old connection", username)
            old.close_now()
        handle = ClientHandle(username, conn, self._max_queue_bytes)
        handle.start()
        self._online[username] = handle
        handle.deliver(Welcome())
        log.info("%s is online", username)
        return handle

    def _unregister(self, handle: ClientHandle) -> None:
        if self._online.get(handle.username) is handle:
            del self._online[handle.username]
            log.info("%s is offline", handle.username)

    async def _relay(self, handle: ClientHandle, conn: Connection) -> None:
        conn.read_timeout = self._idle_timeout
        bucket = TokenBucket(self._rate, self._burst)
        while True:
            message = await conn.receive()
            if not isinstance(message, (Routed, Ping)):
                raise ProtocolError("only routed messages and pings are allowed after login")
            if not bucket.allow():
                handle.deliver(Error(reason="rate limit exceeded"))
                return
            if isinstance(message, Routed):
                self._route(handle, message)

    def _route(self, sender: ClientHandle, message: Routed) -> None:
        if message.peer == sender.username:
            sender.deliver(Error(reason="you cannot message yourself"))
            return
        target = self._online.get(message.peer)
        # The server stamps the authenticated sender, so it cannot be forged.
        if target is None or not target.deliver(dataclasses.replace(message, peer=sender.username)):
            sender.deliver(Undeliverable(peer=message.peer))
            return
        log.debug("%s -> %s: %s", sender.username, message.peer, message.TYPE)

    @staticmethod
    async def _try_send(conn: Connection, message: Message) -> None:
        try:
            await conn.send(message)
        except (ProtocolError, ConnectionError, OSError):
            pass
