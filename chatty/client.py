"""The Chatty client: logs in to a relay and runs end-to-end encrypted sessions.

Sessions are set up on demand. The first message to a friend starts a signed
handshake; messages written meanwhile wait in a small outbox and are sent, in
order, once the session exists. Every state change together with the message
it sends happens under one lock, so a handshake and a chat message can never
overtake each other.

A session in use is replaced by a fresh handshake every so many messages or
minutes, so keys stolen from memory stop working (post-compromise security).
A handshake left unanswered is reported, and the next message retries it.

``contacts`` may change while the client runs (the CLI passes a live view of
the key store). Everything kept for a peer is tied to the key it was made
with, and is thrown away as soon as that key is removed or replaced.

Delivery accounting: a counter gap proves that messages in the middle were
withheld, but nothing reveals a withheld *last* message. So every message
acknowledges what arrived from the peer, a peer that got a chat message and
has nothing to say answers with an "ack" after a short delay, and the user
is told when a sent message stays unconfirmed (and the session is re-keyed,
so confirmations work again after a gap). When a session is replaced, its
first message says how many were sent in the previous one, so messages
withheld just before a (forced) re-key are noticed too.

Files travel as parts in ordinary encrypted messages, accounted for like
chat messages. They are sent at a steady pace, well under the relay's rate
limit, taking the lock for one part at a time so the chat goes on meanwhile.

With a ``Backlog``, everything you send is saved on disk first and stays
there until the friend's Chatty confirms it (see ``backlog``). It is sent
whenever a session with that friend starts: at once if they are online,
else when they (or the relay) are back. A friend who is offline is asked
again every ``retry_interval``, and ``stay_connected`` logs in again
whenever the connection to the relay is lost. A message sent again, because
its confirmation never came, carries the same id and is shown only once.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import errno
import hmac
import socket
import time
from abc import ABC, abstractmethod
from collections import OrderedDict, deque
from pathlib import Path
from typing import Awaitable, Callable, Iterable, Mapping

from . import tls
from .backlog import Backlog, BacklogError, Item
from .chats import ChatBody, Conversation, pad, unpad
from .crypto import CryptoError, Handshake, HandshakeOffer, Identity, PublicIdentity, Session
from .files import FileError, FileInbox, FilePart, OutgoingFile, file_saved
from .protocol import (
    Auth,
    Challenge,
    Cipher,
    Connection,
    ConnectionClosed,
    Error,
    Hello,
    Message,
    Offer,
    Ping,
    ProtocolError,
    Undeliverable,
    Welcome,
    auth_payload,
)

_MESSAGE_DOMAIN = b"chatty/message/v1"


class ClientError(Exception):
    """A request the client cannot carry out (unknown contact, not connected, ...)."""


class LoginError(ClientError):
    """The relay refused the login or did not follow the protocol.

    ``transient``: the relay could not be reached at all, which may pass
    (it is not running, or the network is down): worth trying again.
    """

    def __init__(self, message: str, *, transient: bool = False):
        super().__init__(message)
        self.transient = transient


class PinMismatch(LoginError):
    """The relay's certificate is not the pinned one: nothing was sent to it."""


_UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, getattr(errno, "EHOSTDOWN", -1)}


def _unreachable(exc: OSError) -> bool:
    """Whether ``exc`` means only that nothing answers now: the relay is not
    running, its computer is off, or the network is down. Anything else (a
    reset connection, a TLS failure) is not going to pass by itself."""
    return isinstance(exc, (ConnectionRefusedError, socket.gaierror)) or exc.errno in _UNREACHABLE


class ClientListener(ABC):
    """Receives what the client wants to show to the user."""

    @abstractmethod
    def on_message(self, sender: str, text: str, group: str | None) -> None:
        """A verified, decrypted message from a contact."""

    @abstractmethod
    def on_notice(self, text: str) -> None:
        """Status information or a security warning."""

    def on_file(self, sender: str, name: str, size: int, path: Path, group: str | None) -> None:
        """A contact's file was received whole, checked and saved at ``path``."""
        self.on_notice(f"{sender} {file_saved(name, size, path)}")


class _Link:
    """A session with one peer, and what is known about delivery on it.

    After a re-key the replaced session is kept for *receiving only*: the
    peer may have sent messages in it before it switched. It is dropped at
    the first message in the new session (the relay keeps each sender's
    messages in order, so none can follow) or after a grace period.
    """

    CARRIED = -1  # the counter of an unconfirmed text carried over from the replaced session

    # ``unconfirmed`` holds (counter, time sent, saved item or None) of our texts:
    # the id of the backlog item a message completes, if it completes one.

    def __init__(self, session: Session, replaced: _Link | None = None, grace: float = 0.0):
        self.session = session
        self.started = time.monotonic()
        self.received = 0  # messages received from counter 0 on, with none missing
        self.unconfirmed: deque[tuple[int, float, bytes | None]] = deque()
        self.ack_due = False  # we owe the peer a message that carries ``acked``
        self.ack_timer: asyncio.TimerHandle | None = None
        self.confirm_timer: asyncio.TimerHandle | None = None
        self.prev_sent: int | None = None  # announced in our first message
        self.prev_received: int | None = None  # compared with the peer's announcement
        self.peer_continued = False  # the peer's first message here announced its prev_sent
        self.previous: Session | None = None  # the replaced session, receive-only
        self.previous_until = 0.0
        self.stranded = 0  # unconfirmed texts of the replaced session nothing can confirm now
        if replaced:
            self.previous, self.previous_until = replaced.session, self.started + grace
            self.prev_sent = replaced.session.next_send_counter
            # Our first message here announces prev_sent. Once the peer acks it,
            # the peer has either received these or been told they are missing,
            # provided the peer still had the replaced session to compare with.
            # That covers texts carried into the replaced session only if the
            # peer showed it had the session before too; the others are stranded.
            carried = [
                (sent, ref) for counter, sent, ref in replaced.unconfirmed
                if counter != self.CARRIED or replaced.peer_continued
            ]
            self.unconfirmed.extend((self.CARRIED, sent, ref) for sent, ref in carried)
            self.stranded = len(replaced.unconfirmed) - len(carried)

    @property
    def acked(self) -> int | None:
        return self.received - 1 if self.received else None

    def decrypt(self, counter: int, ciphertext: bytes, ad: bytes) -> tuple[bool, int, bytes]:
        """Returns (in the current session?, the counter expected there, plaintext).

        Tries the current session first, then the previous one. Authenticated
        encryption means only the right one can succeed.
        """
        expected = self.session.next_receive_counter
        try:
            plaintext = self.session.decrypt(counter, ciphertext, ad)
        except CryptoError:
            if self.previous is None or time.monotonic() >= self.previous_until:
                self.retire_previous()
                raise
            expected = self.previous.next_receive_counter
            return False, expected, self.previous.decrypt(counter, ciphertext, ad)
        self.retire_previous()  # the peer has switched
        if counter == self.received:
            self.received += 1
        return True, expected, plaintext

    def retire_previous(self) -> None:
        if self.previous is not None:
            # Counts messages reported missing too, so nothing is reported twice.
            self.prev_received = self.previous.next_receive_counter
            self.previous = None

    def stop(self) -> None:
        for timer in (self.ack_timer, self.confirm_timer):
            if timer:
                timer.cancel()
        self.ack_timer = self.confirm_timer = None


class ChattyClient:
    MAX_OUTBOX = 100  # messages waiting for a handshake, per peer (without a backlog)
    REMEMBERED = 1000  # ids of the latest texts from each peer, so none is shown twice
    CLOSE_TIMEOUT = 1.0  # for sending owed acks when closing
    CONFIRM_ON_CLOSE = 4.0  # to wait for what was just sent to be confirmed, when closing
    FILE_RATE = 6.0  # file parts sent per second (one per recipient); relays allow 10, in bursts of 30

    def __init__(
        self,
        username: str,
        identity: Identity,
        contacts: Mapping[str, PublicIdentity],
        listener: ClientListener,
        *,
        ping_interval: float = 60.0,
        ack_delay: float = 2.0,
        confirm_timeout: float = 60.0,
        rekey_after_messages: int = 100,
        rekey_after_seconds: float = 600.0,
        old_session_grace: float = 30.0,
        inbox: FileInbox | None = None,
        backlog: Backlog | None = None,
        retry_interval: float = 30.0,
    ):
        self.username = username
        self._identity = identity
        self._contacts = contacts
        self._listener = listener
        self._ping_interval = ping_interval
        self._ack_delay = ack_delay  # wait this long for a reply to carry the ack
        self._confirm_timeout = confirm_timeout
        # A new handshake mixes in fresh randomness, so stolen session keys stop working.
        self._rekey_after_messages = rekey_after_messages
        self._rekey_after_seconds = rekey_after_seconds
        self._old_session_grace = old_session_grace
        self._inbox = inbox  # saves the files contacts send; None: files are ignored
        self._backlog = backlog  # None: what cannot be sent at once waits in memory only
        self._retry_interval = retry_interval  # asks offline friends again this often

        self._conn: Connection | None = None
        self._closing = False
        self._closed = asyncio.Event()
        self._reconnecting = False  # stay_connected() runs: a lost connection is not the end
        self._receiving = False  # connected, and handling what arrives
        self._lock = asyncio.Lock()
        self._links: dict[str, _Link] = {}
        self._pending: dict[str, Handshake] = {}
        self._outbox: dict[str, list[ChatBody]] = {}
        self._keys: dict[str, PublicIdentity] = {}  # the key each peer's state above belongs to
        self._tasks: set[asyncio.Task] = set()  # idle acks being sent
        self._next_file_part = 0.0  # event loop time: files sent at once share one pace
        self._couriers: dict[tuple[str, bytes], asyncio.Task] = {}  # saved files being sent, by (peer, id)
        self._sent_files: set[tuple[str, bytes]] = set()  # sent whole, their receipt not here yet
        self._quiet: set[Handshake] = set()  # asking an offline friend again: no news is expected
        self._offline: set[str] = set()  # peers the relay said are offline, and the user was told
        self._seen: dict[str, OrderedDict[bytes, None]] = {}  # ids of texts shown, per peer
        self._handlers = {
            Offer: self._on_offer,
            Cipher: self._on_cipher,
            Undeliverable: self._on_undeliverable,
            Error: self._on_error,
        }

    # --- connection -------------------------------------------------------------

    async def connect(self, host: str, port: int, *, ssl=None, pin: bytes | None = None,
                      timeout: float = 10.0) -> None:
        """Log in. With ``pin`` (a certificate fingerprint) the relay must speak
        TLS with exactly that certificate, checked before anything is sent."""
        if pin is not None and ssl is None:
            ssl = tls.pinned_context()
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ssl), timeout)
        except asyncio.TimeoutError as exc:  # before OSError: it is one (and has no message)
            raise LoginError(f"cannot reach {host}:{port}: no answer within {timeout:g} seconds",
                             transient=True) from exc
        except OSError as exc:  # some (a reset connection) have no message either
            raise LoginError(f"cannot reach {host}:{port}: {str(exc) or 'the connection was cut off'}",
                             transient=_unreachable(exc)) from exc
        conn = Connection(reader, writer, read_timeout=timeout)
        try:
            if pin is not None:
                presented = tls.peer_fingerprint(writer.get_extra_info("ssl_object"))
                if not hmac.compare_digest(presented, pin):
                    raise PinMismatch(
                        f"the relay at {host}:{port} did not show the certificate you pinned "
                        f"(it may be an impostor, or its certificate was replaced); refusing to connect"
                    )
            await conn.send(Hello(username=self.username, identity=self._identity.public.raw))
            challenge = self._expect(await conn.receive(), Challenge)
            # Sign only for the relay we dialed: otherwise that relay could pass
            # us another relay's challenge and log in there as us.
            if challenge.server != host.lower():
                raise LoginError(f"the relay at {host} calls itself {challenge.server!r}; refusing to log in")
            signature = self._identity.sign(auth_payload(challenge.nonce, self.username, challenge.server))
            await conn.send(Auth(signature=signature))
            self._expect(await conn.receive(), Welcome)
        except LoginError:
            await conn.close()
            raise
        except (ProtocolError, OSError) as exc:
            await conn.close()
            raise LoginError(f"login failed: {exc}") from exc
        conn.read_timeout = None
        self._conn = conn

    @staticmethod
    def _expect(message: Message, kind: type[Message]) -> Message:
        if isinstance(message, Error):
            raise LoginError(f"server refused login: {message.reason}")
        if not isinstance(message, kind):
            raise LoginError("server did not follow the protocol")
        return message

    async def run(self) -> None:
        """Handle incoming messages until the connection ends."""
        if self._conn is None:
            raise ClientError("not connected")
        try:
            await self._receive()
        finally:
            await self.close()

    async def stay_connected(self, host: str, port: int, *, ssl=None, pin: bytes | None = None,
                             timeout: float = 10.0, first_retry: float = 2.0, max_retry: float = 60.0) -> None:
        """Handle incoming messages, and log in again whenever the connection
        is lost or the relay cannot be reached, waiting longer each time (up
        to ``max_retry`` seconds). Returns when closed, or when the relay
        refuses us (a wrong certificate, say): trying again would not help.
        """
        self._reconnecting = True
        delay, lost = first_retry, False
        while not self._closing:
            if self._conn is None:
                try:
                    await self.connect(host, port, ssl=ssl, pin=pin, timeout=timeout)
                    if self._closing:  # closed while logging in
                        await self._conn.close()
                        return
                except LoginError as exc:
                    if not exc.transient:
                        self._listener.on_notice(f"stopped connecting to the relay: {exc}")
                        return
                    with contextlib.suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(self._closed.wait(), delay)
                    delay = min(2 * delay, max_retry)
                    continue
                delay = first_retry
                if lost:
                    self._listener.on_notice(f"connected again to {host}:{port}")
            await self._receive()
            if self._closing:
                return
            lost = True
            async with self._lock:
                await self._disconnected()

    async def _receive(self) -> None:
        """Handle incoming messages until this connection ends."""
        conn = self._conn
        helpers = [asyncio.create_task(self._ping_loop())]
        if self._backlog is not None:
            helpers.append(asyncio.create_task(self._retry_loop()))
        self._receiving = True
        try:
            while True:
                message = await conn.receive()
                handler = self._handlers.get(type(message))
                if handler:
                    await handler(message)
        except (ProtocolError, OSError) as exc:
            if not self._closing:  # not an error if we hung up ourselves
                reason = "" if isinstance(exc, ConnectionClosed) else f" ({exc})"
                notice = f"disconnected from the server{reason}"
                if self._reconnecting:
                    notice += ("; connecting again as soon as it is back"
                               + (". What you send meanwhile is saved and sent then" if self._backlog else ""))
                self._listener.on_notice(notice)
        finally:
            self._receiving = False
            for helper in helpers:
                helper.cancel()

    async def _disconnected(self) -> None:
        """Forget everything that belonged to the lost connection. Callers hold the lock.

        Sessions end with it: after logging in again, each starts afresh
        (and what is saved in the backlog is sent again, if unconfirmed).
        """
        if self._conn:
            await self._conn.close()
        self._conn = None
        for link in self._links.values():
            link.stop()
        self._links.clear()
        self._pending.clear()
        self._quiet.clear()
        self._offline.clear()
        self._stop_couriers()
        lost = sum(len(outbox) for outbox in self._outbox.values())
        self._outbox.clear()
        if lost:
            self._listener.on_notice(f"{lost} queued message(s) were not sent: the connection was lost")
        if self._inbox:
            self._inbox.discard("the connection to the relay was lost")

    async def close(self) -> None:
        if not self._closing:
            if self._backlog is not None and self._receiving:
                # Else what was just sent is sent again next time: in vain, if it arrived.
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self._all_confirmed(), self.CONFIRM_ON_CLOSE)
            self._closing = True
            self._closed.set()
            # Confirm what arrived, or the peers' last messages would look withheld.
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._send_owed_acks(), self.CLOSE_TIMEOUT)
        for link in self._links.values():
            link.stop()
        if self._inbox:
            self._inbox.discard("the chat ended")
        self._stop_couriers()
        for task in self._tasks:
            task.cancel()
        if self._conn:
            await self._conn.close()

    async def _all_confirmed(self) -> None:
        """Wait until the peers confirmed every saved message and file sent to them."""
        def waiting() -> bool:
            return bool(self._sent_files or self._couriers) or any(
                ref for link in self._links.values() for _, _, ref in link.unconfirmed)

        while waiting() and self._receiving:
            await asyncio.sleep(0.05)

    async def _send_owed_acks(self) -> None:
        async with self._lock:
            for peer, link in list(self._links.items()):
                await self._send_ack(peer, link)

    async def _ping_loop(self) -> None:
        with contextlib.suppress(ProtocolError, OSError):
            while True:
                await asyncio.sleep(self._ping_interval)
                async with self._lock:
                    await self._write(Ping())

    async def _write(self, message: Message) -> None:
        """Send one message. Callers must hold ``self._lock``."""
        if self._conn is None:
            raise ClientError("not connected")
        await self._conn.send(message)

    # --- sending ----------------------------------------------------------------

    async def send(self, conversation: Conversation, text: str) -> None:
        try:
            body = ChatBody(text=text, group=conversation.group)
        except ProtocolError as exc:
            raise ClientError(f"cannot send this text: {exc}") from exc
        async with self._lock:
            if self._backlog is None:
                await self._send_to(conversation.recipients(), body)
                return
            recipients = self._verified(conversation.recipients())
            try:
                item = self._backlog.add_text(recipients, conversation.group, text)
            except BacklogError as exc:
                raise ClientError(f"not saved, so not sent: {exc}") from exc
            await self._send_saved(item)

    async def send_saved_file(self, conversation: Conversation, outgoing: OutgoingFile) -> None:
        """Save a copy of a file in the backlog, and send it from there in the background.

        Progress and the end of each transfer are told to the listener.
        """
        if self._backlog is None:
            raise ClientError("files are sent from a backlog, and there is none")
        async with self._lock:
            recipients = self._verified(conversation.recipients())
            try:
                item = self._backlog.add_file(recipients, conversation.group, outgoing)
            except (BacklogError, FileError) as exc:
                raise ClientError(f"not saved, so not sent: {exc}") from exc
            await self._send_saved(item)

    async def _send_saved(self, item: Item) -> None:
        """Send a newly saved item to everyone it is for, where that can be done now,
        and say where it has to wait. Callers hold the lock."""
        if self._conn is None:
            self._listener.on_notice("not connected to the relay: saved, and sent when it is back")
        for peer in item.to:
            await self._dispatch(peer, item)
        offline = [peer for peer in item.to if peer in self._offline]
        if offline and self._conn is not None:
            self._listener.on_notice(f"{', '.join(offline)} not online: saved, and sent when you are both online")

    async def _dispatch(self, peer: str, item: Item) -> None:
        """Send a saved item to ``peer`` if there is a session, else ask for one. Callers hold the lock.

        A lost connection is not an error here: the item stays saved.
        """
        with contextlib.suppress(ProtocolError, OSError, ClientError):
            link = self._links.get(peer)
            if link is None:
                if self._conn is not None and peer not in self._pending:
                    await self._start_handshake(peer)
            elif item.file is not None:
                self._start_courier(peer, item)
            else:
                body = ChatBody(text=item.text, group=item.group, id=item.id)
                await self._transmit(peer, link, body, ref=item.id)

    def _verified(self, recipients: list[str]) -> dict[str, PublicIdentity]:
        """The keys of ``recipients``, if all are verified contacts. Callers hold the lock."""
        keys = {r: self._current_key(r) for r in recipients}
        unknown = [r for r, key in keys.items() if key is None]
        if unknown:
            raise ClientError(f"not verified contacts: {', '.join(unknown)}")
        return keys

    def _saved_for(self, peer: str) -> list[Item]:
        """What the backlog holds for ``peer``, in order. What was written for
        a key that is no longer theirs is given up, and the user told. Callers hold the lock."""
        key = self._current_key(peer)
        items = self._backlog.pending(peer)
        stale = [item for item in items if item.to[peer] != key]
        if stale:
            with contextlib.suppress(BacklogError):
                self._backlog.drop(peer, stale)
            self._listener.on_notice(
                f"{len(stale)} saved message(s) to {peer} were not sent: "
                f"their key was removed or changed in your contacts"
            )
        return [item for item in items if item.to[peer] == key]

    async def send_file(self, conversation: Conversation, parts: Iterable[FilePart],
                        progress: Callable[[FilePart], None] | None = None) -> None:
        """Send the parts of a file (see ``files.OutgoingFile``), in order.

        Paced so that, with chat messages, acks and other files being sent,
        the relay's rate limit is never reached. Stops with ClientError when
        a recipient cannot be reached any more (offline, not answering, no
        longer a contact).
        """
        recipients = conversation.recipients()
        for part in parts:
            body = ChatBody(kind="file", file=part, group=conversation.group)
            await self._file_part_turn(len(recipients))
            async with self._lock:
                gone = [r for r in recipients if part.index and r not in self._links and r not in self._pending]
                if gone:  # the relay said they went offline, or they never answered
                    raise ClientError(f"{', '.join(gone)} cannot be reached any more")
                await self._send_to(recipients, body)
            if progress:
                progress(part)

    async def _file_part_turn(self, messages: int) -> None:
        """Wait for the turn to send ``messages`` file parts, taking it: all files share the pace."""
        now = asyncio.get_running_loop().time()
        turn = max(now, self._next_file_part)
        self._next_file_part = turn + messages / self.FILE_RATE
        await asyncio.sleep(turn - now)

    async def _send_to(self, recipients: list[str], body: ChatBody) -> None:
        """Send ``body`` to each recipient, if all are verified contacts. Callers hold the lock."""
        self._verified(recipients)
        if self._conn is None:
            raise ClientError("not connected")
        for peer in recipients:
            await self._send_body(peer, body)

    async def _send_body(self, peer: str, body: ChatBody) -> None:
        link = self._links.get(peer)
        if link:
            await self._transmit(peer, link, body)
            return
        outbox = self._outbox.setdefault(peer, [])
        if len(outbox) >= self.MAX_OUTBOX:
            raise ClientError(f"too many unsent messages for {peer}")
        outbox.append(body)
        if peer not in self._pending:
            await self._start_handshake(peer)

    async def _transmit(self, peer: str, link: _Link, body: ChatBody, ref: bytes | None = None) -> None:
        """Encrypt and send ``body`` with the accounting it carries. Callers hold the lock.

        ``ref``: the saved item that is delivered once this message is confirmed.
        """
        first = link.session.next_send_counter == 0
        body = dataclasses.replace(body, acked=link.acked, prev_sent=link.prev_sent if first else None)
        counter, ciphertext = link.session.encrypt(
            pad(body.encode()), self._associated_data(self.username, peer)
        )
        link.ack_due = False  # this message carries the ack
        if body.kind != "ack":
            link.unconfirmed.append((counter, time.monotonic(), ref))
            self._watch_confirmations(peer, link)
        await self._write(Cipher(peer=peer, counter=counter, ciphertext=ciphertext))
        if not self._closing and peer not in self._pending and (
            link.session.next_send_counter >= self._rekey_after_messages
            or time.monotonic() - link.started >= self._rekey_after_seconds
        ):
            await self._start_handshake(peer)  # keep sending on this session until it completes

    async def _install(self, peer: str, session: Session, *, peer_answered: bool) -> None:
        """Start using a new session, and send what waited for it. Callers hold the lock.

        A peer that answered our offer switched before answering, so nothing it
        sends can follow in the replaced session: accepting that session any
        longer would only help someone holding its (stolen) keys.
        """
        replaced = self._links.get(peer)
        if replaced:
            replaced.stop()
        grace = 0.0 if peer_answered else self._old_session_grace
        link = self._links[peer] = _Link(session, replaced, grace)
        if link.stranded:
            self._report_unconfirmed(peer, link.stranded, f"the session was renewed before {peer} could confirm them")
        if link.unconfirmed:  # announce prev_sent soon, even with nothing to say
            self._owe_ack(peer, link)
            self._watch_confirmations(peer, link)
        for body in self._outbox.pop(peer, []):
            await self._transmit(peer, link, body)
        if self._backlog is not None:
            self._offline.discard(peer)
            await self._send_waiting(peer, link)

    async def _send_waiting(self, peer: str, link: _Link) -> None:
        """Send what is saved for ``peer`` and not on its way already: all of
        it in a new session, and what the replaced one lost track of (texts
        not confirmed in time). Callers hold the lock."""
        on_its_way = {ref for _, _, ref in link.unconfirmed if ref}
        for item in self._saved_for(peer):
            if item.file is None and item.id in on_its_way:
                continue
            if item.file is not None and ((peer, item.id) in self._couriers or (peer, item.id) in self._sent_files):
                continue  # being sent, or sent and its receipt on the way
            await self._dispatch(peer, item)

    async def _send_again(self, peer: str, link: _Link) -> None:
        """The peer started over (restarted, say): send it every saved file
        again from the start, and the texts it could not confirm."""
        async with self._lock:
            if self._links.get(peer) is link:
                self._stop_couriers(peer)
                await self._send_waiting(peer, link)

    async def _start_handshake(self, peer: str, *, quiet: bool = False) -> None:
        """``quiet``: asking again for what waits in the backlog; no answer is no news."""
        handshake = Handshake(self._identity, self._keys[peer])
        self._pending[peer] = handshake
        if quiet:
            self._quiet.add(handshake)
        asyncio.get_running_loop().call_later(
            self._confirm_timeout, self._handshake_overdue, peer, handshake
        )
        await self._write(self._offer_message(peer, handshake.offer()))

    def _current_key(self, peer: str) -> PublicIdentity | None:
        """The peer's verified key right now, or None if they are no longer a contact.

        A session, pending handshake or outbox made for a different key is
        discarded first, so a removed or re-keyed contact never keeps working
        through old state. Callers must hold ``self._lock``.
        """
        key = self._contacts.get(peer)
        if self._keys.get(peer) != key:
            lost = self._forget(peer, "their key was removed or changed in your contacts")
            if lost:  # the user thinks these went out
                self._listener.on_notice(
                    f"{lost} queued message(s) to {peer} were not sent: "
                    f"their key was removed or changed in your contacts"
                )
            if key is not None:
                self._keys[peer] = key
        return key

    def _forget(self, peer: str, reason: str) -> int:
        """Drop all state for ``peer``; returns how many queued messages were lost."""
        link = self._links.pop(peer, None)
        if link:
            link.stop()
        if self._inbox:
            self._inbox.discard(reason, sender=peer)
        self._stop_couriers(peer)  # started over, from the first part, in the next session
        self._quiet.discard(self._pending.pop(peer, None))
        self._keys.pop(peer, None)
        return len(self._outbox.pop(peer, []))

    @staticmethod
    def _offer_message(peer: str, offer: HandshakeOffer) -> Offer:
        return Offer(peer=peer, ephemeral=offer.ephemeral, signature=offer.signature, reply=offer.reply)

    @staticmethod
    def _associated_data(sender: str, recipient: str) -> bytes:
        # Binds each ciphertext to its sender and recipient, so the relay
        # cannot redirect a message to someone else unnoticed.
        return b"\x00".join([_MESSAGE_DOMAIN, sender.encode(), recipient.encode()])

    # --- receiving --------------------------------------------------------------

    async def _on_offer(self, message: Offer) -> None:
        peer = message.peer
        async with self._lock:
            key = self._current_key(peer)
            if key is None:
                self._listener.on_notice(f"ignored a connection attempt from unknown user {peer!r}")
                return
            handshake = self._pending.get(peer)
            answering = handshake is None
            if answering:
                if message.reply:
                    return  # a reply to a handshake we no longer have: stale or replayed
                handshake = Handshake(self._identity, key, reply=True)
            try:
                session = handshake.complete(
                    HandshakeOffer(message.ephemeral, message.signature, message.reply)
                )
            except CryptoError:
                self._listener.on_notice(
                    f"WARNING: invalid handshake from {peer!r}. Someone may be impersonating "
                    f"them. Nothing was sent. Verify their safety number in person."
                )
                return
            self._quiet.discard(self._pending.pop(peer, None))
            if answering:  # answer only offers that verified
                await self._write(self._offer_message(peer, handshake.offer()))
            await self._install(peer, session, peer_answered=message.reply)

    async def _on_cipher(self, message: Cipher) -> None:
        peer = message.peer
        async with self._lock:
            if self._current_key(peer) is None:
                self._listener.on_notice(f"ignored a message from unknown user {peer!r}")
                return
            link = self._links.get(peer)
            try:
                if link is None:
                    raise CryptoError("no session")
                current, expected, plaintext = link.decrypt(
                    message.counter, message.ciphertext, self._associated_data(peer, self.username)
                )
            except CryptoError:
                # A forced re-key restarts the counters, which would hide a gap
                # from the check below, so say here that messages may be gone.
                self._listener.on_notice(
                    f"WARNING: could not decrypt a message from {peer}; earlier messages "
                    f"may have been lost or withheld. Re-establishing a secure session."
                )
                if peer not in self._pending:
                    await self._start_handshake(peer)
                return
            try:
                body = ChatBody.decode(unpad(plaintext))
            except ProtocolError:
                self._listener.on_notice(f"{peer} sent a malformed message")
                return
            # Only authentic messages get here, so a jump in the counter really
            # means messages in between were lost or withheld by the relay.
            missing = message.counter - expected
            if missing:
                self._listener.on_notice(
                    f"WARNING: {missing} message(s) from {peer} are missing; "
                    f"they were lost or withheld by the relay"
                )
            if current:  # the accounting of a replaced session was taken over at the switch
                self._account(peer, link, body, first=message.counter == 0)
        if body.kind == "text":
            if body.id is not None and self._seen_before(peer, body.id):
                return  # sent again: its confirmation did not reach the peer
            self._listener.on_message(peer, body.text, body.group)
        elif body.kind == "file" and self._inbox:
            if self._inbox.receive(peer, body.file, body.group):
                self._spawn(self._send_receipt, peer, body.file.transfer)
        elif body.kind == "got" and self._backlog is not None:
            self._sent_files.discard((peer, body.id))
            self._delivered(peer, body.id)

    def _seen_before(self, peer: str, text_id: bytes) -> bool:
        seen = self._seen.setdefault(peer, OrderedDict())
        if text_id in seen:
            return True
        seen[text_id] = None
        if len(seen) > self.REMEMBERED:
            seen.popitem(last=False)
        return False

    def _account(self, peer: str, link: _Link, body: ChatBody, *, first: bool) -> None:
        """Check the delivery accounting of an authentic message. Callers hold the lock."""
        if first:  # it tells whether the peer still has the replaced session
            link.peer_continued = body.prev_sent is not None
            carried = sum(1 for counter, _, _ in link.unconfirmed if counter == _Link.CARRIED)
            if carried and not link.peer_continued:
                # E.g. the peer restarted: it cannot tell whether these arrived.
                for _ in range(carried):
                    link.unconfirmed.popleft()
                self._watch_confirmations(peer, link)
                if self._backlog is None:  # else they are saved, and sent again below
                    self._report_unconfirmed(peer, carried, f"{peer} started over without the previous session")
            if link.prev_sent is not None and not link.peer_continued and self._backlog is not None:
                # This session replaced one, but the peer does not have it any more:
                # what it got in it (texts not confirmed yet, parts of files) is lost.
                self._spawn(self._send_again, peer, link)
        if body.prev_sent is not None and link.prev_received is not None:
            lost = body.prev_sent - link.prev_received
            if lost > 0:
                self._listener.on_notice(
                    f"WARNING: {lost} message(s) from {peer} in the previous session were "
                    f"never delivered; they were lost or withheld by the relay"
                )
        if body.acked is not None:
            # Carried texts wait for a peer that could check them (see _Link).
            while link.unconfirmed and link.unconfirmed[0][0] <= body.acked and (
                link.unconfirmed[0][0] != _Link.CARRIED or link.peer_continued
            ):
                _, _, ref = link.unconfirmed.popleft()
                if ref is not None:
                    self._delivered(peer, ref)
            self._watch_confirmations(peer, link)
        # Acks are not acked (no ping-pong), except an announcement that the
        # peer may be waiting on to confirm messages of the previous session.
        if body.kind != "ack" or body.prev_sent:
            self._owe_ack(peer, link)

    async def _send_receipt(self, peer: str, transfer: bytes) -> None:
        """Tell ``peer`` that we are done with its file (saved, or refused): it need not send it again."""
        async with self._lock:
            link = self._links.get(peer)
            if link is not None:  # else it is sent again, and we answer then
                with contextlib.suppress(ProtocolError, OSError, ClientError):
                    await self._transmit(peer, link, ChatBody(kind="got", id=transfer))

    def _delivered(self, peer: str, ref: bytes) -> None:
        """``peer`` confirmed a saved item: it no longer waits for them."""
        try:
            self._backlog.delivered(peer, ref)
        except BacklogError as exc:  # it would be sent again, and shown once
            self._listener.on_notice(f"could not update the backlog: {exc}")

    # --- saved files and messages -----------------------------------------------

    def _stop_couriers(self, peer: str | None = None) -> None:
        """Stop sending the saved files of ``peer`` (default: everyone's); they are sent again later."""
        for key in [key for key in self._couriers if peer in (None, key[0])]:
            self._couriers.pop(key).cancel()
        self._sent_files = {key for key in self._sent_files if peer not in (None, key[0])}

    def _start_courier(self, peer: str, item: Item) -> None:
        key = (peer, item.id)
        if key not in self._couriers:
            courier = self._couriers[key] = asyncio.create_task(self._carry(peer, item))
            courier.add_done_callback(lambda done: self._couriers.pop(key) if self._couriers.get(key) is done else None)

    async def _carry(self, peer: str, item: Item) -> None:
        """Send a saved file to ``peer``, part by part, at the pace all files share.

        Stops when the session with the peer ends: the next one sends the
        file again, from the start (the peer has discarded what it got). The
        file is delivered when the peer's receipt ("got") arrives.
        """
        name, shown = item.file.name, 0
        parts = self._backlog.parts(item)
        try:
            for part in parts:
                await self._file_part_turn(1)
                async with self._lock:
                    link = self._links.get(peer)
                    if link is None:
                        return
                    if peer not in item.to:
                        return  # its receipt came: it has the file (sent again, say)
                    body = ChatBody(kind="file", file=part, group=item.group)
                    await self._transmit(peer, link, body)
                percent = 100 * (part.index + 1) // part.count // 25 * 25
                if shown < percent < 100:
                    shown = percent
                    self._listener.on_notice(f"sending {name} to {peer}: {percent}%")
        except BacklogError as exc:
            with contextlib.suppress(BacklogError):
                self._backlog.drop(peer, [item])
            self._listener.on_notice(f"stopped sending {name} to {peer}: {exc}")
        except (ProtocolError, OSError, ClientError):
            return  # the connection was lost; it stays saved
        else:
            self._sent_files.add((peer, item.id))
            self._listener.on_notice(f"sent {name} to {peer}")
        finally:
            parts.close()

    async def _retry_loop(self) -> None:
        """Ask every friend something waits for, now and every ``retry_interval``."""
        with contextlib.suppress(ProtocolError, OSError, ClientError):
            while True:
                async with self._lock:
                    await self._retry_saved()
                await asyncio.sleep(self._retry_interval)

    async def _retry_saved(self) -> None:
        """Callers hold the lock."""
        for peer in sorted(self._backlog.peers()):
            if peer in self._links or peer in self._pending:
                continue
            if self._current_key(peer) is None:
                with contextlib.suppress(BacklogError):
                    dropped = self._backlog.drop(peer)
                    self._listener.on_notice(
                        f"{dropped} saved message(s) to {peer} were not sent: "
                        f"they are no longer in your contacts"
                    )
                continue
            if self._saved_for(peer):
                await self._start_handshake(peer, quiet=True)

    # --- timers -----------------------------------------------------------------

    def _owe_ack(self, peer: str, link: _Link) -> None:
        """Send an ack after ``ack_delay`` unless another message carries it first."""
        link.ack_due = True
        if link.ack_timer is None:
            link.ack_timer = asyncio.get_running_loop().call_later(
                self._ack_delay, self._ack_timer_fired, peer, link
            )

    def _ack_timer_fired(self, peer: str, link: _Link) -> None:
        link.ack_timer = None
        self._spawn(self._send_idle_ack, peer, link)

    async def _send_idle_ack(self, peer: str, link: _Link) -> None:
        async with self._lock:
            await self._send_ack(peer, link)

    async def _send_ack(self, peer: str, link: _Link) -> None:
        """Send the ack ``link`` owes, if it still does. Callers hold the lock."""
        if link.ack_due and self._links.get(peer) is link:
            with contextlib.suppress(ProtocolError, OSError, ClientError):  # connection lost
                await self._transmit(peer, link, ChatBody(kind="ack"))

    def _spawn(self, work: Callable[..., Awaitable[None]], *args: object) -> None:
        task = asyncio.create_task(work(*args))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _watch_confirmations(self, peer: str, link: _Link) -> None:
        """Wake up when the oldest unconfirmed message runs out of time."""
        if link.confirm_timer:
            link.confirm_timer.cancel()
            link.confirm_timer = None
        if link.unconfirmed:
            delay = link.unconfirmed[0][1] + self._confirm_timeout - time.monotonic()
            link.confirm_timer = asyncio.get_running_loop().call_later(
                delay, self._confirmation_overdue, peer, link
            )

    def _confirmation_overdue(self, peer: str, link: _Link) -> None:
        # Acks are cumulative: if the oldest is not confirmed, none of the later ones are.
        link.confirm_timer = None
        count = len(link.unconfirmed)
        link.unconfirmed.clear()  # tell the user once
        self._report_unconfirmed(peer, count, f"no acknowledgement for {self._confirm_timeout:g} s")
        # An ack only confirms messages with nothing missing before them, so after
        # a gap this session would never confirm anything again: re-key to start afresh.
        self._spawn(self._renew, peer, link)

    def _report_unconfirmed(self, peer: str, count: int, reason: str) -> None:
        self._listener.on_notice(self._unconfirmed(peer, count, reason))

    @staticmethod
    def _unconfirmed(peer: str, count: int, reason: str) -> str:
        return (
            f"{count} message(s) to {peer} not confirmed delivered: {reason}. "
            f"The relay may be withholding them."
        )

    async def _renew(self, peer: str, link: _Link) -> None:
        async with self._lock:
            current = self._current_key(peer) is not None and self._links.get(peer) is link
            if current and peer not in self._pending:
                with contextlib.suppress(ProtocolError, OSError, ClientError):  # connection lost
                    await self._start_handshake(peer)

    def _handshake_overdue(self, peer: str, handshake: Handshake) -> None:
        """The peer has not answered our offer in time: say so, and let the next message retry."""
        if self._closing or self._pending.get(peer) is not handshake:
            self._quiet.discard(handshake)
            return  # completed or abandoned
        del self._pending[peer]
        if handshake in self._quiet:
            self._quiet.discard(handshake)
            return
        if peer in self._links:
            self._listener.on_notice(
                f"WARNING: could not renew the session keys with {peer}: no answer for "
                f"{self._confirm_timeout:g} s, so messages still use the old keys. {peer} may be "
                f"offline, or the relay may be blocking the renewal."
            )
        elif self._backlog is not None:
            self._listener.on_notice(
                f"no answer from {peer} to the request for a secure session for {self._confirm_timeout:g} s. "
                f"{peer} may not have added you as a contact, or the relay may be blocking it. What you "
                f"sent stays saved, and Chatty asks again."
            )
        else:
            queued = len(self._outbox.get(peer, []))
            self._listener.on_notice(
                f"{queued} message(s) to {peer} not sent yet: no answer to the request for a secure "
                f"session for {self._confirm_timeout:g} s. {peer} may not have added you as a "
                f"contact, or the relay may be blocking it. Sending again retries."
            )

    async def _on_undeliverable(self, message: Undeliverable) -> None:
        peer = message.peer
        async with self._lock:
            # They will come back with fresh keys, so start over next time.
            link = self._links.get(peer)
            unconfirmed = len(link.unconfirmed) if link else 0
            lost = self._forget(peer, f"{peer} went offline")
            if self._backlog is not None:
                # Nothing is lost: what they did not confirm is sent again later.
                waiting = len(self._saved_for(peer)) if self._current_key(peer) else 0
                if peer not in self._offline:
                    self._offline.add(peer)
                    self._listener.on_notice(
                        f"{peer} is not online" + (f"; {waiting} saved message(s) will be sent when "
                                                   f"you are both online" if waiting else "")
                    )
                return
        notice = f"{peer} is not online"
        # The relay does not say which message bounced. A text of ours is always
        # queued or unconfirmed, so if neither holds one, only an automatic ack
        # or handshake bounced, and nothing the user wrote was lost.
        if lost or unconfirmed:
            notice += "; message not delivered"
        if lost > 1:
            notice += f" ({lost} queued message(s) dropped)"
        if unconfirmed:  # the relay's word only: it may be hiding what it withheld
            notice += ". " + self._unconfirmed(peer, unconfirmed, "the relay says they went offline")
        self._listener.on_notice(notice)

    async def _on_error(self, message: Error) -> None:
        self._listener.on_notice(f"server: {message.reason}")
