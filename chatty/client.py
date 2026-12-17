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
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import hmac
import time
from abc import ABC, abstractmethod
from collections import deque
from pathlib import Path
from typing import Awaitable, Callable, Iterable, Mapping

from . import tls
from .chats import ChatBody, Conversation, pad, unpad
from .crypto import CryptoError, Handshake, HandshakeOffer, Identity, PublicIdentity, Session
from .files import FileInbox, FilePart, file_saved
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
    """The relay refused the login or did not follow the protocol."""


class PinMismatch(LoginError):
    """The relay's certificate is not the pinned one: nothing was sent to it."""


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

    def __init__(self, session: Session, replaced: _Link | None = None, grace: float = 0.0):
        self.session = session
        self.started = time.monotonic()
        self.received = 0  # messages received from counter 0 on, with none missing
        self.unconfirmed: deque[tuple[int, float]] = deque()  # (counter, time sent) of our texts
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
                sent for counter, sent in replaced.unconfirmed
                if counter != self.CARRIED or replaced.peer_continued
            ]
            self.unconfirmed.extend((self.CARRIED, sent) for sent in carried)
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
    MAX_OUTBOX = 100  # messages waiting for a handshake, per peer
    CLOSE_TIMEOUT = 1.0  # for sending owed acks when closing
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

        self._conn: Connection | None = None
        self._closing = False
        self._lock = asyncio.Lock()
        self._links: dict[str, _Link] = {}
        self._pending: dict[str, Handshake] = {}
        self._outbox: dict[str, list[ChatBody]] = {}
        self._keys: dict[str, PublicIdentity] = {}  # the key each peer's state above belongs to
        self._tasks: set[asyncio.Task] = set()  # idle acks being sent
        self._next_file_part = 0.0  # event loop time: files sent at once share one pace
        self._handlers = {
            Offer: self._on_offer,
            Cipher: self._on_cipher,
            Undeliverable: self._on_undeliverable,
            Error: self._on_error,
        }

    # --- connection -------------------------------------------------------------

    async def connect(self, host: str, port: int, *, ssl=None, pin: bytes | None = None,
                      timeout: float = 10.0, name: str | None = None) -> None:
        """Log in. With ``pin`` (a certificate fingerprint) the relay must speak
        TLS with exactly that certificate, checked before anything is sent.

        ``name`` is the relay's name, if it is not ``host``: for your own relay,
        dialed on this computer but known to friends by its public address. The
        login is signed for that name, so only with a pin (proving it is your
        relay) is another name allowed.
        """
        if name is not None and pin is None:
            raise ValueError("a relay's name other than the address dialed needs its certificate pinned")
        if pin is not None and ssl is None:
            ssl = tls.pinned_context()
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ssl), timeout)
        except asyncio.TimeoutError as exc:  # before OSError: it is one (and has no message)
            raise LoginError(f"cannot reach {host}:{port}: no answer within {timeout:g} seconds") from exc
        except OSError as exc:  # some (a reset connection) have no message either
            raise LoginError(f"cannot reach {host}:{port}: {str(exc) or 'the connection was cut off'}") from exc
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
            if challenge.server != (name or host).lower():
                raise LoginError(f"the relay at {name or host} calls itself {challenge.server!r}; refusing to log in")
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
        pinger = asyncio.create_task(self._ping_loop())
        try:
            while True:
                message = await self._conn.receive()
                handler = self._handlers.get(type(message))
                if handler:
                    await handler(message)
        except (ProtocolError, OSError) as exc:
            if not self._closing:  # not an error if we hung up ourselves
                reason = "" if isinstance(exc, ConnectionClosed) else f" ({exc})"
                self._listener.on_notice(f"disconnected from the server{reason}")
        finally:
            pinger.cancel()
            await self.close()

    async def close(self) -> None:
        if not self._closing:
            self._closing = True
            # Confirm what arrived, or the peers' last messages would look withheld.
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._send_owed_acks(), self.CLOSE_TIMEOUT)
        for link in self._links.values():
            link.stop()
        if self._inbox:
            self._inbox.discard("the chat ended")
        for task in self._tasks:
            task.cancel()
        if self._conn:
            await self._conn.close()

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
            await self._send_to(conversation.recipients(), body)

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
        unknown = [r for r in recipients if self._current_key(r) is None]
        if unknown:
            raise ClientError(f"not verified contacts: {', '.join(unknown)}")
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

    async def _transmit(self, peer: str, link: _Link, body: ChatBody) -> None:
        """Encrypt and send ``body`` with the accounting it carries. Callers hold the lock."""
        first = link.session.next_send_counter == 0
        body = dataclasses.replace(body, acked=link.acked, prev_sent=link.prev_sent if first else None)
        counter, ciphertext = link.session.encrypt(
            pad(body.encode()), self._associated_data(self.username, peer)
        )
        link.ack_due = False  # this message carries the ack
        if body.kind != "ack":
            link.unconfirmed.append((counter, time.monotonic()))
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

    async def _start_handshake(self, peer: str) -> None:
        handshake = Handshake(self._identity, self._keys[peer])
        self._pending[peer] = handshake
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
        self._pending.pop(peer, None)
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
            self._pending.pop(peer, None)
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
            self._listener.on_message(peer, body.text, body.group)
        elif body.kind == "file" and self._inbox:
            self._inbox.receive(peer, body.file, body.group)

    def _account(self, peer: str, link: _Link, body: ChatBody, *, first: bool) -> None:
        """Check the delivery accounting of an authentic message. Callers hold the lock."""
        if first:  # it tells whether the peer still has the replaced session
            link.peer_continued = body.prev_sent is not None
            carried = sum(1 for counter, _ in link.unconfirmed if counter == _Link.CARRIED)
            if carried and not link.peer_continued:
                # E.g. the peer restarted: it cannot tell whether these arrived.
                for _ in range(carried):
                    link.unconfirmed.popleft()
                self._watch_confirmations(peer, link)
                self._report_unconfirmed(peer, carried, f"{peer} started over without the previous session")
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
                link.unconfirmed.popleft()
            self._watch_confirmations(peer, link)
        # Acks are not acked (no ping-pong), except an announcement that the
        # peer may be waiting on to confirm messages of the previous session.
        if body.kind != "ack" or body.prev_sent:
            self._owe_ack(peer, link)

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
            return  # completed or abandoned
        del self._pending[peer]
        if peer in self._links:
            self._listener.on_notice(
                f"WARNING: could not renew the session keys with {peer}: no answer for "
                f"{self._confirm_timeout:g} s, so messages still use the old keys. {peer} may be "
                f"offline, or the relay may be blocking the renewal."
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
