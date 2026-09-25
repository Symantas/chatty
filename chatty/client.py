"""The Chatty client: logs in to a relay and runs end-to-end encrypted sessions.

Sessions are set up on demand. The first message to a friend starts a signed
handshake; messages written meanwhile wait in a small outbox and are sent, in
order, once the session exists. Every state change together with the message
it sends happens under one lock, so a handshake and a chat message can never
overtake each other.
"""

from __future__ import annotations

import asyncio
import contextlib
from abc import ABC, abstractmethod
from typing import Mapping

from .chats import ChatBody, Conversation
from .crypto import CryptoError, Handshake, HandshakeOffer, Identity, PublicIdentity, Session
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


class ClientListener(ABC):
    """Receives what the client wants to show to the user."""

    @abstractmethod
    def on_message(self, sender: str, text: str, group: str | None) -> None:
        """A verified, decrypted message from a contact."""

    @abstractmethod
    def on_notice(self, text: str) -> None:
        """Status information or a security warning."""


class ChattyClient:
    MAX_OUTBOX = 100  # messages waiting for a handshake, per peer

    def __init__(
        self,
        username: str,
        identity: Identity,
        contacts: Mapping[str, PublicIdentity],
        listener: ClientListener,
        *,
        ping_interval: float = 60.0,
    ):
        self.username = username
        self._identity = identity
        self._contacts = contacts
        self._listener = listener
        self._ping_interval = ping_interval

        self._conn: Connection | None = None
        self._closing = False
        self._lock = asyncio.Lock()
        self._sessions: dict[str, Session] = {}
        self._pending: dict[str, Handshake] = {}
        self._outbox: dict[str, list[bytes]] = {}
        self._handlers = {
            Offer: self._on_offer,
            Cipher: self._on_cipher,
            Undeliverable: self._on_undeliverable,
            Error: self._on_error,
        }

    # --- connection -------------------------------------------------------------

    async def connect(self, host: str, port: int, *, ssl=None, timeout: float = 10.0) -> None:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ssl), timeout)
        except (OSError, asyncio.TimeoutError) as exc:
            raise LoginError(f"cannot reach {host}:{port}: {exc}") from exc
        conn = Connection(reader, writer, read_timeout=timeout)
        try:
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
        self._closing = True
        if self._conn:
            await self._conn.close()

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
            body = ChatBody(text=text, group=conversation.group).encode()
        except ProtocolError as exc:
            raise ClientError(f"cannot send this text: {exc}") from exc
        recipients = conversation.recipients()
        unknown = [r for r in recipients if r not in self._contacts]
        if unknown:
            raise ClientError(f"not verified contacts: {', '.join(unknown)}")
        if self._conn is None:
            raise ClientError("not connected")
        async with self._lock:
            for peer in recipients:
                await self._send_body(peer, body)

    async def _send_body(self, peer: str, body: bytes) -> None:
        session = self._sessions.get(peer)
        if session:
            counter, ciphertext = session.encrypt(body, self._associated_data(self.username, peer))
            await self._write(Cipher(peer=peer, counter=counter, ciphertext=ciphertext))
            return
        outbox = self._outbox.setdefault(peer, [])
        if len(outbox) >= self.MAX_OUTBOX:
            raise ClientError(f"too many unsent messages for {peer}")
        outbox.append(body)
        if peer not in self._pending:
            await self._start_handshake(peer)

    async def _start_handshake(self, peer: str) -> None:
        handshake = Handshake(self._identity, self._contacts[peer])
        self._pending[peer] = handshake
        await self._write(self._offer_message(peer, handshake.offer()))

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
        key = self._contacts.get(peer)
        if key is None:
            self._listener.on_notice(f"ignored a connection attempt from unknown user {peer!r}")
            return
        async with self._lock:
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
            self._sessions[peer] = session
            for body in self._outbox.pop(peer, []):
                await self._send_body(peer, body)

    async def _on_cipher(self, message: Cipher) -> None:
        peer = message.peer
        if peer not in self._contacts:
            self._listener.on_notice(f"ignored a message from unknown user {peer!r}")
            return
        async with self._lock:
            session = self._sessions.get(peer)
            try:
                if session is None:
                    raise CryptoError("no session")
                expected = session.next_receive_counter
                plaintext = session.decrypt(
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
            body = ChatBody.decode(plaintext)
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
        self._listener.on_message(peer, body.text, body.group)

    async def _on_undeliverable(self, message: Undeliverable) -> None:
        peer = message.peer
        async with self._lock:
            lost = len(self._outbox.pop(peer, []))
            self._pending.pop(peer, None)
            # They will come back with fresh keys, so start over next time.
            self._sessions.pop(peer, None)
        detail = f" ({lost} queued message(s) dropped)" if lost > 1 else ""
        self._listener.on_notice(f"{peer} is not online; message not delivered{detail}")

    async def _on_error(self, message: Error) -> None:
        self._listener.on_notice(f"server: {message.reason}")
