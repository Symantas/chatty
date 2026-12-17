"""Invite codes: one copy-pasteable line with everything a friend needs.

    chatty1.<base64url of: payload, then a 4-byte checksum>

    payload  = len(username) username public_key(32) [relay]
    relay    = len(host) host port(2, big-endian) has_fingerprint(0|1) [fingerprint(32)]

An invite is public, like the public key in it: it grants nothing. What
makes the key trustworthy is comparing its safety number with your friend in
person or on a call, which ``chatty add`` insists on. The checksum only
catches copy-and-paste typos; anyone can make a code with a valid checksum.
The relay part tells you where your friend chats. A forged one could send
you to someone else's relay, which could then see who you talk to and when
(never what you say, which is end-to-end encrypted); ``chatty add`` shows it
and asks before replacing a relay you already use.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib

from .crypto import KEY_SIZE, CryptoError, PublicIdentity
from .keystore import Relay
from .protocol import USERNAME, ProtocolError

PREFIX = "chatty1."
_CHECKSUM_DOMAIN = b"chatty/invite/v1"
_CHECKSUM_SIZE = 4


class InviteError(ValueError):
    """Not a valid invite code."""


@dataclasses.dataclass(frozen=True)
class Invite:
    username: str
    key: PublicIdentity
    relay: Relay | None = None

    def encode(self) -> str:
        payload = _field(self.username.encode()) + self.key.raw
        if self.relay is not None:
            fingerprint = self.relay.fingerprint
            payload += _field(self.relay.host.encode()) + self.relay.port.to_bytes(2, "big")
            payload += b"\x01" + fingerprint if fingerprint is not None else b"\x00"
        return _armor(payload)

    @classmethod
    def decode(cls, text: str) -> Invite:
        """Parse a code strictly: anything malformed or mistyped raises InviteError.

        Spaces and line breaks are left out first: a long code is often broken
        over lines when it is copied from a terminal or an e-mail. They carry
        nothing (they are not in the alphabet), and the checksum still has to
        match the rest exactly.
        """
        payload = _unarmor("".join(text.split()))
        reader = _Reader(payload)
        try:
            username = reader.field().decode("ascii")
            USERNAME.validate("username", username)
            key = PublicIdentity(reader.take(KEY_SIZE))
            relay = None
            if not reader.done():
                host = reader.field().decode("ascii")
                port = int.from_bytes(reader.take(2), "big")
                flag = reader.take(1)
                if flag not in (b"\x00", b"\x01"):
                    raise InviteError("bad relay certificate flag")
                relay = Relay(host, port, reader.take(32) if flag == b"\x01" else None)
            if not reader.done():
                raise InviteError("unexpected data at the end")
        except (UnicodeDecodeError, ProtocolError, CryptoError, ValueError) as exc:
            raise InviteError(f"this invite code is not valid ({exc})") from exc
        return cls(username, key, relay)


def _field(data: bytes) -> bytes:
    return bytes([len(data)]) + data


def _checksum(payload: bytes) -> bytes:
    return hashlib.sha256(_CHECKSUM_DOMAIN + payload).digest()[:_CHECKSUM_SIZE]


def _armor(payload: bytes) -> str:
    body = base64.urlsafe_b64encode(payload + _checksum(payload)).rstrip(b"=")
    return PREFIX + body.decode("ascii")


def _unarmor(text: str) -> bytes:
    typo = InviteError("this is not a complete Chatty invite code; check it was copied exactly")
    if not text.startswith(PREFIX):
        raise InviteError(f"a Chatty invite code starts with {PREFIX!r}")
    body = text[len(PREFIX):]
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError) as exc:
        raise typo from exc
    # Only the canonical spelling: no padding, spaces, or bits that decoding ignores.
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != body or len(raw) <= _CHECKSUM_SIZE:
        raise typo
    payload, checksum = raw[:-_CHECKSUM_SIZE], raw[-_CHECKSUM_SIZE:]
    if checksum != _checksum(payload):
        raise typo
    return payload


class _Reader:
    def __init__(self, data: bytes):
        self._data, self._pos = data, 0

    def take(self, size: int) -> bytes:
        if self._pos + size > len(self._data):
            raise InviteError("the code is cut short")
        chunk = self._data[self._pos:self._pos + size]
        self._pos += size
        return chunk

    def field(self) -> bytes:
        return self.take(self.take(1)[0])

    def done(self) -> bool:
        return self._pos == len(self._data)
