"""Cryptographic core of Chatty.

Everything here is built from well-reviewed primitives in the ``cryptography``
library; no cryptographic algorithm is implemented by hand.

* Identity keys:   Ed25519 (long-term, used only for signing).
* Key agreement:   X25519 with fresh *ephemeral* keys per session, signed by the
                   identity key so a man-in-the-middle cannot substitute his own.
* Key derivation:  HKDF-SHA256 for session keys, HMAC-SHA256 for the ratchet,
                   scrypt (memory-hard) for the passphrase-protected key file.
* Encryption:      ChaCha20-Poly1305 (authenticated: tampering is detected).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

KEY_SIZE = 32
TAG_SIZE = 16  # the ChaCha20-Poly1305 authentication tag on every ciphertext
SIGNATURE_SIZE = 64
_FINGERPRINT_DOMAIN = b"chatty/fingerprint/v1"
_HANDSHAKE_DOMAIN = b"chatty/handshake/v2"
_SESSION_DOMAIN = b"chatty/session/v1"
_DERIVED_DOMAIN = b"chatty/derived/v1/"


PRODUCTION_SCRYPT_N = 2**17  # scrypt cost for the identity file: ~128 MiB of memory
SCRYPT_N = PRODUCTION_SCRYPT_N
SCRYPT_N_MIN, SCRYPT_N_MAX = 2**14, 2**18
_KEYFILE_FORMAT = "chatty-identity-v1"
_KEYFILE_FIELDS = {"format", "kdf", "n", "salt", "nonce", "ciphertext"}


class CryptoError(Exception):
    """Raised for every cryptographic failure (bad signature, tampering, ...).

    A single exception type means callers cannot accidentally leak *why*
    something failed, which could otherwise help an attacker.
    """


def _require_bytes(value: object, size: int, what: str) -> None:
    if not isinstance(value, bytes) or len(value) != size:
        raise CryptoError(f"{what} must be {size} bytes")


def _passphrase_key(passphrase: bytes, salt: bytes, n: int) -> bytes:
    if not isinstance(passphrase, bytes) or not passphrase:
        raise ValueError("a passphrase is required")
    return Scrypt(salt=salt, length=KEY_SIZE, n=n, r=8, p=1).derive(passphrase)


def _keyfile_header(n: int) -> bytes:
    # Authenticated along with the key, so the parameters cannot be swapped.
    return f"{_KEYFILE_FORMAT}/scrypt/{n}".encode()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


class PublicIdentity:
    """Someone's public Ed25519 identity key. Safe to share with anyone."""

    __slots__ = ("_raw", "_key")

    def __init__(self, raw: bytes):
        _require_bytes(raw, KEY_SIZE, "public identity")
        try:
            self._key = Ed25519PublicKey.from_public_bytes(raw)
        except ValueError as exc:
            raise CryptoError("invalid public identity") from exc
        self._raw = raw

    @classmethod
    def from_hex(cls, text: str) -> PublicIdentity:
        try:
            return cls(bytes.fromhex(text))
        except (ValueError, TypeError) as exc:
            raise CryptoError("public key must be 64 hex characters") from exc

    @property
    def raw(self) -> bytes:
        return self._raw

    def hex(self) -> str:
        return self._raw.hex()

    @property
    def fingerprint(self) -> str:
        """Short "safety number" that friends compare in person to rule out a MITM."""
        digest = hashlib.sha256(_FINGERPRINT_DOMAIN + self._raw).hexdigest()[:32]
        return " ".join(digest[i:i + 4] for i in range(0, 32, 4))

    def verify(self, signature: bytes, data: bytes) -> None:
        try:
            self._key.verify(signature, data)
        except (InvalidSignature, TypeError, ValueError) as exc:
            raise CryptoError("invalid signature") from exc

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PublicIdentity):
            return NotImplemented
        return hmac.compare_digest(self._raw, other._raw)

    def __hash__(self) -> int:
        return hash(self._raw)

    def __repr__(self) -> str:
        return f"PublicIdentity({self.fingerprint!r})"


class Identity:
    """Your own long-term identity. The private half never leaves this object
    except in passphrase-encrypted form."""

    __slots__ = ("_key", "_public")

    def __init__(self, key: Ed25519PrivateKey):
        self._key = key
        self._public = PublicIdentity(
            key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        )

    @classmethod
    def generate(cls) -> Identity:
        return cls(Ed25519PrivateKey.generate())

    @property
    def public(self) -> PublicIdentity:
        return self._public

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)

    def derive_key(self, purpose: bytes) -> bytes:
        """A secret key for ``purpose`` (say, sealing files on this computer).

        The same every time you unlock, different for every purpose, and
        derived one-way: it reveals nothing about the signing key.
        """
        raw = self._key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=None,
                    info=_DERIVED_DOMAIN + purpose).derive(raw)

    def export_encrypted(self, passphrase: bytes) -> bytes:
        """Seal the private key under a passphrase.

        scrypt is *memory-hard*: every guess costs an attacker ~128 MiB of RAM
        and a noticeable fraction of a second, which makes brute-forcing a
        stolen key file far more expensive than with plain PBKDF2.
        """
        if not isinstance(passphrase, bytes) or not passphrase:
            raise CryptoError("a passphrase is required")
        n, salt, nonce = SCRYPT_N, os.urandom(16), os.urandom(12)
        raw = self._key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        sealed = ChaCha20Poly1305(_passphrase_key(passphrase, salt, n)).encrypt(
            nonce, raw, _keyfile_header(n)
        )
        return json.dumps({
            "format": _KEYFILE_FORMAT, "kdf": "scrypt", "n": n,
            "salt": _b64(salt), "nonce": _b64(nonce), "ciphertext": _b64(sealed),
        }, indent=2).encode()

    @classmethod
    def import_encrypted(cls, blob: bytes, passphrase: bytes) -> Identity:
        try:
            data = json.loads(blob)
            if not isinstance(data, dict) or data.keys() != _KEYFILE_FIELDS:
                raise ValueError("unexpected fields")
            if data["format"] != _KEYFILE_FORMAT or data["kdf"] != "scrypt":
                raise ValueError("unsupported key file format")
            n = data["n"]
            # Bounded, so a crafted file can neither weaken nor exhaust memory.
            if type(n) is not int or not SCRYPT_N_MIN <= n <= SCRYPT_N_MAX or n & (n - 1):
                raise ValueError("unsafe scrypt cost")
            salt, nonce, sealed = (_unb64(data[k]) for k in ("salt", "nonce", "ciphertext"))
            raw = ChaCha20Poly1305(_passphrase_key(passphrase, salt, n)).decrypt(
                nonce, sealed, _keyfile_header(n)
            )
            return cls(Ed25519PrivateKey.from_private_bytes(raw))
        except (ValueError, TypeError, InvalidTag) as exc:
            raise CryptoError("wrong passphrase or corrupted key file") from exc

    def __repr__(self) -> str:
        return f"Identity({self._public.fingerprint!r})"


@dataclass(frozen=True)
class HandshakeOffer:
    """What one side sends to the other to start a session.

    Validated on construction, so a malformed offer can never exist.
    """

    ephemeral: bytes
    signature: bytes
    reply: bool = False  # True when answering the peer's offer; covered by the signature

    def __post_init__(self) -> None:
        _require_bytes(self.ephemeral, KEY_SIZE, "ephemeral key")
        _require_bytes(self.signature, SIGNATURE_SIZE, "signature")
        if not isinstance(self.reply, bool):
            raise CryptoError("reply flag must be a bool")


class Handshake:
    """One side of a signed ephemeral X25519 key exchange.

    Each side signs ``(its ephemeral key, its identity, the peer's identity,
    whether it is a reply)``, and a reply also the ephemeral key of the offer
    it answers: a late or replayed reply can never complete a newer offer
    (the two sides would end up with different sessions).
    Verifying the peer's signature against the *pinned* public identity of the
    contact is what stops a man-in-the-middle: he cannot sign as your friend.
    Ephemeral keys give forward secrecy: once a session ends and its keys are
    dropped, a later theft of the identity key does not reveal old messages.
    """

    def __init__(self, identity: Identity, peer: PublicIdentity, *, reply: bool = False):
        if peer == identity.public:
            raise CryptoError("cannot open a session with yourself")
        self._identity = identity
        self._peer = peer
        self._reply = reply
        self._ephemeral: X25519PrivateKey | None = X25519PrivateKey.generate()
        self._ephemeral_public = self._ephemeral.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self._peer_ephemeral: bytes | None = None  # known once completed

    @staticmethod
    def signed_payload(
        ephemeral: bytes, sender: PublicIdentity, recipient: PublicIdentity, *, reply: bool,
        answered: bytes = b"",
    ) -> bytes:
        """``answered``: for a reply, the ephemeral key of the offer it answers."""
        role = b"R" if reply else b"I"
        return _HANDSHAKE_DOMAIN + role + ephemeral + answered + sender.raw + recipient.raw

    def offer(self) -> HandshakeOffer:
        """Our offer. A reply is made only after ``complete``, to name what it answers."""
        if self._reply and self._peer_ephemeral is None:
            raise CryptoError("complete the offer before replying to it")
        payload = self.signed_payload(
            self._ephemeral_public, self._identity.public, self._peer, reply=self._reply,
            answered=self._peer_ephemeral if self._reply else b"",
        )
        return HandshakeOffer(self._ephemeral_public, self._identity.sign(payload), self._reply)

    def complete(self, peer_offer: HandshakeOffer) -> Session:
        """Verify the peer's offer and derive the session. Usable only once."""
        if self._ephemeral is None:
            raise CryptoError("handshake already completed")
        self._peer.verify(
            peer_offer.signature,
            self.signed_payload(
                peer_offer.ephemeral, self._peer, self._identity.public, reply=peer_offer.reply,
                answered=self._ephemeral_public if peer_offer.reply else b"",
            ),
        )
        try:
            shared = self._ephemeral.exchange(X25519PublicKey.from_public_bytes(peer_offer.ephemeral))
        except ValueError as exc:  # malformed or low-order point
            raise CryptoError("invalid ephemeral key") from exc
        self._ephemeral = None  # forget the private ephemeral key
        self._peer_ephemeral = peer_offer.ephemeral
        return self._derive_session(shared, peer_offer.ephemeral)

    def _derive_session(self, shared: bytes, peer_ephemeral: bytes) -> Session:
        # Both sides must derive identical keys, so order the transcript canonically.
        # The side that sorts "low" sends on the first key and receives on the second.
        me = self._identity.public.raw + self._ephemeral_public
        them = self._peer.raw + peer_ephemeral
        low, high = sorted([me, them])
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=2 * KEY_SIZE,
            salt=None,
            info=_SESSION_DOMAIN + low + high,
        ).derive(shared)
        first, second = okm[:KEY_SIZE], okm[KEY_SIZE:]
        if me == low:
            return Session(send_chain=first, recv_chain=second)
        return Session(send_chain=second, recv_chain=first)


class Session:
    """An established, one-way-per-direction encrypted channel with a peer.

    Every message uses a fresh key derived by a one-way hash ratchet, and the
    previous chain key is discarded, so compromising the current state does not
    expose earlier messages. Counters only move forward, so replays and stale
    messages are rejected.
    """

    MAX_SKIP = 1000
    _MAX_COUNTER = 2**64 - 1
    _NONCE = b"\x00" * 12  # safe: every message key is used exactly once

    def __init__(self, send_chain: bytes, recv_chain: bytes):
        _require_bytes(send_chain, KEY_SIZE, "send chain key")
        _require_bytes(recv_chain, KEY_SIZE, "receive chain key")
        self._send_chain = send_chain
        self._send_counter = 0
        self._recv_chain = recv_chain
        self._recv_counter = 0  # next counter we expect

    @property
    def next_send_counter(self) -> int:
        """How many messages were sent in this session."""
        return self._send_counter

    @property
    def next_receive_counter(self) -> int:
        """The counter the next message should carry; a larger one means a gap."""
        return self._recv_counter

    @staticmethod
    def _step(chain: bytes) -> tuple[bytes, bytes]:
        """Return (message_key, next_chain_key)."""
        message_key = hmac.digest(chain, b"\x01", "sha256")
        next_chain = hmac.digest(chain, b"\x02", "sha256")
        return message_key, next_chain

    @staticmethod
    def _ad(counter: int, associated_data: bytes) -> bytes:
        return counter.to_bytes(8, "big") + associated_data

    def encrypt(self, plaintext: bytes, associated_data: bytes) -> tuple[int, bytes]:
        if self._send_counter > self._MAX_COUNTER:
            raise CryptoError("session exhausted; start a new one")
        counter = self._send_counter
        message_key, self._send_chain = self._step(self._send_chain)
        self._send_counter += 1
        ct = ChaCha20Poly1305(message_key).encrypt(self._NONCE, plaintext, self._ad(counter, associated_data))
        return counter, ct

    def decrypt(self, counter: int, ciphertext: bytes, associated_data: bytes) -> bytes:
        if type(counter) is not int or not 0 <= counter <= self._MAX_COUNTER:
            raise CryptoError("invalid counter")
        if counter < self._recv_counter:
            raise CryptoError("replayed or out-of-date message")
        if counter - self._recv_counter > self.MAX_SKIP:
            raise CryptoError("too many missing messages")

        # Advance a *copy* of the chain; only commit once the message is authentic,
        # so forged messages cannot desynchronise the session.
        chain = self._recv_chain
        for _ in range(counter - self._recv_counter):
            _, chain = self._step(chain)
        message_key, next_chain = self._step(chain)
        try:
            plaintext = ChaCha20Poly1305(message_key).decrypt(
                self._NONCE, ciphertext, self._ad(counter, associated_data)
            )
        except InvalidTag as exc:
            raise CryptoError("message failed authentication") from exc

        self._recv_chain = next_chain
        self._recv_counter = counter + 1
        return plaintext
