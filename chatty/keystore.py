"""On-disk storage for your identity, verified contacts and groups.

Layout of the Chatty home directory (``~/.chatty`` by default, mode 0700)::

    identity.key   your Ed25519 private key, sealed with your passphrase (0600)
    store.json     username, public key, contacts, groups and relay (0600),
                   SIGNED with your identity key
    store.lock     lets one Chatty process at a time change store.json

(Windows has no such modes: there the files are as private as the folder
they are in, your user profile by default. See the README.)

Contacts are *pinned*: once a friend's key is stored, a different key for the
same name is refused until the old one is removed on purpose.

The signature makes the store tamper-evident. Someone who can write your files
but does not know your passphrase (malware, a synced or backup folder, brief
access to your laptop) cannot swap a friend's key for their own: the edit is
detected and the store refuses to load. The signature is only ever checked
against your *decrypted* identity, so nothing in the store is readable or
changeable before ``unlock`` (a file re-signed with someone else's key would
otherwise pass a check against the key written inside it).

A signature proves the store is yours, not that it is current: an old copy
you once signed is still valid. So every save increments a ``version``
inside the signed data, and a ``RollbackAnchor`` outside ``~/.chatty`` (the
OS keyring) remembers the newest version and hash seen. An older file, or a
different file with the same version, is refused until ``chatty reanchor``.

A lock file (``store.lock``) keeps Chatty processes sharing a home from
interleaving: a change is a read-modify-write of store.json and the anchor,
and a read compares the two. Without it, two changes could both write the
next version (one lost, e.g. a removed contact coming back), and a read
could see a new anchor next to the old file and report a rollback.
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import hashlib
import json
import os
import re
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable, ClassVar, Iterator

from .crypto import CryptoError, Identity, PublicIdentity
from .protocol import SERVER_NAME, USERNAME, ProtocolError

try:  # installed with Chatty; if missing anyway, there is no rollback anchor, and the CLI says so
    import keyring
except ImportError:
    keyring = None

if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _Overlapped(ctypes.Structure):
        """Where a Windows file lock starts (all zero: at the first byte)."""

        _fields_ = [("internal", ctypes.c_void_p), ("internal_high", ctypes.c_void_p),
                    ("offset", wintypes.DWORD), ("offset_high", wintypes.DWORD), ("event", wintypes.HANDLE)]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _DWORD = wintypes.DWORD
    _kernel32.LockFileEx.argtypes = [wintypes.HANDLE, _DWORD, _DWORD, _DWORD, _DWORD, ctypes.POINTER(_Overlapped)]
    _kernel32.UnlockFileEx.argtypes = [wintypes.HANDLE, _DWORD, _DWORD, _DWORD, ctypes.POINTER(_Overlapped)]
    _LOCKFILE_EXCLUSIVE_LOCK = 2

    def _lock(fd: int, exclusive: bool) -> None:
        """Wait for a shared or exclusive lock on the file's first byte: flock's equivalent."""
        flags = _LOCKFILE_EXCLUSIVE_LOCK if exclusive else 0
        if not _kernel32.LockFileEx(msvcrt.get_osfhandle(fd), flags, 0, 1, 0, ctypes.byref(_Overlapped())):
            raise ctypes.WinError(ctypes.get_last_error())

    def _unlock(fd: int) -> None:
        # Windows releases the lock of a closed file only "eventually": release it now.
        _kernel32.UnlockFileEx(msvcrt.get_osfhandle(fd), 0, 1, 0, ctypes.byref(_Overlapped()))
else:
    import fcntl

    def _lock(fd: int, exclusive: bool) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)

    def _unlock(fd: int) -> None:
        pass  # closing the file releases the lock


_STORE_DOMAIN = b"chatty/store/v1"
_STORE_FIELDS = {"username", "public_key", "contacts", "groups", "signature"}
# Missing from files written by older versions: no version means 0, no relay means none.
_NEWER_FIELDS = {"version", "relay"}


class KeyStoreError(Exception):
    """A key store operation failed (missing, corrupt, tampered or refused)."""


def _check_name(name: Any, what: str) -> None:
    try:
        USERNAME.validate(what, name)
    except ProtocolError as exc:
        raise KeyStoreError(f"invalid {what} {name!r}: use 1-32 of a-z, 0-9, _") from exc


@dataclasses.dataclass(frozen=True)
class Relay:
    """Where to chat: a relay's address, and the SHA-256 of its TLS certificate.

    With a ``fingerprint`` only that exact certificate is accepted (a relay's
    own self-signed one); without, the relay needs a certificate the system's
    certificate authorities vouch for.
    """

    host: str  # the relay's name: logins are signed for it
    port: int
    fingerprint: bytes | None = None

    def __post_init__(self) -> None:
        try:
            SERVER_NAME.validate("host", self.host)
        except ProtocolError as exc:
            raise ValueError(f"{self.host!r} is not a lowercase hostname or IP address") from exc
        if type(self.port) is not int or not 0 < self.port < 65536:
            raise ValueError(f"invalid port {self.port!r}")
        if self.fingerprint is not None and (type(self.fingerprint) is not bytes or len(self.fingerprint) != 32):
            raise ValueError("a certificate fingerprint is 32 bytes (SHA-256)")

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"

    def to_json(self) -> dict[str, Any]:
        fingerprint = self.fingerprint.hex() if self.fingerprint is not None else None
        return {"host": self.host, "port": self.port, "fingerprint": fingerprint}

    @classmethod
    def from_json(cls, data: Any) -> Relay:
        if not isinstance(data, dict) or data.keys() != {"host", "port", "fingerprint"}:
            raise ValueError("not a relay")
        fingerprint = data["fingerprint"]
        if fingerprint is not None:
            if not isinstance(fingerprint, str) or not re.fullmatch("[0-9a-f]{64}", fingerprint):
                raise ValueError("fingerprint must be 64 lowercase hex characters")
            fingerprint = bytes.fromhex(fingerprint)
        return cls(data["host"], data["port"], fingerprint)


@dataclasses.dataclass
class _State:
    """The contents of ``store.json``, validated."""

    username: str
    public_key: PublicIdentity
    contacts: dict[str, PublicIdentity]
    groups: dict[str, list[str]]
    relay: Relay | None = None
    version: int = 0  # incremented by every save

    def payload(self) -> dict[str, Any]:
        """The signed part of the file, in canonical order."""
        return {
            "username": self.username,
            "public_key": self.public_key.hex(),
            "contacts": {name: key.hex() for name, key in sorted(self.contacts.items())},
            "groups": dict(sorted(self.groups.items())),
            "relay": self.relay.to_json() if self.relay is not None else None,
            "version": self.version,
        }

    @classmethod
    def parse(cls, data: dict[str, Any]) -> _State:
        _check_name(data["username"], "username")
        version = data.get("version", 0)
        if not isinstance(data["contacts"], dict) or not isinstance(data["groups"], dict) \
                or type(version) is not int or version < 0:
            raise KeyStoreError("store.json is corrupt")
        contacts = {}
        for name, key in data["contacts"].items():
            _check_name(name, "contact name")
            contacts[name] = _parse_key(key)
        for name, members in data["groups"].items():
            _check_name(name, "group name")
            if not isinstance(members, list) or not members:
                raise KeyStoreError(f"group {name!r} is corrupt")
            for member in members:
                _check_name(member, "member name")
        try:
            relay = Relay.from_json(data["relay"]) if data.get("relay") is not None else None
        except (ValueError, TypeError) as exc:
            raise KeyStoreError("store.json is corrupt: invalid relay") from exc
        return cls(data["username"], _parse_key(data["public_key"]), contacts, data["groups"], relay, version)


def _parse_key(text: Any) -> PublicIdentity:
    try:
        return PublicIdentity.from_hex(text)
    except CryptoError as exc:
        raise KeyStoreError("store.json contains an invalid key") from exc


def _signed_bytes(payload: dict[str, Any]) -> bytes:
    return _STORE_DOMAIN + json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


# --- rollback anchors -----------------------------------------------------------

class RollbackAnchor(ABC):
    """Remembers the newest ``(version, sha256 of store.json)`` seen, somewhere
    that someone who can only write files in the Chatty home cannot roll back."""

    available: ClassVar[bool] = True  # False: no protection, and the user is told

    @abstractmethod
    def load(self) -> tuple[int, str] | None:
        """The anchored ``(version, hex digest)``, or None if nothing is anchored yet."""

    @abstractmethod
    def store(self, version: int, digest: str) -> None:
        """Replace the anchored value."""


class NullAnchor(RollbackAnchor):
    """No anchor available: every validly signed store.json is accepted."""

    available = False

    def load(self) -> None:
        return None

    def store(self, version: int, digest: str) -> None:
        pass


class KeyringAnchor(RollbackAnchor):
    """The anchor kept in the OS keyring (Keychain, Secret Service, ...), one per home.

    Protects against restored backups, sync conflicts or a disk image written
    back. Malware running as you can usually read and write the keyring too.
    """

    _SERVICE = "chatty-store-anchor"
    _VALUE = re.compile(r"(0|[1-9][0-9]*):([0-9a-f]{64})")

    def __init__(self, home: Path, backend: Any):
        self._name = str(Path(home).resolve())
        self._backend = backend

    def load(self) -> tuple[int, str] | None:
        try:
            value = self._backend.get_password(self._SERVICE, self._name)
        except Exception as exc:  # KeyringError, or a backend's own error that keyring passes on
            raise KeyStoreError(f"cannot read the rollback anchor from your OS keyring: {exc}") from exc
        if value is None:
            return None
        match = self._VALUE.fullmatch(value)
        if not match:
            raise KeyStoreError("the rollback anchor in your OS keyring is corrupt; run 'chatty reanchor'")
        return int(match[1]), match[2]

    def store(self, version: int, digest: str) -> None:
        try:
            self._backend.set_password(self._SERVICE, self._name, f"{version}:{digest}")
        except Exception as exc:  # as in load(): fail closed, with a readable message
            raise KeyStoreError(f"cannot save the rollback anchor in your OS keyring: {exc}") from exc


class UntilReadableAnchor(RollbackAnchor):
    """Another anchor, skipped while it cannot be read (the OS keyring is locked).

    For a relay that starts at boot, before you log in: until then no system
    lets it read your keyring, and failing closed would admit nobody after
    every restart. Meanwhile only the signature is checked (a restored older
    store.json is not noticed), and ``on_skip`` is told once. As soon as the
    keyring can be read, every check is made again.
    """

    def __init__(self, inner: RollbackAnchor, on_skip: Callable[[str], None]):
        self._inner, self._on_skip, self._skipping = inner, on_skip, False

    @property
    def available(self) -> bool:  # type: ignore[override]
        return self._inner.available

    def load(self) -> tuple[int, str] | None:
        try:
            value = self._inner.load()
        except KeyStoreError as exc:
            if not self._skipping:
                self._skipping = True
                self._on_skip(str(exc))
            return None
        self._skipping = False
        return value

    def store(self, version: int, digest: str) -> None:
        if not self._skipping:
            self._inner.store(version, digest)


def default_anchor(home: Path) -> RollbackAnchor:
    """The OS keyring if the ``keyring`` package has a real backend, else none.

    Windows (Credential Locker) and macOS (Keychain) always have one; Linux
    one where a Secret Service runs (GNOME Keyring, KWallet), so a server
    without a desktop has none.
    """
    if keyring is None:
        return NullAnchor()
    backend = keyring.get_keyring()
    # With several backends installed, keyring picks a ChainerBackend, which
    # reads from each in turn (a file-based one too, whenever the first has
    # nothing) and writes to the first. Use and judge only that first one.
    backend = next(iter(getattr(backend, "backends", ())), backend)
    # fail.Keyring (0) and null.Keyring (-1) mean "no keyring"; keyrings.alt's
    # file-based backends (< 1) live in files that can be rolled back as well.
    if backend.priority < 1:
        return NullAnchor()
    return KeyringAnchor(home, backend)


# --- the store --------------------------------------------------------------------

def _exclusive(method: Callable) -> Callable:
    """Run a KeyStore method that changes the store under the exclusive lock."""
    @functools.wraps(method)
    def locked(self: KeyStore, *args: Any, **kwargs: Any) -> Any:
        with self._locked(exclusive=True):
            return method(self, *args, **kwargs)
    return locked


class KeyStore:
    _IDENTITY = "identity.key"
    _STORE = "store.json"
    _LOCK = "store.lock"

    def __init__(self, home: Path, anchor: RollbackAnchor | None = None):
        self.home = Path(home)
        self._anchor = anchor if anchor is not None else default_anchor(self.home)
        self._identity: Identity | None = None  # set by create() / unlock(); signs changes
        self._own_key: PublicIdentity | None = None  # its public key; checks the store
        self._holding_lock = False

    @property
    def rollback_protected(self) -> bool:
        """False when nothing outside ``home`` remembers the newest store.json."""
        return self._anchor.available

    # --- identity -------------------------------------------------------------

    def exists(self) -> bool:
        return (self.home / self._IDENTITY).exists()

    def create(self, username: str, passphrase: bytes) -> Identity:
        _check_name(username, "username")
        if self.exists():
            raise KeyStoreError(f"an identity already exists in {self.home}")
        identity = Identity.generate()
        try:
            blob = identity.export_encrypted(passphrase)
        except CryptoError as exc:
            raise KeyStoreError(str(exc)) from exc
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.home, 0o700)
        self._identity, self._own_key = identity, identity.public
        self._save(_State(username, identity.public, {}, {}))
        self._write(self._IDENTITY, blob)  # last: its presence marks a complete store
        return identity

    def unlock(self, passphrase: bytes) -> Identity:
        """Decrypt your identity. Required before reading or changing the store."""
        return self._open(passphrase, self._load)  # checks signature and anchor

    def reanchor(self, passphrase: bytes) -> Identity:
        """Trust the store.json on disk as the newest, e.g. a backup restored on purpose.

        It must still be signed by your identity; only the rollback check is reset.
        """
        def anchor() -> None:
            state, digest = self._verified()
            self._anchor.store(state.version, digest)

        return self._open(passphrase, anchor)

    def _open(self, passphrase: bytes, check: Callable[[], object]) -> Identity:
        try:
            identity = Identity.import_encrypted(self._read(self._IDENTITY), passphrase)
        except CryptoError as exc:
            raise KeyStoreError(
                f"{exc}. Is Caps Lock on, or your keyboard layout (language) not the one you chose the "
                f"passphrase with? It must be typed exactly as then; it cannot be recovered."
            ) from exc
        self._identity, self._own_key = identity, identity.public
        try:
            check()
        except KeyStoreError:
            self._identity = self._own_key = None  # a failed unlock must leave nothing trusted
            raise
        return identity

    def open_public(self, public_key: PublicIdentity) -> None:
        """Read and check the store with your *public* key only, never unlocking the private one.

        For a relay started without anyone to type the passphrase (at boot): it
        only reads the contact list, whose signature the public key checks. The
        key must come from somewhere trusted (recorded when you set the relay
        up with your passphrase), not from store.json itself. Changing the
        store then fails ("unlock ... first").
        """
        self._identity, self._own_key = None, public_key
        try:
            self._load()
        except KeyStoreError:
            self._own_key = None
            raise

    def drop_private_key(self) -> None:
        """Keep reading and checking the store, but forget the private key.

        For a long-running process that never changes the store (a relay):
        changes then need a new ``unlock``. Best effort, like all memory
        hygiene in Python: this drops the reference, it cannot wipe memory.
        """
        self._identity = None

    @property
    def username(self) -> str:
        return self._load().username

    @property
    def public_key(self) -> PublicIdentity:
        """Your own public key, as recorded in your (verified) store."""
        return self._load().public_key

    # --- contacts -------------------------------------------------------------

    def contacts(self) -> dict[str, PublicIdentity]:
        return self._load().contacts

    def contact(self, name: str) -> PublicIdentity | None:
        return self.contacts().get(name)

    @_exclusive
    def add_contact(self, name: str, key: PublicIdentity) -> None:
        _check_name(name, "contact name")
        state = self._load()
        if name == state.username or key == state.public_key:
            raise KeyStoreError("you cannot add yourself as a contact")
        existing = state.contacts.get(name)
        if existing == key:
            return
        if existing is not None:
            raise KeyStoreError(
                f"{name!r} is already stored with a DIFFERENT key. If you have verified "
                f"the new key in person, remove the old contact first."
            )
        owner = next((other for other, k in state.contacts.items() if k == key), None)
        if owner:
            raise KeyStoreError(f"this key already belongs to contact {owner!r}")
        state.contacts[name] = key
        self._save(state)

    @_exclusive
    def remove_contact(self, name: str) -> None:
        state = self._load()
        if name not in state.contacts:
            raise KeyStoreError(f"no contact named {name!r}")
        del state.contacts[name]
        remaining = {g: [m for m in members if m != name] for g, members in state.groups.items()}
        state.groups = {g: members for g, members in remaining.items() if members}
        self._save(state)

    # --- groups ---------------------------------------------------------------

    def groups(self) -> dict[str, list[str]]:
        return self._load().groups

    def group(self, name: str) -> list[str] | None:
        return self.groups().get(name)

    @_exclusive
    def create_group(self, name: str, members: list[str]) -> None:
        _check_name(name, "group name")
        state = self._load()
        if name in state.groups:
            raise KeyStoreError(f"group {name!r} already exists")
        state.groups[name] = self._verified_members(state, members)
        self._save(state)

    @_exclusive
    def add_group_member(self, name: str, member: str) -> None:
        state = self._load()
        if name not in state.groups:
            raise KeyStoreError(f"no group named {name!r}")
        state.groups[name] = self._verified_members(state, state.groups[name] + [member])
        self._save(state)

    @staticmethod
    def _verified_members(state: _State, members: list[str]) -> list[str]:
        unique = list(dict.fromkeys(members))  # de-duplicate, keep order
        if not unique:
            raise KeyStoreError("a group needs at least one member")
        unknown = [m for m in unique if m not in state.contacts]
        if unknown:
            raise KeyStoreError(f"not verified contacts: {', '.join(unknown)}")
        return unique

    # --- relay -----------------------------------------------------------------

    def relay(self) -> Relay | None:
        """The relay you chat on, if one is saved."""
        return self._load().relay

    @_exclusive
    def set_relay(self, relay: Relay | None) -> None:
        state = self._load()
        state.relay = relay
        self._save(state)

    # --- signed store ---------------------------------------------------------

    @contextlib.contextmanager
    def _locked(self, *, exclusive: bool) -> Iterator[None]:
        """Hold ``store.lock`` (shared for reading), unless this store already holds it."""
        if self._holding_lock:
            yield
            return
        try:
            fd = os.open(self.home / self._LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        except FileNotFoundError:  # no home yet: reading fails with a clear message anyway
            yield
            return
        try:
            _lock(fd, exclusive)
            self._holding_lock = True
            yield
        finally:
            if self._holding_lock:
                self._holding_lock = False
                _unlock(fd)
            os.close(fd)

    def _load(self) -> _State:
        with self._locked(exclusive=False):
            return self._load_locked()

    def _load_locked(self) -> _State:
        state, digest = self._verified()
        anchored = self._anchor.load()
        if anchored is not None:
            version, known = anchored
            if state.version < version:
                raise KeyStoreError(
                    f"store.json has been rolled back to an older copy (version {state.version}, "
                    f"but version {version} was seen before). It may bring back contacts you removed. "
                    f"If you restored it from a backup on purpose, run 'chatty reanchor'."
                )
            if state.version == version and digest != known:
                raise KeyStoreError(
                    f"store.json was replaced by a different copy of version {version}. "
                    f"If you restored it from a backup on purpose, run 'chatty reanchor'."
                )
        if anchored is None or state.version > anchored[0]:
            self._anchor.store(state.version, digest)  # e.g. saved just before a crash
        return state

    def _verified(self) -> tuple[_State, str]:
        """The store, checked against your identity's signature, and the file's sha256."""
        if self._own_key is None:
            raise KeyStoreError("unlock your identity with your passphrase first")
        raw = self._read(self._STORE)
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise KeyStoreError("store.json is corrupt") from exc
        if not isinstance(data, dict) or not _STORE_FIELDS <= data.keys() <= _STORE_FIELDS | _NEWER_FIELDS:
            raise KeyStoreError("store.json is corrupt or was modified outside Chatty")
        signature = data.pop("signature")
        # Only your own identity's signature counts. The public key written in the
        # file proves nothing: whoever replaces the file also chooses that key.
        own_key = self._own_key
        try:
            own_key.verify(bytes.fromhex(signature), _signed_bytes(data))
        except (CryptoError, ValueError, TypeError) as exc:
            if data["public_key"] != own_key.hex():
                raise KeyStoreError("store.json is not signed by your identity; it has been replaced") from exc
            raise KeyStoreError(
                "store.json was modified outside Chatty (bad signature). Do not trust its "
                "contacts; restore it from a backup or re-add your contacts."
            ) from exc
        return _State.parse(data), hashlib.sha256(raw).hexdigest()

    def _save(self, state: _State) -> None:
        if self._identity is None:
            raise KeyStoreError("unlock your identity with your passphrase first")
        state.version += 1
        payload = state.payload()
        signature = self._identity.sign(_signed_bytes(payload))
        blob = json.dumps({**payload, "signature": signature.hex()}, indent=2).encode()
        self._write(self._STORE, blob)
        # After the file: a crash in between leaves a newer file, which is accepted.
        self._anchor.store(state.version, hashlib.sha256(blob).hexdigest())

    # --- file helpers ---------------------------------------------------------

    def _read(self, name: str) -> bytes:
        try:
            return (self.home / name).read_bytes()
        except FileNotFoundError as exc:
            hint = "run 'chatty setup' (or 'chatty init') first" if not self.exists() else "restore it from a backup"
            raise KeyStoreError(f"{name} is missing from {self.home}; {hint}") from exc
        except OSError as exc:  # e.g. permissions: callers handle one error type
            raise KeyStoreError(f"cannot read {name}: {exc}") from exc

    def _write(self, name: str, data: bytes) -> None:
        """Write atomically with owner-only permissions."""
        target = self.home / name
        tmp = target.with_name(target.name + ".tmp")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
