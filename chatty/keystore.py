"""On-disk storage for your identity, verified contacts and groups.

Layout of the Chatty home directory (``~/.chatty`` by default, mode 0700)::

    identity.key   your Ed25519 private key, sealed with your passphrase (0600)
    store.json     username, public key, contacts and groups (0600),
                   SIGNED with your identity key

Contacts are *pinned*: once a friend's key is stored, a different key for the
same name is refused until the old one is removed on purpose.

The signature makes the store tamper-evident. Someone who can write your files
but does not know your passphrase (malware, a synced or backup folder, brief
access to your laptop) cannot swap a friend's key for their own: the edit is
detected and the store refuses to load. The signature is only ever checked
against your *decrypted* identity, so nothing in the store is readable or
changeable before ``unlock`` (a file re-signed with someone else's key would
otherwise pass a check against the key written inside it).
"""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path
from typing import Any

from .crypto import CryptoError, Identity, PublicIdentity
from .protocol import USERNAME, ProtocolError

_STORE_DOMAIN = b"chatty/store/v1"
_STORE_FIELDS = {"username", "public_key", "contacts", "groups", "signature"}


class KeyStoreError(Exception):
    """A key store operation failed (missing, corrupt, tampered or refused)."""


def _check_name(name: Any, what: str) -> None:
    try:
        USERNAME.validate(what, name)
    except ProtocolError as exc:
        raise KeyStoreError(f"invalid {what} {name!r}: use 1-32 of a-z, 0-9, _") from exc


@dataclasses.dataclass
class _State:
    """The contents of ``store.json``, validated."""

    username: str
    public_key: PublicIdentity
    contacts: dict[str, PublicIdentity]
    groups: dict[str, list[str]]

    def payload(self) -> dict[str, Any]:
        """The signed part of the file, in canonical order."""
        return {
            "username": self.username,
            "public_key": self.public_key.hex(),
            "contacts": {name: key.hex() for name, key in sorted(self.contacts.items())},
            "groups": dict(sorted(self.groups.items())),
        }

    @classmethod
    def parse(cls, data: dict[str, Any]) -> _State:
        _check_name(data["username"], "username")
        if not isinstance(data["contacts"], dict) or not isinstance(data["groups"], dict):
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
        return cls(data["username"], _parse_key(data["public_key"]), contacts, data["groups"])


def _parse_key(text: Any) -> PublicIdentity:
    try:
        return PublicIdentity.from_hex(text)
    except CryptoError as exc:
        raise KeyStoreError("store.json contains an invalid key") from exc


def _signed_bytes(payload: dict[str, Any]) -> bytes:
    return _STORE_DOMAIN + json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


class KeyStore:
    _IDENTITY = "identity.key"
    _STORE = "store.json"

    def __init__(self, home: Path):
        self.home = Path(home)
        self._identity: Identity | None = None  # set by create() / unlock()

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
        self._identity = identity
        self._save(_State(username, identity.public, {}, {}))
        self._write(self._IDENTITY, blob)  # last: its presence marks a complete store
        return identity

    def unlock(self, passphrase: bytes) -> Identity:
        """Decrypt your identity. Required before reading or changing the store."""
        try:
            identity = Identity.import_encrypted(self._read(self._IDENTITY), passphrase)
        except CryptoError as exc:
            raise KeyStoreError(str(exc)) from exc
        self._identity = identity
        try:
            self._load()  # verifies the store's signature against this identity
        except KeyStoreError:
            self._identity = None  # a failed unlock must leave nothing trusted
            raise
        return identity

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

    def create_group(self, name: str, members: list[str]) -> None:
        _check_name(name, "group name")
        state = self._load()
        if name in state.groups:
            raise KeyStoreError(f"group {name!r} already exists")
        state.groups[name] = self._verified_members(state, members)
        self._save(state)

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

    # --- signed store ---------------------------------------------------------

    def _load(self) -> _State:
        if self._identity is None:
            raise KeyStoreError("unlock your identity with your passphrase first")
        try:
            data = json.loads(self._read(self._STORE))
        except ValueError as exc:
            raise KeyStoreError("store.json is corrupt") from exc
        if not isinstance(data, dict) or data.keys() != _STORE_FIELDS:
            raise KeyStoreError("store.json is corrupt or was modified outside Chatty")
        signature = data.pop("signature")
        # Only your own identity's signature counts. The public key written in the
        # file proves nothing: whoever replaces the file also chooses that key.
        own_key = self._identity.public
        try:
            own_key.verify(bytes.fromhex(signature), _signed_bytes(data))
        except (CryptoError, ValueError, TypeError) as exc:
            if data["public_key"] != own_key.hex():
                raise KeyStoreError("store.json is not signed by your identity; it has been replaced") from exc
            raise KeyStoreError(
                "store.json was modified outside Chatty (bad signature). Do not trust its "
                "contacts; restore it from a backup or re-add your contacts."
            ) from exc
        return _State.parse(data)

    def _save(self, state: _State) -> None:
        if self._identity is None:
            raise KeyStoreError("unlock your identity with your passphrase first")
        payload = state.payload()
        signature = self._identity.sign(_signed_bytes(payload))
        self._write(self._STORE, json.dumps({**payload, "signature": signature.hex()}, indent=2).encode())

    # --- file helpers ---------------------------------------------------------

    def _read(self, name: str) -> bytes:
        try:
            return (self.home / name).read_bytes()
        except FileNotFoundError as exc:
            hint = "run 'chatty init' first" if not self.exists() else "restore it from a backup"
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
