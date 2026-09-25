"""On-disk storage for your identity, verified contacts and groups.

Layout of the Chatty home directory (``~/.chatty`` by default, mode 0700)::

    identity.key    your Ed25519 private key, sealed with your passphrase (0600)
    profile.json    {"username": "..."}
    contacts.json   {"bob": "<hex public key>", ...}   - pinned, verified keys
    groups.json     {"friends": ["bob", "carol"], ...}

Contacts are *pinned*: once a friend's key is stored, a different key for the
same name is refused until the old one is removed on purpose. A silently
changing key is exactly what a man-in-the-middle attack looks like.
Every file is re-validated when read, and written atomically.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .crypto import CryptoError, Identity, PublicIdentity
from .protocol import USERNAME, ProtocolError


class KeyStoreError(Exception):
    """A key store operation failed (missing, corrupt, or refused)."""


def _check_name(name: str, what: str = "name") -> None:
    try:
        USERNAME.validate(what, name)
    except ProtocolError as exc:
        raise KeyStoreError(f"invalid {what} {name!r}: use 1-32 of a-z, 0-9, _") from exc


class KeyStore:
    _IDENTITY = "identity.key"
    _PROFILE = "profile.json"
    _CONTACTS = "contacts.json"
    _GROUPS = "groups.json"

    def __init__(self, home: Path):
        self.home = Path(home)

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
        profile = {"username": username, "public_key": identity.public.hex()}
        self._write(self._PROFILE, json.dumps(profile).encode())
        self._write(self._CONTACTS, b"{}")
        self._write(self._GROUPS, b"{}")
        self._write(self._IDENTITY, blob)  # last: its presence marks a complete store
        return identity

    def unlock(self, passphrase: bytes) -> Identity:
        blob = self._read(self._IDENTITY)
        try:
            identity = Identity.import_encrypted(blob, passphrase)
        except CryptoError as exc:
            raise KeyStoreError(str(exc)) from exc
        if identity.public != self.public_key:
            raise KeyStoreError("profile.json does not match your identity key; it may be tampered with")
        return identity

    @property
    def username(self) -> str:
        return self._profile()[0]

    @property
    def public_key(self) -> PublicIdentity:
        """Your own public key, readable without the passphrase."""
        return self._profile()[1]

    def _profile(self) -> tuple[str, PublicIdentity]:
        profile = self._load_json(self._PROFILE)
        if not isinstance(profile, dict):
            raise KeyStoreError("profile file is corrupt")
        name = profile.get("username")
        _check_name(name, "username")
        try:
            return name, PublicIdentity.from_hex(profile.get("public_key"))
        except CryptoError as exc:
            raise KeyStoreError("profile file is corrupt") from exc

    # --- contacts -------------------------------------------------------------

    def contacts(self) -> dict[str, PublicIdentity]:
        raw = self._load_json(self._CONTACTS)
        if not isinstance(raw, dict):
            raise KeyStoreError("contacts file is corrupt")
        contacts = {}
        for name, key in raw.items():
            _check_name(name, "contact name")
            try:
                contacts[name] = PublicIdentity.from_hex(key)
            except CryptoError as exc:
                raise KeyStoreError(f"contacts file has a bad key for {name!r}") from exc
        return contacts

    def contact(self, name: str) -> PublicIdentity | None:
        return self.contacts().get(name)

    def add_contact(self, name: str, key: PublicIdentity) -> None:
        _check_name(name, "contact name")
        own_name, own_key = self._profile()
        if name == own_name or key == own_key:
            raise KeyStoreError("you cannot add yourself as a contact")
        contacts = self.contacts()
        if name in contacts:
            if contacts[name] == key:
                return
            raise KeyStoreError(
                f"{name!r} is already stored with a DIFFERENT key. If you have verified "
                f"the new key in person, remove the old contact first."
            )
        for other, other_key in contacts.items():
            if other_key == key:
                raise KeyStoreError(f"this key already belongs to contact {other!r}")
        contacts[name] = key
        self._save_contacts(contacts)

    def remove_contact(self, name: str) -> None:
        contacts = self.contacts()
        if name not in contacts:
            raise KeyStoreError(f"no contact named {name!r}")
        del contacts[name]
        self._save_contacts(contacts)
        groups = {g: [m for m in members if m != name] for g, members in self.groups().items()}
        self._save_groups({g: members for g, members in groups.items() if members})

    # --- groups ---------------------------------------------------------------

    def groups(self) -> dict[str, list[str]]:
        raw = self._load_json(self._GROUPS)
        if not isinstance(raw, dict):
            raise KeyStoreError("groups file is corrupt")
        for name, members in raw.items():
            _check_name(name, "group name")
            if not isinstance(members, list) or not members:
                raise KeyStoreError(f"group {name!r} is corrupt")
            for member in members:
                _check_name(member, "member name")
        return raw

    def group(self, name: str) -> list[str] | None:
        return self.groups().get(name)

    def create_group(self, name: str, members: list[str]) -> None:
        _check_name(name, "group name")
        groups = self.groups()
        if name in groups:
            raise KeyStoreError(f"group {name!r} already exists")
        groups[name] = self._verified_members(members)
        self._save_groups(groups)

    def add_group_member(self, name: str, member: str) -> None:
        groups = self.groups()
        if name not in groups:
            raise KeyStoreError(f"no group named {name!r}")
        groups[name] = self._verified_members(groups[name] + [member])
        self._save_groups(groups)

    def _verified_members(self, members: list[str]) -> list[str]:
        unique = list(dict.fromkeys(members))  # de-duplicate, keep order
        if not unique:
            raise KeyStoreError("a group needs at least one member")
        contacts = self.contacts()
        unknown = [m for m in unique if m not in contacts]
        if unknown:
            raise KeyStoreError(f"not verified contacts: {', '.join(unknown)}")
        return unique

    # --- file helpers ---------------------------------------------------------

    def _save_contacts(self, contacts: dict[str, PublicIdentity]) -> None:
        data = {name: key.hex() for name, key in sorted(contacts.items())}
        self._write(self._CONTACTS, json.dumps(data, indent=2).encode())

    def _save_groups(self, groups: dict[str, list[str]]) -> None:
        self._write(self._GROUPS, json.dumps(groups, indent=2, sort_keys=True).encode())

    def _read(self, name: str) -> bytes:
        try:
            return (self.home / name).read_bytes()
        except FileNotFoundError as exc:
            raise KeyStoreError(f"no Chatty identity in {self.home}; run 'chatty init'") from exc

    def _load_json(self, name: str) -> Any:
        try:
            return json.loads(self._read(name))
        except ValueError as exc:
            raise KeyStoreError(f"{name} is corrupt") from exc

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
