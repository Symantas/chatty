"""The backlog: what you sent that has not reached everyone yet, kept on disk.

A message or file waits here until each recipient's Chatty confirms it
arrived, so nothing you write is lost when the relay or your friend is
offline, or when you quit or your computer restarts first. The client
sends it (again) whenever it gets a session with that friend.

Layout of the backlog folder (``~/.chatty/backlog``, mode 0700, files 0600)::

    <id>.item   one message or file: who still waits for it and what it is
    <id>.data   a file's contents, as it was when you sent it

Everything is encrypted with ChaCha20-Poly1305 under a key derived from your
identity (so only your unlocked Chatty can read it), and bound to its id, so
a file cannot be edited, swapped for another or cut short unnoticed. A file's
contents are sealed in parts of ``CHUNK_SIZE``, each bound to its position,
with a key of its own. Someone who can write your files can still delete a
waiting message or put back one already sent; the first means it is never
sent, the second that it is sent again, and a friend's Chatty shows a message
it already has only once.

A recipient is removed from an item once they confirmed it; the item is
deleted once nobody waits for it any more.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import shutil
import time
from pathlib import Path
from typing import Any, Iterator, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .chats import MAX_TEXT
from .crypto import TAG_SIZE, CryptoError, PublicIdentity
from .files import CHUNK_SIZE, KEEP_FREE, MAX_NAME, FileError, FilePart, OutgoingFile, human_size
from .protocol import USERNAME, ProtocolError, Text

MAX_ITEMS = 1000  # waiting for each friend
MAX_BYTES = 512 * 2**20  # of files waiting, in all
ID_SIZE = 16
_ITEM_DOMAIN = b"chatty/backlog/item/v1"
_DATA_DOMAIN = b"chatty/backlog/data/v1"
_NONCE = 12
_FIELDS = {"seq", "created", "to", "group", "text", "file"}
_FILE_FIELDS = {"name", "size", "key"}


class BacklogError(Exception):
    """Something cannot be saved or read back; the message says why."""


@dataclasses.dataclass(frozen=True)
class SavedFile:
    name: str
    size: int
    key: bytes  # seals this file's contents

    @property
    def count(self) -> int:
        return -(-self.size // CHUNK_SIZE)


@dataclasses.dataclass
class Item:
    """A message or file, and who still waits for it (with the key it was written for)."""

    id: bytes
    seq: int  # the order it was sent in
    created: float  # Unix time
    to: dict[str, PublicIdentity]
    group: str | None
    text: str | None = None
    file: SavedFile | None = None

    def to_json(self) -> dict[str, Any]:
        file = self.file and {"name": self.file.name, "size": self.file.size, "key": self.file.key.hex()}
        return {"seq": self.seq, "created": self.created, "to": {n: k.hex() for n, k in sorted(self.to.items())},
                "group": self.group, "text": self.text, "file": file}

    @classmethod
    def from_json(cls, item_id: bytes, data: Any) -> Item:
        if not isinstance(data, dict) or data.keys() != _FIELDS:
            raise ValueError("unexpected fields")
        seq, created, to, group, text, file = (data[k] for k in ("seq", "created", "to", "group", "text", "file"))
        if type(seq) is not int or seq < 0 or type(created) not in (int, float):
            raise ValueError("bad order or time")
        if not isinstance(to, dict) or not to:
            raise ValueError("no recipients")
        for name in to:
            USERNAME.validate("recipient", name)
        if group is not None:
            USERNAME.validate("group", group)
        if (text is None) == (file is None):
            raise ValueError("neither text nor file")
        if text is not None:
            Text(MAX_TEXT).validate("text", text)
        saved = None
        if file is not None:
            if not isinstance(file, dict) or file.keys() != _FILE_FIELDS:
                raise ValueError("bad file")
            Text(MAX_NAME).validate("name", file["name"])
            if type(file["size"]) is not int or file["size"] < 1:
                raise ValueError("bad file size")
            key = bytes.fromhex(file["key"])
            if len(key) != 32:
                raise ValueError("bad file key")
            saved = SavedFile(file["name"], file["size"], key)
        return cls(item_id, seq, created, {n: PublicIdentity.from_hex(k) for n, k in to.items()}, group, text, saved)


class Backlog:
    """The messages and files in ``folder`` waiting to be delivered, sealed under ``key``."""

    def __init__(self, folder: Path, key: bytes, *, max_items: int = MAX_ITEMS, max_bytes: int = MAX_BYTES,
                 keep_free: int = KEEP_FREE):
        self._folder = Path(folder)
        self._aead = ChaCha20Poly1305(key)
        self._max_items = max_items
        self._max_bytes = max_bytes
        self._keep_free = keep_free
        self._items: dict[bytes, Item] = {}
        self.problems: list[str] = []  # saved files that could not be read, for the user
        self._load()

    # --- reading ------------------------------------------------------------------

    def _load(self) -> None:
        if not self._folder.is_dir():
            return
        for path in sorted(self._folder.glob("*.item")):
            try:
                item_id = bytes.fromhex(path.stem)
                if len(item_id) != ID_SIZE:
                    raise ValueError("bad name")
                sealed = path.read_bytes()
                plain = self._aead.decrypt(sealed[:_NONCE], sealed[_NONCE:], _ITEM_DOMAIN + item_id)
                item = Item.from_json(item_id, json.loads(plain))
                if item.file and not self._data(item_id).is_file():
                    raise ValueError("its contents are missing")
            except (OSError, ValueError, TypeError, InvalidTag, CryptoError, ProtocolError) as exc:
                reason = "it was changed or damaged" if isinstance(exc, InvalidTag) else str(exc) or type(exc).__name__
                self.problems.append(f"a saved message ({path.name}) cannot be read and will not be sent: {reason}")
                continue
            self._items[item_id] = item

    def pending(self, peer: str) -> list[Item]:
        """What waits for ``peer``, in the order it was sent."""
        return sorted((i for i in self._items.values() if peer in i.to), key=lambda i: i.seq)

    def peers(self) -> set[str]:
        return {peer for item in self._items.values() for peer in item.to}

    def waiting(self) -> dict[str, int]:
        """How many messages and files wait for each friend."""
        return {peer: len(self.pending(peer)) for peer in sorted(self.peers())}

    def parts(self, item: Item) -> Iterator[FilePart]:
        """The parts of a saved file, read and checked as they are sent."""
        saved = item.file
        digest = hashlib.sha256()
        aead = ChaCha20Poly1305(saved.key)
        try:
            with open(self._data(item.id), "rb") as file:
                for index in range(saved.count):
                    size = min(CHUNK_SIZE, saved.size - index * CHUNK_SIZE)
                    sealed = file.read(size + TAG_SIZE)
                    try:
                        data = aead.decrypt(index.to_bytes(_NONCE, "big"), sealed, _DATA_DOMAIN + item.id)
                    except InvalidTag:
                        raise BacklogError(f"the saved copy of {saved.name} was changed or damaged") from None
                    digest.update(data)
                    last = index == saved.count - 1
                    yield FilePart(transfer=item.id, name=saved.name, size=saved.size, index=index,
                                   count=saved.count, data=data, digest=digest.digest() if last else None)
        except OSError as exc:
            raise BacklogError(f"cannot read the saved copy of {saved.name}: {exc.strerror or exc}") from exc

    # --- changing -------------------------------------------------------------------

    def add_text(self, to: Mapping[str, PublicIdentity], group: str | None, text: str) -> Item:
        item = self._new(to, group, text=text)
        self._save(item)
        return item

    def add_file(self, to: Mapping[str, PublicIdentity], group: str | None, outgoing: OutgoingFile) -> Item:
        """Save a copy of the file (as it is now), sealed, to send it from."""
        waiting = sum(i.file.size for i in self._items.values() if i.file)
        if waiting + outgoing.size > self._max_bytes:
            raise BacklogError(f"files of {human_size(waiting)} already wait to be sent; "
                               f"at most {human_size(self._max_bytes)} can wait")
        try:
            self._make_folder()
            free = shutil.disk_usage(self._folder).free
        except OSError as exc:
            raise BacklogError(f"cannot save the backlog in {self._folder}: {exc.strerror or exc}") from exc
        if outgoing.size > free - self._keep_free:
            raise BacklogError(f"only {human_size(free)} of disk space is free, and "
                               f"{human_size(self._keep_free)} is kept free")
        item = self._new(to, group, file=SavedFile(outgoing.name, outgoing.size, os.urandom(32)))
        aead = ChaCha20Poly1305(item.file.key)
        target = self._data(item.id)
        tmp = target.with_name(target.name + ".tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as out, open(outgoing.path, "rb", buffering=0) as source:
                for index in range(item.file.count):
                    size = min(CHUNK_SIZE, outgoing.size - index * CHUNK_SIZE)
                    data = source.read(size)
                    if len(data) != size or (index == item.file.count - 1 and source.read(1)):
                        raise FileError(f"{outgoing.name} changed while it was being saved")
                    out.write(aead.encrypt(index.to_bytes(_NONCE, "big"), data, _DATA_DOMAIN + item.id))
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, target)
            self._save(item)
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            target.unlink(missing_ok=True)
            raise BacklogError(f"cannot save a copy of {outgoing.name}: {exc.strerror or exc}") from exc
        except (FileError, BacklogError):
            tmp.unlink(missing_ok=True)
            target.unlink(missing_ok=True)
            raise
        return item

    def delivered(self, peer: str, item_id: bytes) -> Item | None:
        """``peer`` confirmed ``item_id``: they no longer wait for it. Returns the item, if they did."""
        item = self._items.get(item_id)
        if item is None or peer not in item.to:
            return None
        del item.to[peer]
        self._save(item)
        return item

    def drop(self, peer: str, items: list[Item] | None = None) -> int:
        """Give up sending ``items`` (default: all) to ``peer``; returns how many there were."""
        dropped = 0
        for item in list(self.pending(peer) if items is None else items):
            if peer in item.to:
                del item.to[peer]
                self._save(item)
                dropped += 1
        return dropped

    def _new(self, to: Mapping[str, PublicIdentity], group: str | None, **what: Any) -> Item:
        full = [peer for peer in to if len(self.pending(peer)) >= self._max_items]
        if full:
            raise BacklogError(f"{self._max_items} messages already wait for {', '.join(full)}")
        seq = max((i.seq for i in self._items.values()), default=-1) + 1
        return Item(os.urandom(ID_SIZE), seq, time.time(), dict(to), group, **what)

    def _save(self, item: Item) -> None:
        """Write ``item``, or delete it once nobody waits for it."""
        if not item.to:
            self._items.pop(item.id, None)
            self._path(item.id).unlink(missing_ok=True)
            self._data(item.id).unlink(missing_ok=True)
            return
        nonce = os.urandom(_NONCE)
        plain = json.dumps(item.to_json(), separators=(",", ":")).encode()
        try:
            self._make_folder()
            _write(self._path(item.id), nonce + self._aead.encrypt(nonce, plain, _ITEM_DOMAIN + item.id))
        except OSError as exc:
            raise BacklogError(f"cannot save the backlog in {self._folder}: {exc.strerror or exc}") from exc
        self._items[item.id] = item

    def _make_folder(self) -> None:
        self._folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self._folder, 0o700)

    def _path(self, item_id: bytes) -> Path:
        return self._folder / f"{item_id.hex()}.item"

    def _data(self, item_id: bytes) -> Path:
        return self._folder / f"{item_id.hex()}.data"


def _write(target: Path, data: bytes) -> None:
    """Write atomically with owner-only permissions."""
    tmp = target.with_name(target.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, target)
