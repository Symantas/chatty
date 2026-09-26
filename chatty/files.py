"""Encrypted file sharing.

A file travels as a series of ``FilePart``s, each inside an ordinary
encrypted chat message, so padding, acknowledgements, delivery warnings and
re-keying all apply. ``OutgoingFile`` reads a file into parts; a
``FileInbox`` checks the parts that arrive and saves the file.

Whatever a friend sends is checked before it touches the disk: the name is
reduced to a plain file name in one folder, sizes and the number of parts
must add up, the file is written to a private temporary file (not kept in
memory) and only gets its name once its SHA-256 matches. Nothing is ever
overwritten, opened or made executable.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import hmac
import os
import re
import shutil
import stat
import tempfile
from collections import OrderedDict
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, Iterator

from .protocol import Blob, Int, Optional, ProtocolError, Record, Text, spec

if TYPE_CHECKING:
    from .client import ClientListener

CHUNK_SIZE = 20 * 1024  # file bytes per message: with base64 and the longest name, fits the largest padding
MAX_NAME = 200
MAX_WIRE_SIZE = 2**32  # what a part may claim; receivers have limits of their own (MAX_FILE_SIZE)
MAX_FILE_SIZE = 25 * 2**20  # the default limit for files sent and received
MAX_TRANSFERS = 3  # files each friend may be sending you at once
TRANSFER_TIMEOUT = 60.0  # seconds without a part before an unfinished file is discarded
KEEP_FREE = 2**30  # disk space never filled by received files
REMEMBERED = 1000  # files saved, remembered so that one sent again is not saved twice

MAX_SAVED_NAME, MAX_SAVED_BYTES = 120, 200  # characters, and UTF-8 bytes (file systems allow 255)
_NOT_IN_NAMES = set('<>:"|?*')  # Windows refuses these
_DEVICES = {"CON", "PRN", "AUX", "NUL", *(f"{port}{n}" for port in ("COM", "LPT") for n in range(1, 10))}


class FileError(Exception):
    """A file cannot be sent or saved; the message says why."""


@dataclasses.dataclass(frozen=True)
class FilePart(Record):
    """One chunk of a file, sent in order. Each part repeats what the whole
    transfer is (``transfer`` id, ``name``, ``size``, ``count`` of parts), and
    the last one carries the SHA-256 ``digest`` of the whole file.

    A part must have exactly the shape its ``size`` gives it, so a sender
    cannot claim one size and send another amount of data.
    """

    transfer: bytes = spec(Blob(size=16))
    name: str = spec(Text(max_len=MAX_NAME))
    size: int = spec(Int(1, MAX_WIRE_SIZE))
    index: int = spec(Int(0, MAX_WIRE_SIZE))
    count: int = spec(Int(1, MAX_WIRE_SIZE))
    data: bytes = spec(Blob(max_size=CHUNK_SIZE))
    digest: bytes | None = spec(Optional(Blob(size=32)))

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.count != -(-self.size // CHUNK_SIZE):
            raise ProtocolError("the number of parts does not match the size")
        if self.index >= self.count:
            raise ProtocolError("part beyond the last one")
        if len(self.data) != min(CHUNK_SIZE, self.size - self.index * CHUNK_SIZE):
            raise ProtocolError("part of the wrong size")
        if (self.digest is not None) != self.last:
            raise ProtocolError("the last part, and only it, carries the digest")

    @property
    def last(self) -> bool:
        return self.index == self.count - 1


def safe_name(name: str) -> str:
    """The name to save a file under, whatever name a friend sent.

    Only the last component of a path is kept, so it stays in the folder
    it is saved to. Control and format characters (which could hide the
    real extension) are dropped, and so are leading dots (hidden files,
    ".."), trailing dots and spaces, and characters Windows refuses. Long
    names are shortened, keeping the extension.
    """
    name = re.split(r"[/\\]", name)[-1]
    name = "".join(c for c in name if c.isprintable() and c not in _NOT_IN_NAMES).strip(" .")
    suffix = Path(name).suffix if name else ""
    if len(suffix) > 16:  # not an extension worth keeping
        suffix = ""
    stem = name[:len(name) - len(suffix)]
    while len(stem + suffix) > MAX_SAVED_NAME or len((stem + suffix).encode()) > MAX_SAVED_BYTES:
        stem = stem[:-1]
    stem = stem.rstrip(" .") or "file"
    if stem.split(".")[0].upper() in _DEVICES:
        stem = "_" + stem
    return stem + suffix


def human_size(size: int) -> str:
    if size < 1024:
        return f"{size} bytes"
    for unit in ("KB", "MB", "GB"):
        size /= 1024
        if size < 1024 or unit == "GB":
            return f"{size:.1f} {unit}"


def file_saved(name: str, size: int, path: Path) -> str:
    return f"sent {name} ({human_size(size)}) → saved to {path}"


# --- sending ------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class OutgoingFile:
    """A file you are about to send: checked first, then read part by part."""

    path: Path
    name: str
    size: int

    @classmethod
    def open(cls, path: Path, max_size: int = MAX_FILE_SIZE) -> OutgoingFile:
        try:
            info = path.stat()
        except OSError as exc:
            raise FileError(f"cannot read {path}: {exc.strerror}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise FileError(f"{path} is not a file")
        if not info.st_size:
            raise FileError(f"{path} is empty")
        name = safe_name(path.name)
        if info.st_size > max_size:
            raise FileError(f"{name} is {human_size(info.st_size)}; you can send files up to {human_size(max_size)}")
        return cls(path, name, info.st_size)

    def parts(self) -> Iterator[FilePart]:
        """The file's parts, read as they are sent: the file is never all in memory."""
        transfer = os.urandom(16)
        count = -(-self.size // CHUNK_SIZE)
        digest = hashlib.sha256()
        # Unbuffered: each part is read from the file when it is sent. A buffer (Windows',
        # or Python 3.14's of 128 KiB) would read ahead, and not notice the file change.
        with open(self.path, "rb", buffering=0) as file:
            for index in range(count):
                data = file.read(min(CHUNK_SIZE, self.size - index * CHUNK_SIZE))
                if len(data) != min(CHUNK_SIZE, self.size - index * CHUNK_SIZE):
                    raise FileError(f"{self.name} changed while it was being sent")
                digest.update(data)
                last = index == count - 1
                yield FilePart(transfer=transfer, name=self.name, size=self.size, index=index, count=count,
                               data=data, digest=digest.digest() if last else None)


# --- receiving ----------------------------------------------------------------------

@dataclasses.dataclass
class _Transfer:
    """A file being received: its first part says what it is."""

    first: FilePart
    temp: Path
    file: BinaryIO
    timer: asyncio.TimerHandle
    digest: Any = dataclasses.field(default_factory=hashlib.sha256)
    received: int = 0  # parts

    @property
    def name(self) -> str:
        return safe_name(self.first.name)


class FileInbox:
    """Saves the files friends send into ``folder`` (made, private, at the first one).

    Call ``receive`` only with parts from verified contacts; it tells
    ``listener`` about every file saved (``on_file``) or refused. At most
    ``max_transfers`` files per friend are received at once, none larger
    than ``max_size`` or leaving less than ``keep_free`` bytes free on the
    disk, and an unfinished one is discarded after ``timeout`` seconds
    without a new part.

    A friend's Chatty sends a file again when it did not get the
    confirmation that it arrived: one already saved is not saved twice, and
    one that starts over (its first part again) replaces what arrived of it.
    """

    def __init__(self, folder: Path, listener: ClientListener, *, max_size: int = MAX_FILE_SIZE,
                 max_transfers: int = MAX_TRANSFERS, timeout: float = TRANSFER_TIMEOUT, keep_free: int = KEEP_FREE):
        self._folder = Path(folder)
        self._listener = listener
        self._max_size = max_size
        self._max_transfers = max_transfers
        self._timeout = timeout
        self._keep_free = keep_free
        self._transfers: dict[tuple[str, bytes], _Transfer] = {}  # by (sender, transfer id)
        self._saved: OrderedDict[tuple[str, bytes], None] = OrderedDict()  # the latest files saved

    def receive(self, sender: str, part: FilePart, group: str | None) -> bool:
        """Take one part. True when the sender may stop sending this file: it
        was saved, or refused as a whole, now or before."""
        key = (sender, part.transfer)
        if key in self._saved:
            return part.index == 0  # sent again, but saved already
        transfer = self._transfers.get(key)
        if transfer is not None and part.index == 0:  # sent again from the start
            self._close(self._transfers.pop(key))
            transfer = None
        if transfer is None:
            if part.index:
                return False  # the rest of a file refused (and reported) or discarded before
            try:
                transfer = self._transfers[key] = self._start(key, part)
            except (FileError, OSError) as exc:
                self._refused(sender, safe_name(part.name), exc)
                return True
        try:
            path = self._add(key, transfer, part)
        except (FileError, OSError) as exc:
            self._drop(key, exc)  # damaged on the way: sent again, it may arrive whole
            return False
        if path is None:
            return False
        del self._transfers[key]
        self._saved[key] = None
        if len(self._saved) > REMEMBERED:
            self._saved.popitem(last=False)
        self._listener.on_file(sender, path.name, part.size, path, group)
        return True

    def discard(self, reason: str, sender: str | None = None) -> None:
        """Discard the unfinished files of ``sender`` (or everyone's), saying why."""
        for key in [key for key in self._transfers if sender in (None, key[0])]:
            self._drop(key, reason)

    def _start(self, key: tuple[str, bytes], part: FilePart) -> _Transfer:
        sender = key[0]
        if part.size > self._max_size:
            raise FileError(f"it is {human_size(part.size)}, more than the {human_size(self._max_size)} you accept")
        if sum(1 for other, _ in self._transfers if other == sender) >= self._max_transfers:
            raise FileError(f"{sender} is already sending you {self._max_transfers} files")
        self._folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self._folder, 0o700)
        free = shutil.disk_usage(self._folder).free
        if part.size > free - self._keep_free:
            raise FileError(f"only {human_size(free)} of disk space is free, and {human_size(self._keep_free)} "
                            f"is kept free")
        fd, temp = tempfile.mkstemp(dir=self._folder, prefix=".chatty-", suffix=".part")  # mode 0600
        return _Transfer(part, Path(temp), os.fdopen(fd, "wb"), self._countdown(key))

    def _countdown(self, key: tuple[str, bytes]) -> asyncio.TimerHandle:
        return asyncio.get_running_loop().call_later(self._timeout, self._expired, key)

    def _add(self, key: tuple[str, bytes], transfer: _Transfer, part: FilePart) -> Path | None:
        """Write one part; returns where the file was saved after the last part."""
        first = transfer.first
        if (part.name, part.size, part.count) != (first.name, first.size, first.count):
            raise FileError("its parts do not belong together")
        if part.index != transfer.received:
            raise FileError("a part of it is missing")
        transfer.file.write(part.data)
        transfer.digest.update(part.data)
        transfer.received += 1
        transfer.timer.cancel()
        if not part.last:
            transfer.timer = self._countdown(key)
            return None
        transfer.file.close()
        if not hmac.compare_digest(transfer.digest.digest(), part.digest):
            raise FileError("it was damaged on the way (its checksum does not match)")
        path = self._reserve(transfer.name)
        try:
            os.replace(transfer.temp, path)
        except OSError:
            path.unlink(missing_ok=True)
            raise
        return path

    def _reserve(self, name: str) -> Path:
        """A new, empty file named ``name`` or "stem (n).ext": never one that exists."""
        stem, suffix = Path(name).stem, Path(name).suffix
        for n in range(1000):
            path = self._folder / (f"{stem} ({n}){suffix}" if n else name)
            if os.path.lexists(path):  # Windows' O_EXCL follows a symlink to nowhere, and makes its target
                continue
            try:
                os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))  # also refuses symlinks
            except FileExistsError:
                continue
            return path
        raise FileError(f"there are too many files named {name} already")

    def _expired(self, key: tuple[str, bytes]) -> None:
        self._drop(key, f"nothing more arrived for {self._timeout:g} s")

    def _drop(self, key: tuple[str, bytes], reason: object) -> None:
        transfer = self._transfers.pop(key)
        self._close(transfer)
        self._refused(key[0], transfer.name, reason)

    @staticmethod
    def _close(transfer: _Transfer) -> None:
        """Stop receiving ``transfer``, and delete what arrived of it."""
        transfer.timer.cancel()
        transfer.file.close()
        transfer.temp.unlink(missing_ok=True)

    def _refused(self, sender: str, name: str, reason: object) -> None:
        self._listener.on_notice(f"did not save {name} from {sender}: {reason}")
