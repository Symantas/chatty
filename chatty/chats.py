"""Conversations and the (encrypted) body of a chat message."""

from __future__ import annotations

import dataclasses
from abc import ABC, abstractmethod

from .crypto import TAG_SIZE
from .files import FilePart
from .protocol import (
    MAX_CIPHERTEXT,
    MAX_COUNTER,
    USERNAME,
    Blob,
    Int,
    Nested,
    Omittable,
    Optional,
    ProtocolError,
    Record,
    Text,
    spec,
)

MAX_TEXT = 2000

# Plaintext sizes after padding. The last one fills a whole ciphertext, which
# is enough for MAX_TEXT characters even when every one is JSON-escaped.
PADDED_SIZES = (256, 1024, 4096, 16384, MAX_CIPHERTEXT - TAG_SIZE)
_MARKER = b"\x80"


def pad(data: bytes) -> bytes:
    """Pad to the smallest size in ``PADDED_SIZES`` (ISO/IEC 7816-4: 0x80, then zeros).

    Without this the relay would learn the length of every message, and so
    tell a quick "ok" from a long story.
    """
    size = next((s for s in PADDED_SIZES if s > len(data)), None)
    if size is None:
        raise ValueError("too large to pad")
    return data + _MARKER + bytes(size - len(data) - 1)


def unpad(padded: bytes) -> bytes:
    """Strictly undo ``pad``: each message has exactly one valid padding."""
    data = padded.rstrip(b"\x00")[:-1]
    # Comparing with a fresh padding also rejects a missing marker or a needlessly large bucket.
    if len(padded) not in PADDED_SIZES or pad(data) != padded:
        raise ProtocolError("invalid padding")
    return data


@dataclasses.dataclass(frozen=True)
class ChatBody(Record):
    """What is inside each encrypted message. The relay never sees this.

    The group name travels inside the ciphertext, so the relay cannot even
    learn which groups exist. Text is validated like every protocol field, so a
    friend cannot inject terminal escape sequences into your screen.

    The delivery accounting is encrypted too, and padded like everything else,
    so the relay cannot tell an acknowledgement from a chat message:

    * ``kind``: "text" (shown to the user), "file" (one part of a file, in
      ``file``), "got" (the receipt for a whole file: saved or refused, so
      no need to send it again; its ``transfer`` id is the ``id``) or "ack"
      (only accounting).
    * ``acked``: the highest counter received from the peer in this session
      with nothing missing before it; None until something arrived.
    * ``prev_sent``: only in the first message of a session that replaced an
      earlier one: how many messages the sender sent in that earlier session.
    * ``id``: a text's own random id, the same when it is sent again (a saved
      message whose confirmation did not arrive), so it is shown only once.
      A file's ``transfer`` id does the same for files.
    """

    text: str | None = spec(Optional(Text(max_len=MAX_TEXT)), None)
    group: str | None = spec(Optional(USERNAME), None)
    kind: str = spec(Text(max_len=4, pattern="text|ack|file|got"), "text")
    acked: int | None = spec(Optional(Int(0, MAX_COUNTER)), None)
    prev_sent: int | None = spec(Optional(Int(0, MAX_COUNTER + 1)), None)
    file: FilePart | None = spec(Omittable(Nested(FilePart)), None)
    id: bytes | None = spec(Omittable(Blob(size=16)), None)

    def __post_init__(self) -> None:
        super().__post_init__()
        if (self.kind == "text") != (self.text is not None):
            raise ProtocolError("text messages, and only they, carry text")
        if (self.kind == "file") != (self.file is not None):
            raise ProtocolError("file messages, and only they, carry a file")
        if self.kind in ("ack", "got") and self.group is not None:
            raise ProtocolError("an ack or receipt belongs to no conversation")
        if (self.id is not None) != (self.kind == "got") and self.kind != "text":
            raise ProtocolError("a receipt, and besides it only a text, carries an id")


class Conversation(ABC):
    """Something you can send a message to. The client only needs ``recipients``
    and ``group``, so direct and group chats are handled identically."""

    def __init__(self, name: str):
        self.name = name

    @abstractmethod
    def recipients(self) -> list[str]:
        """Usernames that should each receive their own encrypted copy."""

    @property
    def group(self) -> str | None:
        """Group label carried inside the message, or None for a direct chat."""
        return None

    def __str__(self) -> str:
        return self.name


class DirectChat(Conversation):
    def recipients(self) -> list[str]:
        return [self.name]


class GroupChat(Conversation):
    """A group is fan-out over pairwise sessions: there is no shared group key
    that could leak, and each member verifies each sender individually."""

    def __init__(self, name: str, members: list[str]):
        if not members:
            raise ValueError("a group needs at least one member")
        super().__init__(name)
        self.members = tuple(members)

    def recipients(self) -> list[str]:
        return list(self.members)

    @property
    def group(self) -> str:
        return self.name
