"""Conversations and the (encrypted) body of a chat message."""

from __future__ import annotations

import dataclasses
from abc import ABC, abstractmethod

from .protocol import USERNAME, Optional, Record, Text, spec

MAX_TEXT = 2000


@dataclasses.dataclass(frozen=True)
class ChatBody(Record):
    """What is inside each encrypted message. The relay never sees this.

    The group name travels inside the ciphertext, so the relay cannot even
    learn which groups exist. Text is validated like every protocol field, so a
    friend cannot inject terminal escape sequences into your screen.
    """

    text: str = spec(Text(max_len=MAX_TEXT))
    group: str | None = spec(Optional(USERNAME))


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
