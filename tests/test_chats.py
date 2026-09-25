import json

import pytest

from chatty.chats import MAX_TEXT, ChatBody, Conversation, DirectChat, GroupChat
from chatty.protocol import Message, ProtocolError


class TestChatBody:
    @pytest.mark.parametrize("group", [None, "friends"])
    def test_roundtrip(self, group):
        body = ChatBody(text="hello 👋", group=group)
        assert ChatBody.decode(body.encode()) == body

    @pytest.mark.parametrize("text", ["", "x" * (MAX_TEXT + 1), "\x1b[31mred", "two\nlines"])
    def test_invalid_text_rejected(self, text):
        with pytest.raises(ProtocolError):
            ChatBody(text=text, group=None)

    @pytest.mark.parametrize(
        "raw",
        [
            b"not json",
            b'{"text": "hi"}',
            b'{"text": "hi", "group": null, "extra": 1}',
            b'{"text": "hi", "group": "Bad Name"}',
            b'{"text": 5, "group": null}',
        ],
    )
    def test_malformed_body_rejected(self, raw):
        with pytest.raises(ProtocolError):
            ChatBody.decode(raw)

    def test_chat_body_is_not_a_wire_message(self):
        # A chat body only ever travels encrypted; it must not parse as a message.
        with pytest.raises(ProtocolError):
            Message.decode(json.dumps({"type": "chat", "text": "hi", "group": None}).encode())


class TestConversations:
    def test_direct_chat(self):
        chat = DirectChat("bob")
        assert chat.recipients() == ["bob"]
        assert chat.group is None
        assert str(chat) == "bob"

    def test_group_chat(self):
        chat = GroupChat("friends", ["bob", "carol"])
        assert chat.recipients() == ["bob", "carol"]
        assert chat.group == "friends"

    def test_group_needs_members(self):
        with pytest.raises(ValueError):
            GroupChat("empty", [])

    def test_conversations_are_polymorphic(self):
        chats: list[Conversation] = [DirectChat("bob"), GroupChat("friends", ["bob", "carol"])]
        assert [c.recipients() for c in chats] == [["bob"], ["bob", "carol"]]
        with pytest.raises(TypeError):
            Conversation("abstract")
