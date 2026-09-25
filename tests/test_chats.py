import json

import pytest

from chatty.chats import MAX_TEXT, PADDED_SIZES, ChatBody, Conversation, DirectChat, GroupChat, pad, unpad
from chatty.crypto import TAG_SIZE
from chatty.protocol import MAX_CIPHERTEXT, Message, ProtocolError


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

    def test_ack_roundtrip(self):
        ack = ChatBody(kind="ack", acked=41, prev_sent=7)
        assert ChatBody.decode(ack.encode()) == ack
        assert ack.text is None and ack.group is None

    def test_accounting_fields_default_to_absent(self):
        body = ChatBody(text="hi", group=None)
        assert (body.kind, body.acked, body.prev_sent) == ("text", None, None)

    @pytest.mark.parametrize("fields", [
        {"kind": "text", "text": None},               # text messages need text
        {"kind": "ack", "text": "hi"},                # acks carry no text...
        {"kind": "ack", "group": "friends"},          # ...and belong to no conversation
        {"kind": "read", "text": "hi"},               # unknown kind
        {"kind": "", "text": "hi"},
        {"text": "hi", "acked": -1},
        {"text": "hi", "acked": True},
        {"text": "hi", "acked": 2**64},
        {"text": "hi", "prev_sent": -1},
        {"text": "hi", "prev_sent": "3"},
    ])
    def test_invalid_accounting_rejected(self, fields):
        with pytest.raises(ProtocolError):
            ChatBody(**fields)

    def test_decoding_needs_every_field(self):
        full = ChatBody(text="hi", group=None).to_json()
        for missing in full:
            with pytest.raises(ProtocolError):
                ChatBody.from_json({k: v for k, v in full.items() if k != missing})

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


class TestPadding:
    """Every encrypted body is padded, so the relay only learns a size bucket."""

    @pytest.mark.parametrize("size", [0, 1, 100, 255, 256, 1000, 5000, PADDED_SIZES[-1] - 1])
    def test_roundtrip_lands_on_the_smallest_fitting_bucket(self, size):
        data = bytes(range(256)) * (size // 256) + b"x" * (size % 256)
        padded = pad(data)
        assert len(padded) == min(b for b in PADDED_SIZES if b > size)
        assert unpad(padded) == data

    def test_bucket_boundaries(self):
        # The 0x80 marker needs one byte, so a bucket holds at most bucket-1 bytes.
        small, next_up = PADDED_SIZES[0], PADDED_SIZES[1]
        assert len(pad(b"a" * (small - 1))) == small
        assert len(pad(b"a" * small)) == next_up

    def test_too_large_to_pad(self):
        with pytest.raises(ValueError):
            pad(b"a" * PADDED_SIZES[-1])

    def test_largest_bucket_fits_the_wire_limit(self):
        assert PADDED_SIZES[-1] + TAG_SIZE == MAX_CIPHERTEXT

    @pytest.mark.parametrize("padded", [
        b"",                                    # empty
        b"hi\x80" + b"\x00" * 252,              # 255 bytes: not a bucket size
        b"hi" + b"\x00" * 254,                  # no 0x80 marker
        b"hi\x80" + b"\x00" * 252 + b"\x01",    # non-zero byte after the marker
        b"hi\x80" + b"\x00" * 1021,             # a larger bucket than needed
        b"\x00" * 256,                          # all zeros
        b"hi\x80" + b"\x00" * 254,              # 257 bytes
    ], ids=["empty", "not-a-bucket", "no-marker", "junk-after-marker", "oversized-bucket", "all-zero", "257-bytes"])
    def test_malformed_padding_rejected(self, padded):
        with pytest.raises(ProtocolError):
            unpad(padded)

    def test_more_than_the_largest_bucket_is_a_protocol_error(self):
        with pytest.raises(ProtocolError):
            unpad(b"a" * PADDED_SIZES[-1] + b"\x80")

    def test_short_texts_pad_to_the_same_size(self):
        sizes = {len(pad(ChatBody(text=t, group=None).encode())) for t in ("k", "see you at eight, bring the cake")}
        assert sizes == {PADDED_SIZES[0]}

    def test_longest_possible_body_still_fits(self):
        # JSON escapes every 4-byte UTF-8 character as a 12-byte surrogate pair.
        body = ChatBody(text="\U0001f600" * MAX_TEXT, group="g" * 32, acked=2**64 - 1, prev_sent=2**64)
        assert len(pad(body.encode())) == PADDED_SIZES[-1]
