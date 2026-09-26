"""Encrypted file sharing: the file parts inside ChatBody, file names, the
receiving inbox and its limits, and whole transfers between clients."""

import asyncio
import dataclasses
import hashlib
import json
import os
import time

import pytest

from test_client import FAST, HOST, TIMEOUT, DropNextRelay, Recorder, network, run, until

from chatty.chats import PADDED_SIZES, ChatBody, DirectChat, GroupChat, pad
from chatty.client import ChattyClient, ClientError, ClientListener
from chatty.crypto import Identity
from chatty.files import CHUNK_SIZE, MAX_NAME, FileError, FileInbox, FilePart, OutgoingFile, human_size, safe_name
from chatty.protocol import ProtocolError

WAIT = 5  # seconds; an upper bound, not a sleep

TRANSFER = bytes(range(16))


def parts_of(data, name="photo.jpg", transfer=TRANSFER):
    """The parts a sender makes of ``data``, built by hand."""
    count = -(-len(data) // CHUNK_SIZE)
    digest = hashlib.sha256(data).digest()
    return [
        FilePart(transfer=transfer, name=name, size=len(data), index=i, count=count,
                 data=data[i * CHUNK_SIZE:(i + 1) * CHUNK_SIZE], digest=digest if i == count - 1 else None)
        for i in range(count)
    ]


# --- on the wire (inside the encryption) ----------------------------------------------

def test_a_file_part_travels_in_a_chat_body():
    part = parts_of(b"x" * (CHUNK_SIZE + 5))[1]
    body = ChatBody(kind="file", file=part, group="friends")
    assert ChatBody.decode(body.encode()) == body


def test_the_largest_file_part_fits_the_largest_padding():
    # Every character of the name escaped to 12 bytes in JSON, the longest
    # group name, the largest counters: still one padded message.
    part = FilePart(transfer=TRANSFER, name="\U0001f600" * MAX_NAME, size=2 * CHUNK_SIZE, index=0, count=2,
                    data=os.urandom(CHUNK_SIZE), digest=None)
    body = ChatBody(kind="file", file=part, group="g" * 32, acked=2**64 - 1, prev_sent=2**64)
    assert len(pad(body.encode())) == PADDED_SIZES[-1]


def test_messages_without_a_file_are_encoded_as_before():
    # So a friend with an older Chatty still reads your texts and acks.
    assert json.loads(ChatBody(text="hi").encode()) == {
        "text": "hi", "group": None, "kind": "text", "acked": None, "prev_sent": None,
    }
    with pytest.raises(ProtocolError):  # one encoding per message: absent, never null
        ChatBody.decode(b'{"text":"hi","group":null,"kind":"text","acked":null,"prev_sent":null,"file":null}')


@pytest.mark.parametrize("fields", [
    {"kind": "file"},  # no file
    {"kind": "text", "text": "hi", "file": "part"},  # a file in a text
    {"kind": "ack", "file": "part"},
])
def test_file_messages_and_only_they_carry_a_file(fields):
    fields = {k: parts_of(b"abc")[0] if v == "part" else v for k, v in fields.items()}
    with pytest.raises(ProtocolError):
        ChatBody(**fields)


def replaced(part, **changes):
    fields = {name: getattr(part, name) for name in ("transfer", "name", "size", "index", "count", "data", "digest")}
    return {**fields, **changes}


@pytest.mark.parametrize("changes", [
    {"count": 3},  # 2 chunks' worth of size
    {"count": 1},
    {"size": 3 * CHUNK_SIZE},  # does not match the count
    {"index": 2},  # beyond the last
    {"data": b"x" * (CHUNK_SIZE - 1)},  # a middle chunk is always whole
    {"digest": b"\x00" * 32},  # only the last part carries the digest
    {"transfer": b"short"},
    {"name": "a\x1b[31mb"},  # control characters
    {"name": "x" * (MAX_NAME + 1)},
    {"size": 0},
])
def test_file_parts_that_lie_about_their_shape_are_refused(changes):
    first = parts_of(b"x" * (CHUNK_SIZE + 5))[0]
    with pytest.raises(ProtocolError):
        FilePart(**replaced(first, **changes))


@pytest.mark.parametrize("changes", [
    {"digest": None},  # the last part must carry it
    {"data": b"x" * 6},  # the last part holds exactly the rest
])
def test_the_last_part_must_hold_the_rest_and_the_digest(changes):
    last = parts_of(b"x" * (CHUNK_SIZE + 5))[1]
    with pytest.raises(ProtocolError):
        FilePart(**replaced(last, **changes))


# --- file names ---------------------------------------------------------------------

@pytest.mark.parametrize("sent, saved", [
    ("photo.jpg", "photo.jpg"),
    ("../../.ssh/authorized_keys", "authorized_keys"),
    ("..\\..\\Windows\\evil.bat", "evil.bat"),
    ("/etc/passwd", "passwd"),
    ("C:evil.txt", "Cevil.txt"),
    (".bashrc", "bashrc"),  # never hidden
    ("..", "file"),
    ("...", "file"),
    ("/", "file"),
    ("a\x00b\x1b[31m.txt", "ab[31m.txt"),  # control characters
    ("\u202egpj.exe", "gpj.exe"),  # a right-to-left override would show this as "exe.jpg"
    ("photo\u200b.jpg", "photo.jpg"),  # invisible format characters
    ('a<b>c"d|e?f*g.txt', "abcdefg.txt"),  # not allowed in Windows file names
    ("  report.pdf . . ", "report.pdf"),
    ("CON", "_CON"),  # Windows device names
    ("nul.txt", "_nul.txt"),
    ("résumé 😀.pdf", "résumé 😀.pdf"),
])
def test_file_names_are_neutralised(sent, saved):
    assert safe_name(sent) == saved


@pytest.mark.parametrize("sent", ["x" * 300 + ".jpg", "😀" * 190 + ".jpg", "é" * 199 + "." + "x" * 40])
def test_long_file_names_are_shortened_but_keep_their_extension(sent):
    name = safe_name(sent)
    assert len(name) <= 120 and len(name.encode()) <= 200
    assert name.endswith(".jpg") or "." not in sent[-5:]
    assert name[:5] == sent[:5]


def test_sizes_are_shown_for_people():
    assert [human_size(n) for n in (1, 1023, 1536, 1258291, 25 * 2**20, 3 * 2**30)] == [
        "1 bytes", "1023 bytes", "1.5 KB", "1.2 MB", "25.0 MB", "3.0 GB",
    ]


# --- receiving: the inbox -----------------------------------------------------------

class Shown(ClientListener):
    def __init__(self):
        self.files = []
        self.notices = []

    def on_message(self, sender, text, group):
        raise AssertionError("no messages here")

    def on_notice(self, text):
        self.notices.append(text)

    def on_file(self, sender, name, size, path, group):
        self.files.append((sender, name, size, path, group))


@pytest.fixture
def received(tmp_path):
    return tmp_path / "Downloads" / "chatty"


def inbox_for(folder, **limits):
    shown = Shown()
    return FileInbox(folder, shown, **limits), shown


def everything_in(folder):
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def receive_all(inbox, parts, sender="bob", group=None):
    async def scenario():
        for part in parts:
            inbox.receive(sender, part, group)

    asyncio.run(scenario())


def test_a_whole_file_is_saved_privately(received, private):
    data = os.urandom(2 * CHUNK_SIZE + 123)
    inbox, shown = inbox_for(received)
    receive_all(inbox, parts_of(data), group="friends")
    path = received / "photo.jpg"
    assert shown.files == [("bob", "photo.jpg", len(data), path, "friends")] and shown.notices == []
    assert path.read_bytes() == data
    assert private(path, 0o600)  # yours alone, and never executable
    assert private(received, 0o700)
    assert everything_in(received) == ["photo.jpg"]  # no temporary file left behind


def test_an_existing_folder_is_made_private(received, private):
    received.mkdir(parents=True, mode=0o755)
    inbox, _ = inbox_for(received)
    receive_all(inbox, parts_of(b"data"))
    assert private(received, 0o700)


def test_nothing_is_created_until_a_file_arrives(received):
    inbox_for(received)
    assert not received.exists()


def test_a_saved_file_never_replaces_another(received):
    received.mkdir(parents=True)
    (received / "photo.jpg").write_bytes(b"mine")
    inbox, shown = inbox_for(received)
    receive_all(inbox, parts_of(b"one", transfer=b"1" * 16) + parts_of(b"two", transfer=b"2" * 16))
    assert (received / "photo.jpg").read_bytes() == b"mine"
    assert (received / "photo (1).jpg").read_bytes() == b"one"
    assert (received / "photo (2).jpg").read_bytes() == b"two"
    assert [f[3].name for f in shown.files] == ["photo (1).jpg", "photo (2).jpg"]


def test_a_symlink_in_the_way_is_not_followed(received, tmp_path):
    received.mkdir(parents=True)
    target = tmp_path / "target"
    (received / "photo.jpg").symlink_to(target)
    inbox, _ = inbox_for(received)
    receive_all(inbox, parts_of(b"data"))
    assert not target.exists() and (received / "photo (1).jpg").read_bytes() == b"data"


def test_a_symlink_in_the_way_is_not_followed_where_creating_a_file_follows_it(received, tmp_path, monkeypatch):
    # On Windows, O_CREAT | O_EXCL on a symlink to nowhere creates its target
    # (POSIX refuses): here os.open behaves that way, as on Windows.
    real_open = os.open
    monkeypatch.setattr(os, "open", lambda path, *args, **kwargs: real_open(os.path.realpath(path), *args, **kwargs))
    test_a_symlink_in_the_way_is_not_followed(received, tmp_path)


@pytest.mark.parametrize("name, saved", [
    ("../../../escaped.sh", "escaped.sh"),
    (".profile", "profile"),
    ("..\\..\\evil.bat", "evil.bat"),
])
def test_a_file_name_cannot_escape_the_folder_or_hide(received, tmp_path, name, saved):
    inbox, shown = inbox_for(received)
    receive_all(inbox, parts_of(b"#!/bin/sh\n", name=name))
    assert everything_in(received) == [saved] and shown.files[0][1] == saved
    assert not (tmp_path / "escaped.sh").exists()


def refused(shown, *words):
    return [n for n in shown.notices if "did not save" in n and all(w in n for w in words)]


def test_a_file_over_the_limit_is_refused_before_anything_is_written(received):
    inbox, shown = inbox_for(received, max_size=CHUNK_SIZE)
    receive_all(inbox, parts_of(b"x" * (CHUNK_SIZE + 1)))
    assert refused(shown, "photo.jpg", "bob", "20.0 KB") and len(shown.notices) == 1  # said once
    assert shown.files == [] and not received.exists()


@pytest.mark.parametrize("change", [
    {"size": 3 * CHUNK_SIZE, "count": 3},  # a different size than the first part said
    {"name": "other.jpg"},
    {"index": 2},  # a part is missing
])
def test_parts_that_do_not_belong_together_are_refused_and_cleaned_up(received, change):
    first, second, third = parts_of(os.urandom(3 * CHUNK_SIZE - 1))
    if "index" in change:
        second = third
    else:
        second = FilePart(**{**replaced(second, **change), "data": b"x" * CHUNK_SIZE})
    inbox, shown = inbox_for(received)
    receive_all(inbox, [first, second, third])
    assert refused(shown, "photo.jpg", "bob") and len(shown.notices) == 1
    assert shown.files == [] and everything_in(received) == []


def crafted(*shapes):
    """Parts a malicious sender makes, each of its own (size, index[, name]),
    all of one transfer and with a digest over everything sent, so they
    would check out at the end."""
    parts, digest = [], hashlib.sha256()
    for size, index, *name in shapes:
        count = -(-size // CHUNK_SIZE)
        data = os.urandom(min(CHUNK_SIZE, size - index * CHUNK_SIZE))
        digest.update(data)
        parts.append(FilePart(transfer=TRANSFER, name=name[0] if name else "photo.jpg", size=size, index=index,
                              count=count, data=data, digest=digest.digest() if index == count - 1 else None))
    return parts


def receive_watching_the_disk(inbox, shown, folder, parts):
    """Receive ``parts`` one by one. Returns the most bytes ever on disk and
    how many parts had arrived when the file was refused (None: never)."""
    most, refused_after = 0, None

    async def scenario():
        nonlocal most, refused_after
        for n, part in enumerate(parts, 1):
            inbox.receive("bob", part, None)
            most = max(most, sum(p.stat().st_size for p in folder.iterdir()) if folder.exists() else 0)
            if shown.notices and refused_after is None:
                refused_after = n
                assert everything_in(folder) == []  # cleaned up at once, not when the file ends

    asyncio.run(scenario())
    return most, refused_after


@pytest.mark.parametrize("shapes, refused_at, reason", [
    # Announces 2 parts, then claims 10: unchecked, 10 parts would be written and saved.
    ([(2 * CHUNK_SIZE, 0)] + [(10 * CHUNK_SIZE, i) for i in range(1, 10)], 2, "do not belong together"),
    # The second part again and again: unchecked, as much as the sender likes would be written.
    ([(3 * CHUNK_SIZE, 0)] + [(3 * CHUNK_SIZE, 1)] * 8 + [(3 * CHUNK_SIZE, 2)], 3, "missing"),
])
def test_a_sender_cannot_make_you_write_more_than_the_file_they_announced(received, shapes, refused_at, reason):
    parts = crafted(*shapes)
    inbox, shown = inbox_for(received, max_size=parts[0].size)
    most, refused_after = receive_watching_the_disk(inbox, shown, received, parts)
    assert refused_after == refused_at and refused(shown, "photo.jpg", "bob", reason) and len(shown.notices) == 1
    assert most <= parts[0].size  # never more than announced (and accepted)
    assert shown.files == [] and everything_in(received) == []


@pytest.mark.parametrize("shapes, reason", [
    ([(4 * CHUNK_SIZE, 0), (4 * CHUNK_SIZE, 1, "other.jpg")], "do not belong together"),
    ([(4 * CHUNK_SIZE, 0), (2 * CHUNK_SIZE, 1)], "do not belong together"),  # smaller than announced, done early
    ([(4 * CHUNK_SIZE, 0), (4 * CHUNK_SIZE, 2)], "missing"),  # a part skipped
    ([(4 * CHUNK_SIZE, 0), (4 * CHUNK_SIZE, 3)], "missing"),  # the last part, early
])
def test_a_part_that_does_not_fit_is_refused_as_it_arrives(received, shapes, reason):
    parts = crafted(*shapes, (4 * CHUNK_SIZE, 2), (4 * CHUNK_SIZE, 3))  # the rest, as sent, is ignored
    inbox, shown = inbox_for(received)
    _, refused_after = receive_watching_the_disk(inbox, shown, received, parts)
    assert refused_after == 2 and refused(shown, "photo.jpg", "bob", reason) and len(shown.notices) == 1
    assert shown.files == [] and everything_in(received) == []


def test_a_file_that_does_not_match_its_checksum_is_refused_and_cleaned_up(received):
    *parts, last = parts_of(os.urandom(CHUNK_SIZE + 10))
    last = dataclasses.replace(last, data=bytes(10))  # damaged on the way
    inbox, shown = inbox_for(received)
    receive_all(inbox, [*parts, last])
    assert refused(shown, "photo.jpg", "checksum") and shown.files == []
    assert everything_in(received) == []


def test_a_file_is_refused_if_it_would_fill_the_disk(received):
    # However many files friends send one after another, some space is always left.
    inbox, shown = inbox_for(received, keep_free=2**62)  # more than any disk has
    receive_all(inbox, parts_of(b"x" * (CHUNK_SIZE + 1)))
    assert refused(shown, "photo.jpg", "bob", "free") and len(shown.notices) == 1
    assert shown.files == [] and everything_in(received) == []


def test_each_friend_may_send_only_a_few_files_at_once(received):
    inbox, shown = inbox_for(received, max_transfers=2)
    transfers = [parts_of(b"x" * (CHUNK_SIZE + 1), name=f"{i}.bin", transfer=bytes([i]) * 16) for i in range(3)]
    others = parts_of(b"carol's", name="c.bin", transfer=b"c" * 16)
    receive_all(inbox, [transfers[0][0], transfers[1][0], transfers[2][0], transfers[2][1]])
    receive_all(inbox, others, sender="carol")  # someone else still may
    receive_all(inbox, [transfers[0][1], transfers[1][1]])
    assert refused(shown, "2.bin", "bob") and len(shown.notices) == 1
    assert sorted(f[1] for f in shown.files) == ["0.bin", "1.bin", "c.bin"]
    assert everything_in(received) == ["0.bin", "1.bin", "c.bin"]


def test_a_part_of_an_unknown_transfer_is_ignored(received):
    inbox, shown = inbox_for(received)
    receive_all(inbox, parts_of(b"x" * (CHUNK_SIZE + 1))[1:])  # e.g. the rest of one refused before
    assert shown.notices == shown.files == [] and not received.exists()


def test_an_unfinished_file_is_discarded_after_a_while(received):
    inbox, shown = inbox_for(received, timeout=0.05)

    async def scenario():
        inbox.receive("bob", parts_of(b"x" * (CHUNK_SIZE + 1))[0], None)
        assert len(everything_in(received)) == 1  # the part so far, on disk (not in memory)
        while not shown.notices:
            await asyncio.sleep(0.01)

    asyncio.run(asyncio.wait_for(scenario(), WAIT))
    assert refused(shown, "photo.jpg", "bob", "0.05 s") and everything_in(received) == []


def test_unfinished_files_are_discarded_when_asked(received):
    inbox, shown = inbox_for(received)

    async def scenario():
        for sender, transfer in (("bob", b"1" * 16), ("carol", b"2" * 16), ("bob", b"3" * 16)):
            inbox.receive(sender, parts_of(b"x" * (CHUNK_SIZE + 1), transfer=transfer)[0], None)
        inbox.discard("bob went offline", sender="bob")
        assert len(refused(shown, "bob went offline")) == 2 and len(everything_in(received)) == 1
        inbox.discard("the chat ended")
        assert refused(shown, "carol", "the chat ended") and everything_in(received) == []

    asyncio.run(scenario())


def test_the_file_being_written_is_private(received, private):
    inbox, _ = inbox_for(received)

    async def scenario():
        inbox.receive("bob", parts_of(b"x" * (CHUNK_SIZE + 1))[0], None)
        (temp,) = received.iterdir()
        assert temp.name.startswith(".") and private(temp, 0o600)
        inbox.discard("done")

    asyncio.run(scenario())


# --- sending: reading a file into parts ------------------------------------------------

def test_a_file_is_read_into_parts_with_its_checksum(tmp_path):
    data = os.urandom(2 * CHUNK_SIZE + 7)
    path = tmp_path / "..holiday.jpg"
    path.write_bytes(data)
    outgoing = OutgoingFile.open(path, max_size=len(data))
    assert (outgoing.name, outgoing.size) == ("holiday.jpg", len(data))
    parts = list(outgoing.parts())
    transfer = parts[0].transfer
    assert parts == parts_of(data, name="holiday.jpg", transfer=transfer)
    assert list(outgoing.parts())[0].transfer != transfer  # a fresh id for every transfer


@pytest.mark.parametrize("make, message", [
    (lambda p: None, "cannot read"),
    (lambda p: p.mkdir(), "not a file"),
    (lambda p: p.write_bytes(b""), "empty"),
    (lambda p: p.write_bytes(b"x" * 101), "100 bytes"),
])
def test_only_files_within_the_limit_are_sent(tmp_path, make, message):
    path = tmp_path / "thing"
    make(path)
    with pytest.raises(FileError, match=message):
        OutgoingFile.open(path, max_size=100)


def test_a_file_that_shrinks_while_it_is_sent_is_not_sent_whole(tmp_path):
    path = tmp_path / "log.txt"
    path.write_bytes(b"x" * (CHUNK_SIZE + 10))
    parts = OutgoingFile.open(path, max_size=10**6).parts()
    next(parts)
    path.write_bytes(b"x")
    with pytest.raises(FileError, match="changed"):
        next(parts)


# --- whole transfers between clients, through a relay ------------------------------------

async def join(net, name, folder=None, **options):
    """Like ``Network.join``, with an inbox saving files into ``folder``."""
    listener = Recorder()
    inbox = FileInbox(folder, listener) if folder else None
    contacts = options.pop("contacts", None)
    if contacts is None:
        contacts = {n: i.public for n, i in net.identities.items() if n != name}
    identity = net.identities.setdefault(name, Identity.generate())
    client = ChattyClient(name, identity, contacts, listener, inbox=inbox, **options)
    await client.connect(HOST, net.server.port)
    net._tasks.append(asyncio.create_task(client.run()))
    net.clients[name], net.listeners[name] = client, listener
    return client, listener


def saved_notices(listener):
    return [n for n in listener.notices if "→ saved to" in n]


async def saved(listener, count=1, wait=TIMEOUT):
    async def poll():
        while len(saved_notices(listener)) < count:
            await asyncio.sleep(0.01)

    await asyncio.wait_for(poll(), wait)
    return saved_notices(listener)


def test_a_file_arrives_byte_exact_through_the_relay(tmp_path):
    data = os.urandom(3 * CHUNK_SIZE + 1000)

    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await join(net, "alice", **FAST)
            _, bob_inbox = await join(net, "bob", tmp_path / "bob", **FAST)
            sent = []
            await alice.send_file(DirectChat("bob"), parts_of(data), progress=sent.append)
            assert [p.index for p in sent] == [0, 1, 2, 3]
            (notice,) = await saved(bob_inbox)
            assert notice == f"alice sent photo.jpg (61.0 KB) → saved to {tmp_path / 'bob' / 'photo.jpg'}"
            assert (tmp_path / "bob" / "photo.jpg").read_bytes() == data
            for wire in net.server.seen:  # the relay sees neither the name nor the content
                assert b"photo" not in wire and data[:16] not in wire
            await asyncio.sleep(2 * FAST["confirm_timeout"])  # every part was acknowledged
            assert alice_inbox.notices == [] and bob_inbox.notices == [notice]

    run(scenario())


def test_a_file_to_a_group_reaches_every_member(tmp_path):
    async def scenario():
        async with network("alice", "bob", "carol") as net:
            alice, _ = await join(net, "alice")
            _, bob_inbox = await join(net, "bob", tmp_path / "bob")
            _, carol_inbox = await join(net, "carol", tmp_path / "carol")
            await alice.send_file(GroupChat("friends", ["bob", "carol"]), parts_of(b"minutes", name="notes.txt"))
            await saved(bob_inbox)
            await saved(carol_inbox)
            assert (tmp_path / "bob" / "notes.txt").read_bytes() == b"minutes"
            assert (tmp_path / "carol" / "notes.txt").read_bytes() == b"minutes"

    run(scenario())


def test_the_group_label_of_a_file_reaches_the_listener(tmp_path):
    class Files(Recorder):
        def on_file(self, sender, name, size, path, group):
            self.notices.append((sender, name, group))

    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await join(net, "alice")
            listener = Files()
            bob = ChattyClient("bob", net.identities["bob"], {"alice": net.identities["alice"].public}, listener,
                               inbox=FileInbox(tmp_path, listener))
            await bob.connect(HOST, net.server.port)
            net._tasks.append(asyncio.create_task(bob.run()))
            await alice.send_file(GroupChat("friends", ["bob"]), parts_of(b"x"))
            await until(lambda: ("alice", "photo.jpg", "friends") in listener.notices)
            await bob.close()

    run(scenario())


def test_files_from_strangers_are_ignored(tmp_path):
    async def scenario():
        async with network("alice", "bob") as net:
            _, bob_inbox = await join(net, "bob", tmp_path / "bob")
            mallory, _ = await join(net, "mallory", contacts={"bob": net.identities["bob"].public})
            await mallory.send_file(DirectChat("bob"), parts_of(b"malware", name="invoice.pdf.exe"))
            await bob_inbox.wait_for_notice("mallory")
            await asyncio.sleep(0.2)
            assert saved_notices(bob_inbox) == [] and not (tmp_path / "bob").exists()

    run(scenario())


def test_a_file_over_the_receiver_s_limit_is_refused_and_nothing_is_kept(tmp_path):
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await join(net, "alice")
            listener = Recorder()
            bob = ChattyClient("bob", net.identities["bob"], {"alice": net.identities["alice"].public}, listener,
                               inbox=FileInbox(tmp_path / "bob", listener, max_size=CHUNK_SIZE))
            await bob.connect(HOST, net.server.port)
            net._tasks.append(asyncio.create_task(bob.run()))
            await alice.send_file(DirectChat("bob"), parts_of(b"x" * (CHUNK_SIZE + 1)))
            await listener.wait_for_notice("did not save photo.jpg from alice", "20.0 KB")
            assert not (tmp_path / "bob").exists()
            await bob.close()

    run(scenario())


def test_file_parts_withheld_by_the_relay_are_reported_unconfirmed(tmp_path):
    async def scenario():
        async with network("alice", "bob", server_cls=DropNextRelay) as net:
            alice, alice_inbox = await join(net, "alice", **FAST)
            _, bob_inbox = await join(net, "bob", tmp_path / "bob", **FAST)
            await alice.send(DirectChat("bob"), "hi")
            await bob_inbox.next_message()
            net.server.victim = "alice"
            await alice.send_file(DirectChat("bob"), parts_of(b"x" * (CHUNK_SIZE + 1)))
            await alice_inbox.wait_for_notice("to bob not confirmed delivered")
            assert saved_notices(bob_inbox) == [] and bob_inbox.notices  # a part is missing

    run(scenario())


def test_an_unfinished_file_is_discarded_when_the_chat_ends(tmp_path):
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await join(net, "alice")
            bob, bob_inbox = await join(net, "bob", tmp_path / "bob")
            await alice.send_file(DirectChat("bob"), parts_of(os.urandom(2 * CHUNK_SIZE))[:1])
            await until(lambda: everything_in(tmp_path / "bob"))  # the first part is on disk
            await bob.close()
            assert everything_in(tmp_path / "bob") == []
            assert any("did not save photo.jpg from alice" in n for n in bob_inbox.notices)

    run(scenario())


def test_an_unfinished_file_is_discarded_when_its_sender_is_removed(tmp_path):
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await join(net, "alice")
            contacts = {"alice": net.identities["alice"].public}
            bob, bob_inbox = await join(net, "bob", tmp_path / "bob", contacts=contacts)
            first, second = parts_of(os.urandom(2 * CHUNK_SIZE))
            await alice.send_file(DirectChat("bob"), [first])
            await until(lambda: everything_in(tmp_path / "bob"))
            del contacts["alice"]  # e.g. 'chatty remove-contact alice' in another terminal
            await alice.send_file(DirectChat("bob"), [second])
            await bob_inbox.wait_for_notice("did not save photo.jpg from alice")
            assert everything_in(tmp_path / "bob") == []

    run(scenario())


def test_sending_stops_when_the_recipient_goes_offline(tmp_path):
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await join(net, "alice")
            bob, _ = await join(net, "bob", tmp_path / "bob")
            parts = parts_of(os.urandom(20 * CHUNK_SIZE))
            sent = []
            await alice.send_file(DirectChat("bob"), parts[:2], progress=sent.append)
            await bob.close()
            with pytest.raises(ClientError, match="bob"):
                await asyncio.wait_for(alice.send_file(DirectChat("bob"), parts[2:], progress=sent.append), TIMEOUT)
            assert len(sent) < 6  # stopped at once, not after trying every part
            assert sum("not online" in n for n in alice_inbox.notices) == 1

    run(scenario())


def test_a_large_file_is_paced_under_the_relay_s_rate_limit_while_chat_goes_on(tmp_path):
    # The relay allows 10 messages a second, in bursts of up to 30, and
    # disconnects a client that sends faster. This file takes 40 messages.
    data = os.urandom(40 * CHUNK_SIZE)

    async def scenario():
        async with network("alice", "bob") as net:
            assert (net.server._rate, net.server._burst) == (10.0, 30)  # the real limits
            alice, alice_inbox = await join(net, "alice")
            bob, bob_inbox = await join(net, "bob", tmp_path / "bob")
            sent = []
            sending = asyncio.create_task(alice.send_file(DirectChat("bob"), parts_of(data), progress=sent.append))
            await until(lambda: len(sent) >= 5)
            # The chat goes on in both directions while the file is on its way.
            await asyncio.wait_for(alice.send(DirectChat("bob"), "still here?"), 0.5)
            assert await bob_inbox.next_message() == ("alice", "still here?", None)
            await bob.send(DirectChat("alice"), "yes")
            assert await alice_inbox.next_message() == ("bob", "yes", None)
            assert not sending.done()
            await asyncio.wait_for(sending, 30)
            await saved(bob_inbox, wait=10)
            assert (tmp_path / "bob" / "photo.jpg").read_bytes() == data
            assert not any("rate limit" in n or "disconnected" in n for n in alice_inbox.notices + bob_inbox.notices)

    run(scenario())


def test_files_sent_at_once_share_the_pace(tmp_path):
    # Each file alone keeps to the pace; two at once must not send twice as
    # fast, or a few large files together would break the relay's rate limit.
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await join(net, "alice")
            _, bob_inbox = await join(net, "bob", tmp_path / "bob")
            times = []
            files = [parts_of(os.urandom(7 * CHUNK_SIZE), name=f"{n}.bin", transfer=bytes([n]) * 16) for n in (1, 2)]
            await asyncio.gather(*(
                alice.send_file(DirectChat("bob"), parts, progress=lambda _: times.append(time.monotonic()))
                for parts in files
            ))
            assert len(times) == 14
            assert times[-1] - times[0] >= 13 / ChattyClient.FILE_RATE - 0.05
            await saved(bob_inbox, count=2)
            assert not any("rate limit" in n or "disconnected" in n for n in alice_inbox.notices + bob_inbox.notices)

    run(scenario())
