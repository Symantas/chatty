"""The backlog: messages and files saved until they are delivered."""

import asyncio
import contextlib
import hashlib
import os

import pytest

from chatty.backlog import Backlog, BacklogError
from chatty.chats import ChatBody, DirectChat, GroupChat
from chatty.client import ChattyClient
from chatty.crypto import Identity
from chatty.files import CHUNK_SIZE, FileInbox, OutgoingFile
from chatty.protocol import ProtocolError
from chatty.server import RelayServer

from test_client import HOST, TIMEOUT, Recorder, network

KEY = bytes(range(32))
BOB, CAROL = Identity.generate().public, Identity.generate().public


@pytest.fixture
def folder(tmp_path):
    return tmp_path / "backlog"


def outgoing(path, data):
    path.write_bytes(data)
    return OutgoingFile.open(path)


# --- the backlog on disk ----------------------------------------------------------------

def test_saved_messages_come_back_in_order_after_a_restart(folder, private):
    backlog = Backlog(folder, KEY)
    first = backlog.add_text({"bob": BOB}, None, "first")
    second = backlog.add_text({"bob": BOB, "carol": CAROL}, "friends", "second")
    again = Backlog(folder, KEY)
    assert again.problems == []
    assert [(i.id, i.text, i.group) for i in again.pending("bob")] == [
        (first.id, "first", None), (second.id, "second", "friends")]
    assert [i.id for i in again.pending("carol")] == [second.id]
    assert again.pending("bob")[0].to == {"bob": BOB}  # with the key it was written for
    assert again.waiting() == {"bob": 2, "carol": 1}
    assert private(folder, 0o700) and all(private(path, 0o600) for path in folder.iterdir())


def test_saved_messages_are_encrypted(folder, tmp_path):
    backlog = Backlog(folder, KEY)
    backlog.add_text({"bob": BOB}, "friends", "the secret plan")
    backlog.add_file({"bob": BOB}, None, outgoing(tmp_path / "plan.txt", b"the secret file"))
    for path in folder.iterdir():
        content = path.read_bytes()
        assert b"secret" not in content and b"bob" not in content and b"plan" not in content


def test_saved_messages_cannot_be_read_with_another_key(folder):
    Backlog(folder, KEY).add_text({"bob": BOB}, None, "hi")
    other = Backlog(folder, bytes(32))
    assert other.peers() == set() and len(other.problems) == 1
    assert "cannot be read and will not be sent: it was changed or damaged" in other.problems[0]


@pytest.mark.parametrize("damage", ["flip", "swap", "rename"])
def test_a_changed_saved_message_is_refused(folder, damage):
    backlog = Backlog(folder, KEY)
    one, two = backlog.add_text({"bob": BOB}, None, "one"), backlog.add_text({"bob": BOB}, None, "two")
    first, second = folder / f"{one.id.hex()}.item", folder / f"{two.id.hex()}.item"
    if damage == "flip":
        raw = bytearray(first.read_bytes())
        raw[-1] ^= 1
        first.write_bytes(bytes(raw))
    elif damage == "swap":  # each is bound to its own id
        a, b = first.read_bytes(), second.read_bytes()
        first.write_bytes(b)
        second.write_bytes(a)
    else:
        first.rename(folder / f"{os.urandom(16).hex()}.item")
    again = Backlog(folder, KEY)
    assert again.problems and all(item.text != "one" for item in again.pending("bob"))


def test_delivered_items_are_deleted_once_nobody_waits_for_them(folder, tmp_path):
    backlog = Backlog(folder, KEY)
    item = backlog.add_file({"bob": BOB, "carol": CAROL}, "friends", outgoing(tmp_path / "a.bin", b"data"))
    assert backlog.delivered("bob", item.id) is item
    assert backlog.delivered("bob", item.id) is None  # once
    assert [i.id for i in Backlog(folder, KEY).pending("carol")] == [item.id]
    assert Backlog(folder, KEY).pending("bob") == []
    backlog.delivered("carol", item.id)
    assert list(folder.iterdir()) == []


def test_a_saved_file_is_a_copy_sent_part_by_part(folder, tmp_path):
    data = os.urandom(2 * CHUNK_SIZE + 5)
    path = tmp_path / "photo.jpg"
    backlog = Backlog(folder, KEY)
    item = backlog.add_file({"bob": BOB}, None, outgoing(path, data))
    path.write_bytes(b"changed afterwards")  # the copy is what was sent
    parts = list(Backlog(folder, KEY).parts(Backlog(folder, KEY).pending("bob")[0]))
    assert b"".join(p.data for p in parts) == data and [p.index for p in parts] == [0, 1, 2]
    assert {p.transfer for p in parts} == {item.id}  # the same when sent again
    assert parts[-1].digest == hashlib.sha256(data).digest()


def test_a_damaged_saved_file_is_not_sent(folder, tmp_path):
    backlog = Backlog(folder, KEY)
    item = backlog.add_file({"bob": BOB}, None, outgoing(tmp_path / "a.bin", os.urandom(2 * CHUNK_SIZE)))
    data = folder / f"{item.id.hex()}.data"
    raw = bytearray(data.read_bytes())
    raw[CHUNK_SIZE + 100] ^= 1
    data.write_bytes(bytes(raw))
    parts = backlog.parts(item)
    next(parts)
    with pytest.raises(BacklogError, match="changed or damaged"):
        next(parts)
    data.write_bytes(bytes(raw[:CHUNK_SIZE]))  # cut short
    with pytest.raises(BacklogError):
        list(backlog.parts(item))


def test_a_saved_file_whose_contents_are_gone_is_reported(folder, tmp_path):
    item = Backlog(folder, KEY).add_file({"bob": BOB}, None, outgoing(tmp_path / "a.bin", b"x"))
    (folder / f"{item.id.hex()}.data").unlink()
    again = Backlog(folder, KEY)
    assert again.peers() == set() and "contents are missing" in again.problems[0]


def test_the_backlog_is_limited(folder, tmp_path):
    backlog = Backlog(folder, KEY, max_items=2, max_bytes=10)
    backlog.add_text({"bob": BOB}, None, "1")
    backlog.add_text({"bob": BOB}, None, "2")
    with pytest.raises(BacklogError, match="2 messages already wait for bob"):
        backlog.add_text({"bob": BOB, "carol": CAROL}, None, "3")
    backlog.add_text({"carol": CAROL}, None, "3")
    with pytest.raises(BacklogError, match="at most 10 bytes can wait"):
        backlog.add_file({"carol": CAROL}, None, outgoing(tmp_path / "a.bin", b"x" * 11))
    assert not list(folder.glob("*.data*"))


def test_dropping_gives_up_on_one_recipient(folder):
    backlog = Backlog(folder, KEY)
    backlog.add_text({"bob": BOB, "carol": CAROL}, None, "hi")
    backlog.add_text({"bob": BOB}, None, "bob only")
    assert backlog.drop("bob") == 2
    assert backlog.peers() == {"carol"} and len(list(folder.iterdir())) == 1


def test_a_derived_key_is_stable_and_different_for_every_purpose():
    identity = Identity.generate()
    assert identity.derive_key(b"backlog") == identity.derive_key(b"backlog")
    assert identity.derive_key(b"backlog") != identity.derive_key(b"other")
    assert identity.derive_key(b"backlog") != Identity.generate().derive_key(b"backlog")


def test_only_texts_and_receipts_carry_an_id():
    assert ChatBody(text="hi", id=bytes(16)).id == bytes(16)
    assert ChatBody(kind="got", id=bytes(16)).kind == "got"
    for bad in (dict(kind="ack", id=bytes(16)), dict(kind="got"), dict(kind="got", id=bytes(16), group="x")):
        with pytest.raises(ProtocolError):
            ChatBody(**bad)


# --- delivery through a relay ---------------------------------------------------------

FAST = dict(retry_interval=0.1, ack_delay=0.05)


async def join(net, name, backlog=None, inbox=None, **options):
    listener = Recorder()
    identity = net.identities[name]
    contacts = options.pop("contacts", None)
    if contacts is None:
        contacts = {n: i.public for n, i in net.identities.items() if n != name}
    client = ChattyClient(name, identity, contacts, listener, backlog=backlog,
                          inbox=inbox(listener) if inbox else None, **{**FAST, **options})
    await client.connect(HOST, net.server.port)
    net._tasks.append(asyncio.create_task(client.run()))
    net.clients[name], net.listeners[name] = client, listener
    return client, listener


async def until(condition, timeout=TIMEOUT):
    async def poll():
        while not condition():
            await asyncio.sleep(0.01)

    await asyncio.wait_for(poll(), timeout)


def test_a_message_to_an_offline_friend_arrives_when_they_come_online(folder):
    async def scenario():
        async with network("alice", "bob") as net:
            backlog = Backlog(folder, KEY)
            alice, alice_inbox = await join(net, "alice", backlog)
            await alice.send(DirectChat("bob"), "are you there?")
            await alice_inbox.wait_for_notice("bob is not online; 1 saved message(s) will be sent")
            await alice.send(DirectChat("bob"), "call me")
            await alice_inbox.wait_for_notice("bob not online: saved, and sent when you are both online")
            await asyncio.sleep(0.3)  # asked again meanwhile, without more notices
            assert sum("not online" in n for n in alice_inbox.notices) == 2
            _, bob_inbox = await join(net, "bob")
            assert await bob_inbox.next_message() == ("alice", "are you there?", None)
            assert await bob_inbox.next_message() == ("alice", "call me", None)
            await until(lambda: backlog.peers() == set())  # confirmed, so no longer saved
            assert list(folder.iterdir()) == []

    asyncio.run(scenario())


def test_saved_messages_are_sent_after_the_sender_restarts(folder):
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await join(net, "alice", Backlog(folder, KEY))
            await alice.send(GroupChat("friends", ["bob"]), "sent before I left")
            await alice_inbox.wait_for_notice("bob is not online")
            await alice.close()
            _, bob_inbox = await join(net, "bob")
            await asyncio.sleep(0.2)
            assert bob_inbox.messages.empty()
            backlog = Backlog(folder, KEY)  # alice starts Chatty again
            await join(net, "alice", backlog)
            assert await bob_inbox.next_message() == ("alice", "sent before I left", "friends")
            await until(lambda: backlog.peers() == set())

    asyncio.run(scenario())


def test_a_message_sent_again_is_shown_once(folder):
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await join(net, "alice", Backlog(folder, KEY))
            _, bob_inbox = await join(net, "bob")
            await alice.send(DirectChat("bob"), "hello")
            await bob_inbox.next_message()
            item = alice._backlog.add_text({"bob": net.identities["bob"].public}, None, "twice?")
            async with alice._lock:  # sent again, as when its confirmation did not come
                await alice._dispatch("bob", item)
                await alice._dispatch("bob", item)
            assert await bob_inbox.next_message() == ("alice", "twice?", None)
            await asyncio.sleep(0.2)
            assert bob_inbox.messages.empty()
            assert len(net.server.ciphers("alice")) >= 3  # it did arrive twice

    asyncio.run(scenario())


def test_saved_messages_wait_while_the_relay_is_down(folder):
    async def scenario():
        server = RelayServer(name=HOST)
        await server.start(HOST, 0)
        port = server.port
        await server.stop()  # the relay's host logged off
        identities = {name: Identity.generate() for name in ("alice", "bob")}
        backlog = Backlog(folder, KEY)
        alice_inbox = Recorder()
        alice = ChattyClient("alice", identities["alice"], {"bob": identities["bob"].public}, alice_inbox,
                             backlog=backlog, **FAST)
        staying = asyncio.create_task(alice.stay_connected(HOST, port, first_retry=0.05, max_retry=0.2))
        await alice.send(DirectChat("bob"), "written while the relay was down")
        await alice_inbox.wait_for_notice("not connected to the relay: saved, and sent when it is back")
        await asyncio.sleep(0.3)
        server = RelayServer(name=HOST)
        await server.start(HOST, port)  # back
        bob_inbox = Recorder()
        bob = ChattyClient("bob", identities["bob"], {"alice": identities["alice"].public}, bob_inbox)
        try:
            await bob.connect(HOST, port)
            receiving = asyncio.create_task(bob.run())
            assert await bob_inbox.next_message() == ("alice", "written while the relay was down", None)
            await until(lambda: backlog.peers() == set())
            await server.stop()  # gone again
            await alice_inbox.wait_for_notice("disconnected from the server; connecting again")
            server = RelayServer(name=HOST)
            await server.start(HOST, port)
            await alice_inbox.wait_for_notice(f"connected again to {HOST}:{port}")
        finally:
            await alice.close()
            await asyncio.wait_for(staying, TIMEOUT)  # closing ends it, even while it waits
            await bob.close()
            with contextlib.suppress(Exception):
                await receiving
            await server.stop()

    asyncio.run(scenario())


def test_staying_connected_stops_when_the_relay_refuses(folder):
    async def scenario():
        async with network("alice") as net:
            listener = Recorder()
            alice = ChattyClient("alice", net.identities["alice"], {}, listener, backlog=Backlog(folder, KEY))
            # The relay speaks no TLS: trying again would not change that.
            await asyncio.wait_for(alice.stay_connected(HOST, net.server.port, pin=bytes(32)), TIMEOUT)
            await listener.wait_for_notice("stopped connecting to the relay")
            await alice.close()

    asyncio.run(scenario())


def test_a_file_to_an_offline_friend_arrives_later_and_is_saved_once(folder, tmp_path):
    data = os.urandom(3 * CHUNK_SIZE)

    async def scenario():
        async with network("alice", "bob") as net:
            backlog = Backlog(folder, KEY)
            alice, alice_inbox = await join(net, "alice", backlog)
            await alice.send_saved_file(DirectChat("bob"), outgoing(tmp_path / "photo.jpg", data))
            await alice_inbox.wait_for_notice("bob is not online; 1 saved message(s)")
            _, bob_inbox = await join(net, "bob", inbox=lambda listener: FileInbox(tmp_path / "bob", listener))
            await alice_inbox.wait_for_notice("sent photo.jpg to bob")
            await bob_inbox.wait_for_notice("alice sent photo.jpg")
            await until(lambda: backlog.peers() == set())  # bob's receipt came
            assert list(folder.iterdir()) == []
            assert (tmp_path / "bob" / "photo.jpg").read_bytes() == data
            assert [p.name for p in (tmp_path / "bob").iterdir()] == ["photo.jpg"]

    asyncio.run(scenario())


def test_a_file_cut_off_by_the_friend_leaving_is_sent_again_whole(folder, tmp_path):
    data = os.urandom(12 * CHUNK_SIZE)

    async def scenario():
        async with network("alice", "bob") as net:
            backlog = Backlog(folder, KEY)
            alice, alice_inbox = await join(net, "alice", backlog)
            bob_files = lambda listener: FileInbox(tmp_path / "bob", listener)
            bob, _ = await join(net, "bob", inbox=bob_files)
            await alice.send_saved_file(DirectChat("bob"), outgoing(tmp_path / "big.bin", data))
            await alice_inbox.wait_for_notice("sending big.bin to bob: 25%")
            await bob.close()  # halfway
            await alice_inbox.wait_for_notice("bob is not online; 1 saved message(s)")
            _, bob_inbox = await join(net, "bob", inbox=bob_files)
            await bob_inbox.wait_for_notice("alice sent big.bin")
            await until(lambda: backlog.peers() == set(), timeout=10)
            assert (tmp_path / "bob" / "big.bin").read_bytes() == data

    asyncio.run(scenario())


def test_saved_messages_to_a_removed_contact_are_dropped(folder):
    async def scenario():
        async with network("alice", "bob") as net:
            backlog = Backlog(folder, KEY)
            contacts = {"bob": net.identities["bob"].public}
            alice, alice_inbox = await join(net, "alice", backlog, contacts=contacts)
            await alice.send(DirectChat("bob"), "hi")
            await alice_inbox.wait_for_notice("bob is not online")
            del contacts["bob"]  # 'chatty remove-contact bob' in another terminal
            await alice_inbox.wait_for_notice("1 saved message(s) to bob were not sent")
            assert backlog.peers() == set()

    asyncio.run(scenario())


def test_a_file_is_sent_again_whole_when_the_friend_restarts_in_the_middle(folder, tmp_path):
    # Bob's Chatty starts again at once: the relay never says he was offline,
    # but his new session shows he does not have the old one, nor the file's start.
    data = os.urandom(12 * CHUNK_SIZE)

    async def scenario():
        async with network("alice", "bob") as net:
            backlog = Backlog(folder, KEY)
            alice, alice_inbox = await join(net, "alice", backlog)
            bob_files = lambda listener: FileInbox(tmp_path / "bob", listener)
            await join(net, "bob", inbox=bob_files)
            await alice.send_saved_file(DirectChat("bob"), outgoing(tmp_path / "big.bin", data))
            await alice_inbox.wait_for_notice("sending big.bin to bob: 25%")
            _, bob_inbox = await join(net, "bob", inbox=bob_files)  # the newest connection wins
            await until(lambda: any("alice sent big.bin" in n for n in bob_inbox.notices), timeout=10)
            await until(lambda: backlog.peers() == set(), timeout=10)
            assert (tmp_path / "bob" / "big.bin").read_bytes() == data
            assert not any("not online" in n for n in alice_inbox.notices)

    asyncio.run(scenario())
