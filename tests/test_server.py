import asyncio
import contextlib
import dataclasses

import pytest

from chatty.crypto import Identity
from chatty.protocol import (
    MAX_FRAME,
    Auth,
    Challenge,
    Cipher,
    Connection,
    ConnectionClosed,
    Error,
    Hello,
    Offer,
    Ping,
    Undeliverable,
    Welcome,
    auth_payload,
)
from chatty.server import ClientHandle, RelayServer, TokenBucket

ALICE, BOB, MALLORY = Identity.generate(), Identity.generate(), Identity.generate()
HOST = "127.0.0.1"


@contextlib.asynccontextmanager
async def running(**options):
    server = RelayServer(**{"name": HOST, **options})
    await server.start(HOST, 0)
    try:
        yield server
    finally:
        await server.stop()


async def connect(server) -> Connection:
    reader, writer = await asyncio.open_connection(HOST, server.port)
    return Connection(reader, writer, read_timeout=2)


async def login(server, username, identity, *, sign_with=None) -> tuple[Connection, object]:
    conn = await connect(server)
    await conn.send(Hello(username=username, identity=identity.public.raw))
    challenge = await conn.receive()
    assert isinstance(challenge, Challenge) and challenge.server == HOST  # as an honest client checks
    signer = sign_with or identity
    await conn.send(Auth(signature=signer.sign(auth_payload(challenge.nonce, username, HOST))))
    return conn, await conn.receive()


async def assert_closed(conn: Connection):
    """The server must close ``conn`` (possibly after sending an Error)."""
    try:
        with pytest.raises(ConnectionClosed):
            while True:
                await conn.receive()
    finally:
        await conn.close()


def run(coro):
    asyncio.run(coro)


def cipher(to: str) -> Cipher:
    return Cipher(peer=to, counter=0, ciphertext=b"\x99" * 32)


# --- login ------------------------------------------------------------------

def test_login_succeeds():
    async def scenario():
        async with running() as server:
            conn, reply = await login(server, "alice", ALICE)
            assert isinstance(reply, Welcome)
            await conn.close()

    run(scenario())


def test_wrong_signature_is_rejected():
    async def scenario():
        async with running() as server:
            conn, reply = await login(server, "alice", ALICE, sign_with=MALLORY)
            assert isinstance(reply, Error)
            await assert_closed(conn)

    run(scenario())


def test_signature_for_other_username_is_rejected():
    async def scenario():
        async with running() as server:
            conn = await connect(server)
            await conn.send(Hello(username="alice", identity=ALICE.public.raw))
            challenge = await conn.receive()
            await conn.send(Auth(signature=ALICE.sign(auth_payload(challenge.nonce, "bob", HOST))))
            assert isinstance(await conn.receive(), Error)
            await assert_closed(conn)

    run(scenario())


def test_signature_for_another_relay_is_rejected():
    # A malicious relay "a" that forwards relay "b"'s challenge to its users
    # only gets signatures for "a", which "b" refuses.
    async def scenario():
        async with running(name="b") as server:
            conn = await connect(server)
            await conn.send(Hello(username="alice", identity=ALICE.public.raw))
            challenge = await conn.receive()
            assert challenge.server == "b"
            await conn.send(Auth(signature=ALICE.sign(auth_payload(challenge.nonce, "alice", "a"))))
            assert isinstance(await conn.receive(), Error)
            await assert_closed(conn)

    run(scenario())


def test_relay_name_must_be_valid():
    with pytest.raises(ValueError):
        RelayServer(name="Not A Hostname")


def test_must_start_with_hello():
    async def scenario():
        async with running() as server:
            conn = await connect(server)
            await conn.send(cipher("bob"))
            await assert_closed(conn)

    run(scenario())


def test_allowlist_rejects_strangers_and_wrong_keys():
    async def scenario():
        members = {"alice": ALICE.public, "bob": BOB.public}
        async with running(members=members) as server:
            ok, reply = await login(server, "alice", ALICE)
            assert isinstance(reply, Welcome)
            stranger, reply = await login(server, "mallory", MALLORY)
            assert isinstance(reply, Error)
            await assert_closed(stranger)
            impostor, reply = await login(server, "bob", MALLORY)
            assert isinstance(reply, Error)
            await assert_closed(impostor)
            await ok.close()

    run(scenario())


def test_username_is_bound_to_first_key_without_allowlist():
    async def scenario():
        async with running() as server:
            alice, _ = await login(server, "alice", ALICE)
            await alice.close()
            impostor, reply = await login(server, "alice", MALLORY)
            assert isinstance(reply, Error)
            await assert_closed(impostor)

    run(scenario())


def test_login_timeout():
    async def scenario():
        async with running(login_timeout=0.1) as server:
            conn = await connect(server)
            await assert_closed(conn)  # never sent Hello

    run(scenario())


def test_per_ip_connection_limit():
    async def scenario():
        async with running(max_per_ip=2) as server:
            idle = [await connect(server), await connect(server)]
            await asyncio.sleep(0.05)
            third = await connect(server)
            await assert_closed(third)
            for conn in idle:
                await conn.close()
            await asyncio.sleep(0.05)
            alice, reply = await login(server, "alice", ALICE)  # slots are freed again
            assert isinstance(reply, Welcome)
            await alice.close()

    run(scenario())


def test_ping_keeps_idle_connection_alive():
    async def scenario():
        async with running(idle_timeout=0.2) as server:
            alice, _ = await login(server, "alice", ALICE)
            for _ in range(4):
                await asyncio.sleep(0.1)
                await alice.send(Ping())
            bob, _ = await login(server, "bob", BOB)
            await bob.send(cipher("alice"))
            assert (await alice.receive()).peer == "bob"  # still connected
            await alice.close()
            await bob.close()

    run(scenario())


def test_idle_connection_is_closed():
    async def scenario():
        async with running(idle_timeout=0.1) as server:
            alice, _ = await login(server, "alice", ALICE)
            alice.read_timeout = 2
            await assert_closed(alice)

    run(scenario())


def test_connection_limit():
    async def scenario():
        async with running(max_connections=1) as server:
            first = await connect(server)
            await asyncio.sleep(0.05)
            second = await connect(server)
            await assert_closed(second)
            await first.close()

    run(scenario())


# --- routing ----------------------------------------------------------------

def test_messages_are_routed_with_authenticated_sender():
    async def scenario():
        async with running() as server:
            alice, _ = await login(server, "alice", ALICE)
            bob, _ = await login(server, "bob", BOB)
            offer = Offer(peer="bob", ephemeral=b"\x01" * 32, signature=b"\x02" * 64, reply=True)
            await alice.send(offer)
            await alice.send(cipher("bob"))
            got_offer, got_cipher = await bob.receive(), await bob.receive()
            assert got_offer == dataclasses.replace(offer, peer="alice")
            assert got_cipher == Cipher(peer="alice", counter=0, ciphertext=b"\x99" * 32)
            await alice.close()
            await bob.close()

    run(scenario())


def test_offline_recipient_is_reported_undeliverable():
    async def scenario():
        async with running() as server:
            alice, _ = await login(server, "alice", ALICE)
            await alice.send(cipher("bob"))
            assert await alice.receive() == Undeliverable(peer="bob")
            await alice.close()

    run(scenario())


def test_a_refused_member_is_told_what_to_do_and_the_log_says_who(caplog):
    # The advice is for the person refused; the operator's log names them instead.
    async def scenario():
        async with running(members={"alice": ALICE.public}) as server:
            conn, reply = await login(server, "bob", BOB)
            assert isinstance(reply, Error)
            assert reply.reason == "not a member of this relay: ask the relay's host to add you"
            await assert_closed(conn)

    with caplog.at_level("INFO", logger="chatty.server"):
        run(scenario())
    [refusal] = [r.getMessage() for r in caplog.records if "refused" in r.getMessage()]
    assert refusal == "login refused: bob is not a member of this relay"


def test_the_operator_is_told_who_was_turned_away_with_the_key_they_proved():
    knocks = []

    async def scenario():
        async with running(members={"alice": ALICE.public}, on_refused=lambda *knock: knocks.append(knock)) as server:
            for identity, sign_with in ((BOB, None), (BOB, ALICE)):  # the second one cannot sign as bob's key
                conn, _ = await login(server, "bob", identity, sign_with=sign_with)
                await assert_closed(conn)
            conn, _ = await login(server, "alice", ALICE)  # a member: nothing to tell
            await conn.close()

    run(scenario())
    assert knocks == [("bob", BOB.public)]


def test_sending_to_yourself_is_refused():
    async def scenario():
        async with running() as server:
            alice, _ = await login(server, "alice", ALICE)
            await alice.send(cipher("alice"))
            assert isinstance(await alice.receive(), Error)
            await alice.close()

    run(scenario())


def test_non_routed_message_after_login_disconnects():
    async def scenario():
        async with running() as server:
            alice, _ = await login(server, "alice", ALICE)
            await alice.send(Hello(username="alice", identity=ALICE.public.raw))
            await assert_closed(alice)

    run(scenario())


def test_reconnect_replaces_old_connection():
    async def scenario():
        async with running() as server:
            old, _ = await login(server, "alice", ALICE)
            new, reply = await login(server, "alice", ALICE)
            assert isinstance(reply, Welcome)
            await assert_closed(old)
            bob, _ = await login(server, "bob", BOB)
            await bob.send(cipher("alice"))
            assert (await new.receive()).peer == "bob"
            await new.close()
            await bob.close()

    run(scenario())


def test_disconnected_user_goes_offline():
    async def scenario():
        async with running() as server:
            alice, _ = await login(server, "alice", ALICE)
            bob, _ = await login(server, "bob", BOB)
            await bob.close()
            await asyncio.sleep(0.05)
            await alice.send(cipher("bob"))
            assert await alice.receive() == Undeliverable(peer="bob")
            await alice.close()

    run(scenario())


def test_clients_cannot_send_undeliverable():
    async def scenario():
        async with running() as server:
            alice, _ = await login(server, "alice", ALICE)
            await alice.send(Undeliverable(peer="bob"))
            await assert_closed(alice)

    run(scenario())


def test_oversized_frame_disconnects():
    async def scenario():
        async with running() as server:
            reader, writer = await asyncio.open_connection(HOST, server.port)
            writer.write((MAX_FRAME + 1).to_bytes(4, "big"))
            await writer.drain()
            assert await asyncio.wait_for(reader.read(), timeout=2) == b""  # closed by server
            writer.close()

    run(scenario())


def test_flooding_is_rate_limited():
    async def scenario():
        async with running(rate=5, burst=5) as server:
            alice, _ = await login(server, "alice", ALICE)
            bob, _ = await login(server, "bob", BOB)
            for _ in range(20):
                await alice.send(cipher("bob"))
            await assert_closed(alice)
            await bob.close()

    run(scenario())


def test_server_survives_misbehaving_clients():
    async def scenario():
        async with running() as server:
            reader, writer = await asyncio.open_connection(HOST, server.port)
            writer.write(b"\x00\x00\x00\x05garbage")
            await writer.drain()
            writer.close()
            alice, reply = await login(server, "alice", ALICE)
            assert isinstance(reply, Welcome)
            await alice.close()

    run(scenario())


# --- building blocks --------------------------------------------------------

class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_token_bucket():
    clock = FakeClock()
    bucket = TokenBucket(rate=2, burst=3, clock=clock)
    assert [bucket.allow() for _ in range(4)] == [True, True, True, False]
    clock.now += 0.5  # one token refilled
    assert bucket.allow() and not bucket.allow()
    clock.now += 100  # never exceeds burst
    assert sum(bucket.allow() for _ in range(10)) == 3


class StuckConnection:
    """A client connection whose peer stopped reading: sends never complete."""

    closed = False

    async def send(self, message):
        await asyncio.Event().wait()

    async def close(self):
        self.closed = True


class RecordingConnection:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(message)

    async def close(self):
        pass


def test_slow_reader_is_dropped_instead_of_blocking_others():
    async def scenario():
        size = len(cipher("bob").encode())
        conn = StuckConnection()
        handle = ClientHandle("bob", conn, max_queue_bytes=3 * size)
        handle.start()
        assert handle.deliver(cipher("bob"))
        await asyncio.sleep(0.01)  # writer takes it (freeing its bytes) and gets stuck sending
        assert all(handle.deliver(cipher("bob")) for _ in range(3))  # budget now used up
        assert not handle.deliver(cipher("bob"))  # over budget: bob is dropped
        await asyncio.sleep(0.01)
        assert conn.closed
        assert not handle.deliver(cipher("bob"))  # stays dropped
        await handle.stop()

    run(scenario())


def test_failed_write_drops_the_client_so_senders_are_told():
    # If writing to bob fails but his socket is not noticed as closed (half-open),
    # later messages must be refused - otherwise they vanish into a queue that
    # nobody drains and senders never learn they were not delivered.
    class BrokenConnection:
        closed = False

        async def send(self, message):
            raise ConnectionResetError("peer went away")

        async def close(self):
            self.closed = True

    async def scenario():
        conn = BrokenConnection()
        handle = ClientHandle("bob", conn)
        handle.start()
        assert handle.deliver(cipher("bob"))
        await asyncio.sleep(0.01)  # the writer hits the error
        assert not handle.deliver(cipher("bob"))
        assert conn.closed
        await handle.stop()

    run(scenario())


def test_queue_budget_counts_bytes_not_messages():
    async def scenario():
        small = Undeliverable(peer="bob")
        big = Cipher(peer="bob", counter=0, ciphertext=b"\x99" * 30_000)
        budget = len(big.encode()) + len(small.encode())
        handle = ClientHandle("bob", StuckConnection(), max_queue_bytes=budget)  # writer never started
        assert handle.deliver(big) and handle.deliver(small)
        assert not handle.deliver(small)  # one more byte than the budget allows
        await handle.stop()

        many = ClientHandle("carol", StuckConnection(), max_queue_bytes=budget)
        assert all(many.deliver(small) for _ in range(budget // len(small.encode())))
        assert not many.deliver(small)
        await many.stop()

    run(scenario())


def test_sent_messages_free_their_share_of_the_budget():
    async def scenario():
        conn = RecordingConnection()
        handle = ClientHandle("bob", conn, max_queue_bytes=2 * len(cipher("bob").encode()))
        handle.start()
        for _ in range(10):  # far more than fits at once, but the writer keeps up
            assert handle.deliver(cipher("bob"))
            await asyncio.sleep(0)
        await handle.stop()
        assert len(conn.sent) == 10

    run(scenario())
