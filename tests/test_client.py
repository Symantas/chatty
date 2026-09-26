"""End-to-end tests: a real relay server and several clients over localhost."""

import asyncio
import contextlib
import copy
import dataclasses

import pytest

from chatty.chats import PADDED_SIZES, ChatBody, DirectChat, GroupChat, pad
from chatty.client import ChattyClient, ClientError, ClientListener, LoginError
from chatty.crypto import TAG_SIZE, CryptoError, Handshake, HandshakeOffer, Identity
from chatty.protocol import (
    Auth,
    Challenge,
    Cipher,
    Connection,
    ConnectionClosed,
    Hello,
    Message,
    Offer,
    Undeliverable,
    Welcome,
    auth_payload,
)
from chatty.server import RelayServer

TIMEOUT = 3
HOST = "127.0.0.1"


class Recorder(ClientListener):
    def __init__(self):
        self.messages: asyncio.Queue = asyncio.Queue()
        self.notices: list[str] = []

    def on_message(self, sender, text, group):
        self.messages.put_nowait((sender, text, group))

    def on_notice(self, text):
        self.notices.append(text)

    async def next_message(self):
        return await asyncio.wait_for(self.messages.get(), TIMEOUT)

    async def wait_for_notice(self, *words):
        async def poll():
            while not any(all(w in n for w in words) for n in self.notices):
                await asyncio.sleep(0.01)

        await asyncio.wait_for(poll(), TIMEOUT)


class SpyServer(RelayServer):
    """Records every routed message exactly as the relay sees it."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.seen: list[bytes] = []
        self.routed: list[tuple[str, Message]] = []  # (sender, message)

    def _route(self, sender, message):
        self.seen.append(message.encode())
        self.routed.append((sender.username, message))
        super()._route(sender, message)

    def ciphers(self, sender):
        return [m for s, m in self.routed if s == sender and isinstance(m, Cipher)]


class Network:
    def __init__(self, server):
        self.server = server
        self.identities = {}
        self.clients = {}
        self.listeners = {}
        self._tasks = []

    async def join(self, name, *, identity=None, contacts=None, login_as=None, **options):
        identity = identity or self.identities.get(name) or Identity.generate()
        self.identities.setdefault(name, identity)
        if contacts is None:
            contacts = {n: i.public for n, i in self.identities.items() if n != name}
        listener = Recorder()
        client = ChattyClient(login_as or name, identity, contacts, listener, **options)
        await client.connect(HOST, self.server.port)
        self._tasks.append(asyncio.create_task(client.run()))
        self.clients[name], self.listeners[name] = client, listener
        return client, listener

    async def close(self):
        for client in self.clients.values():
            await client.close()
        for task in self._tasks:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(task, TIMEOUT)


@contextlib.asynccontextmanager
async def network(*names, server_cls=SpyServer, **server_options):
    server = server_cls(**{"name": HOST, **server_options})
    await server.start(HOST, 0)
    net = Network(server)
    for name in names:  # everyone knows everyone
        net.identities[name] = Identity.generate()
    try:
        yield net
    finally:
        await net.close()
        await server.stop()


def run(coro):
    asyncio.run(coro)


def test_direct_messages_both_ways():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await net.join("alice")
            bob, bob_inbox = await net.join("bob")
            await alice.send(DirectChat("bob"), "hi bob")
            assert await bob_inbox.next_message() == ("alice", "hi bob", None)
            await bob.send(DirectChat("alice"), "hi alice")
            assert await net.listeners["alice"].next_message() == ("bob", "hi alice", None)

    run(scenario())


def test_messages_sent_before_handshake_arrive_in_order():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await net.join("alice")
            _, bob_inbox = await net.join("bob")
            for i in range(5):
                await alice.send(DirectChat("bob"), f"msg {i}")
            got = [(await bob_inbox.next_message())[1] for _ in range(5)]
            assert got == [f"msg {i}" for i in range(5)]

    run(scenario())


def test_group_message_reaches_every_member():
    async def scenario():
        async with network("alice", "bob", "carol") as net:
            alice, _ = await net.join("alice")
            _, bob_inbox = await net.join("bob")
            _, carol_inbox = await net.join("carol")
            await alice.send(GroupChat("friends", ["bob", "carol"]), "party at 8")
            assert await bob_inbox.next_message() == ("alice", "party at 8", "friends")
            assert await carol_inbox.next_message() == ("alice", "party at 8", "friends")

    run(scenario())


def test_relay_never_sees_plaintext_or_group_names():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await net.join("alice")
            _, bob_inbox = await net.join("bob")
            await alice.send(GroupChat("secretclub", ["bob"]), "the password is swordfish")
            await bob_inbox.next_message()
            assert net.server.seen, "the spy should have seen traffic"
            for wire in net.server.seen:
                assert b"swordfish" not in wire
                assert b"secretclub" not in wire

    run(scenario())


def test_strangers_are_ignored():
    async def scenario():
        async with network("alice", "bob") as net:
            _, bob_inbox = await net.join("bob")
            mallory, _ = await net.join(
                "mallory", identity=Identity.generate(), contacts={"bob": net.identities["bob"].public}
            )
            await mallory.send(DirectChat("bob"), "click this link")
            await bob_inbox.wait_for_notice("mallory")
            assert bob_inbox.messages.empty()

    run(scenario())


async def raw_login(server, username, identity) -> Connection:
    """Log in without ChattyClient, to act like a modified (malicious) client."""
    reader, writer = await asyncio.open_connection(HOST, server.port)
    conn = Connection(reader, writer, read_timeout=TIMEOUT)
    await conn.send(Hello(username=username, identity=identity.public.raw))
    challenge = await conn.receive()
    await conn.send(Auth(signature=identity.sign(auth_payload(challenge.nonce, username, HOST))))
    assert isinstance(await conn.receive(), Welcome)
    return conn


def test_client_refuses_a_challenge_for_another_relay():
    # A malicious relay forwards another relay's challenge to log in there as
    # you. The challenge names the other relay, so the client must not sign it.
    received = []

    async def forwarding_relay(reader, writer):
        conn = Connection(reader, writer, read_timeout=TIMEOUT)
        with contextlib.suppress(Exception):
            received.append(await conn.receive())
            await conn.send(Challenge(nonce=b"\x01" * 32, server="victim.example.org"))
            while True:
                received.append(await conn.receive())
        await conn.close()

    async def scenario():
        relay = await asyncio.start_server(forwarding_relay, HOST, 0)
        client = ChattyClient("alice", Identity.generate(), {}, Recorder())
        try:
            with pytest.raises(LoginError, match="victim.example.org"):
                await client.connect(HOST, relay.sockets[0].getsockname()[1])
            await asyncio.sleep(0.05)
            assert [type(m) for m in received] == [Hello]  # no Auth was ever sent
        finally:
            relay.close()
            await relay.wait_closed()

    run(scenario())


def test_relay_name_is_compared_case_insensitively():
    async def scenario():
        async with network("alice", name="localhost") as net:
            client = ChattyClient("alice", net.identities["alice"], {}, Recorder())
            await client.connect("LocalHost", net.server.port)
            await client.close()

    run(scenario())


def test_impostor_cannot_complete_handshake():
    async def scenario():
        async with network("alice", "bob") as net:
            # Mallory grabbed the username "bob" on the relay before the real Bob,
            # and runs a modified client that answers handshakes with her own key.
            mallory = Identity.generate()
            fake_bob = await raw_login(net.server, "bob", mallory)
            alice, alice_inbox = await net.join("alice")
            await alice.send(DirectChat("bob"), "my secret")

            offer = await fake_bob.receive()
            assert isinstance(offer, Offer) and offer.peer == "alice"
            # A reply to exactly this offer, only signed with the wrong key.
            ephemeral = Handshake(mallory, net.identities["alice"].public).offer().ephemeral
            signature = mallory.sign(Handshake.signed_payload(
                ephemeral, mallory.public, net.identities["alice"].public, reply=True, answered=offer.ephemeral
            ))
            await fake_bob.send(Offer(peer="alice", ephemeral=ephemeral, signature=signature, reply=True))

            await alice_inbox.wait_for_notice("WARNING", "bob")
            with pytest.raises(ConnectionClosed):  # Alice sent nothing more
                fake_bob.read_timeout = 0.2
                await fake_bob.receive()
            assert all(b"my secret" not in w for w in net.server.seen)
            await fake_bob.close()

    run(scenario())


def test_honest_client_refuses_offers_meant_for_another_key():
    async def scenario():
        async with network("alice", "bob") as net:
            # A relay that sends Alice's offer to the wrong "bob" gets no answer at all.
            _, wrong_bob_inbox = await net.join(
                "wrongbob", identity=Identity.generate(), login_as="bob",
                contacts={"alice": net.identities["alice"].public},
            )
            alice, _ = await net.join("alice")
            await alice.send(DirectChat("bob"), "my secret")
            await wrong_bob_inbox.wait_for_notice("WARNING", "alice")
            assert wrong_bob_inbox.messages.empty()

    run(scenario())


def test_offline_contact_is_reported():
    async def scenario():
        async with network("alice", "dave") as net:
            alice, alice_inbox = await net.join("alice")
            await alice.send(DirectChat("dave"), "are you there?")
            await alice_inbox.wait_for_notice("dave", "not online")

    run(scenario())


def test_session_recovers_after_peer_restarts():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await net.join("alice")
            bob, bob_inbox = await net.join("bob")
            await alice.send(DirectChat("bob"), "first")
            assert (await bob_inbox.next_message())[1] == "first"

            await bob.close()                 # Bob restarts: his session keys are gone
            await asyncio.sleep(0.05)
            _, bob_inbox = await net.join("bob")
            await alice.send(DirectChat("bob"), "lost while re-keying")
            await bob_inbox.wait_for_notice("alice")
            await asyncio.sleep(0.1)
            await alice.send(DirectChat("bob"), "after recovery")
            assert (await bob_inbox.next_message())[1] == "after recovery"

    run(scenario())


class ReplayingServer(SpyServer):
    """A malicious relay that delivers every encrypted message twice."""

    def _route(self, sender, message):
        super()._route(sender, message)
        if isinstance(message, Cipher):
            super()._route(sender, message)


def test_replayed_messages_are_shown_only_once():
    async def scenario():
        async with network("alice", "bob", server_cls=ReplayingServer) as net:
            alice, _ = await net.join("alice")
            _, bob_inbox = await net.join("bob")
            await alice.send(DirectChat("bob"), "transfer 5 euro")
            assert (await bob_inbox.next_message())[1] == "transfer 5 euro"
            await bob_inbox.wait_for_notice("could not decrypt")
            await asyncio.sleep(0.1)
            assert bob_inbox.messages.empty()

    run(scenario())


class DroppingRelay(SpyServer):
    """A malicious relay that silently deletes the second encrypted message."""

    def _route(self, sender, message):
        if not (isinstance(message, Cipher) and message.counter == 1):
            super()._route(sender, message)


def test_withheld_messages_are_detected():
    async def scenario():
        async with network("alice", "bob", server_cls=DroppingRelay) as net:
            alice, _ = await net.join("alice")
            _, bob_inbox = await net.join("bob")
            for text in ("meet at 8", "don't go, it's a trap", "see you"):
                await alice.send(DirectChat("bob"), text)
            assert (await bob_inbox.next_message())[1] == "meet at 8"
            assert (await bob_inbox.next_message())[1] == "see you"
            assert any("1 message" in n and "missing" in n for n in bob_inbox.notices)

    run(scenario())


class SwappingRelay(SpyServer):
    """Withholds Alice's second message and forwards garbage in its place,
    forcing a re-key so the next message starts a fresh counter."""

    def _route(self, sender, message):
        if isinstance(message, Cipher) and message.counter == 1 and sender.username == "alice":
            message = dataclasses.replace(message, ciphertext=b"\x00" * len(message.ciphertext))
        super()._route(sender, message)


def test_forced_rekey_still_warns_about_lost_messages():
    async def scenario():
        async with network("alice", "bob", server_cls=SwappingRelay) as net:
            alice, _ = await net.join("alice")
            _, bob_inbox = await net.join("bob")
            await alice.send(DirectChat("bob"), "meet at 8")
            await alice.send(DirectChat("bob"), "don't go, it's a trap")
            assert (await bob_inbox.next_message())[1] == "meet at 8"
            await bob_inbox.wait_for_notice("WARNING", "may have been lost")
            await asyncio.sleep(0.1)  # re-key completes
            await alice.send(DirectChat("bob"), "see you")
            assert (await bob_inbox.next_message())[1] == "see you"

    run(scenario())


def test_normal_traffic_raises_no_missing_warning():
    async def scenario():
        async with network("alice", "bob", "carol") as net:
            alice, alice_inbox = await net.join("alice")
            bob, bob_inbox = await net.join("bob")
            _, carol_inbox = await net.join("carol")
            for i in range(3):
                await alice.send(GroupChat("friends", ["bob", "carol"]), f"hi {i}")
                await bob.send(DirectChat("alice"), f"yo {i}")
            for inbox in (bob_inbox, carol_inbox, alice_inbox):
                for _ in range(3):
                    await inbox.next_message()
            assert not any("missing" in n for i in (alice_inbox, bob_inbox, carol_inbox) for n in i.notices)

    run(scenario())


def test_closing_on_purpose_is_not_reported_as_disconnect():
    async def scenario():
        async with network("alice") as net:
            alice, alice_inbox = await net.join("alice")
            await alice.close()
            await asyncio.sleep(0.05)
            assert not any("disconnected" in n for n in alice_inbox.notices)

    run(scenario())


def test_server_going_away_is_reported():
    async def scenario():
        async with network("alice") as net:
            alice, alice_inbox = await net.join("alice")
            await net.server.stop()
            await alice_inbox.wait_for_notice("disconnected")

    run(scenario())


def test_sending_to_unknown_contact_is_refused():
    async def scenario():
        async with network("alice") as net:
            alice, _ = await net.join("alice")
            with pytest.raises(ClientError):
                await alice.send(DirectChat("zed"), "hi")
            with pytest.raises(ClientError):
                await alice.send(GroupChat("g", ["zed"]), "hi")

    run(scenario())


def test_invalid_text_is_refused():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await net.join("alice")
            with pytest.raises(ClientError):
                await alice.send(DirectChat("bob"), "\x1b[2Jgotcha")

    run(scenario())


def test_login_refused_by_allowlist():
    async def scenario():
        async with network(members={}) as net:
            with pytest.raises(LoginError) as refused:
                await net.join("alice")
            assert "not a member" in str(refused.value)
            assert refused.value.__cause__ is not refused.value

    run(scenario())


def test_a_refused_login_says_who_can_let_you_in():
    async def scenario():
        async with network(members={}) as net:
            with pytest.raises(LoginError, match="ask the relay's host to add you"):
                await net.join("alice")

    run(scenario())


def test_a_relay_that_never_answers_gives_a_readable_error():
    # A firewall that drops packets, or a port where something else listens.
    async def scenario():
        silent = []
        server = await asyncio.start_server(lambda reader, writer: silent.append(writer), HOST, 0)
        port = server.sockets[0].getsockname()[1]
        client = ChattyClient("alice", Identity.generate(), {}, Recorder())
        try:
            with pytest.raises(LoginError) as failed:
                await client.connect(HOST, port, pin=bytes(32), timeout=0.2)
            assert str(failed.value) == f"cannot reach {HOST}:{port}: no answer within 0.2 seconds"
        finally:
            for writer in silent:
                writer.close()
            server.close()
            await server.wait_closed()

    run(scenario())


def test_a_relay_that_cuts_the_tls_handshake_off_gives_a_readable_error():
    # A relay without TLS resets the connection when a TLS hello arrives, and
    # that ConnectionResetError has no message of its own.
    async def scenario():
        server = RelayServer(name=HOST)
        await server.start(HOST, 0)
        client = ChattyClient("alice", Identity.generate(), {}, Recorder())
        try:
            with pytest.raises(LoginError) as failed:
                await client.connect(HOST, server.port, pin=bytes(32), timeout=5)
            assert str(failed.value.__cause__) == ""
            assert str(failed.value) == f"cannot reach {HOST}:{server.port}: the connection was cut off"
        finally:
            await server.stop()

    run(scenario())


def test_removing_a_contact_mid_chat_stops_sending_and_receiving():
    async def scenario():
        async with network("alice", "bob") as net:
            contacts = {"bob": net.identities["bob"].public}  # live: edited below
            alice, alice_inbox = await net.join("alice", contacts=contacts)
            bob, _ = await net.join("bob")
            await bob.send(DirectChat("alice"), "hello")
            assert await alice_inbox.next_message() == ("bob", "hello", None)

            del contacts["bob"]  # e.g. removed in another terminal: key compromised
            with pytest.raises(ClientError, match="not verified contacts: bob"):
                await alice.send(DirectChat("bob"), "still there?")
            await bob.send(DirectChat("alice"), "let me in")
            await alice_inbox.wait_for_notice("unknown user", "bob")
            assert alice_inbox.messages.empty()

    run(scenario())


def test_changed_contact_key_discards_the_old_session():
    async def scenario():
        async with network("alice", "bob") as net:
            contacts = {"bob": net.identities["bob"].public}
            alice, alice_inbox = await net.join("alice", contacts=contacts)
            bob, bob_inbox = await net.join("bob")
            await alice.send(DirectChat("bob"), "hi")
            assert (await bob_inbox.next_message())[1] == "hi"

            # Alice now trusts a different key for "bob": the session made with
            # the old key must not be used in either direction.
            contacts["bob"] = Identity.generate().public
            await bob.send(DirectChat("alice"), "from the old key")
            await alice_inbox.wait_for_notice("could not decrypt", "bob")
            await alice.send(DirectChat("bob"), "for the new key only")
            # Alice re-keys for the new key, which the real Bob cannot answer.
            await bob_inbox.wait_for_notice("WARNING", "invalid handshake", "alice")
            await asyncio.sleep(0.1)
            assert alice_inbox.messages.empty() and bob_inbox.messages.empty()
            assert all(b"for the new key only" not in w for w in net.server.seen)

    run(scenario())


@pytest.mark.parametrize("change", ["remove", "rekey"])
def test_unsent_messages_dropped_by_a_contact_change_are_reported(change):
    # Messages waiting for a handshake are thrown away when the contact is
    # removed or re-keyed. The user believes they were sent, so say so.
    async def scenario():
        async with network("alice", "bob") as net:
            contacts = {"bob": net.identities["bob"].public}
            alice, alice_inbox = await net.join("alice", contacts=contacts)
            silent_bob = await raw_login(net.server, "bob", net.identities["bob"])  # never answers
            await alice.send(DirectChat("bob"), "one")
            await alice.send(DirectChat("bob"), "two")
            assert alice_inbox.notices == []

            if change == "remove":
                del contacts["bob"]
                with pytest.raises(ClientError, match="not verified contacts: bob"):
                    await alice.send(DirectChat("bob"), "three")
            else:
                contacts["bob"] = Identity.generate().public
                await alice.send(DirectChat("bob"), "three")  # queued for the new key
            assert any("2" in n and "bob" in n and "not sent" in n for n in alice_inbox.notices)
            await silent_bob.close()

    run(scenario())


def test_send_when_not_connected():
    async def scenario():
        client = ChattyClient("alice", Identity.generate(), {"bob": Identity.generate().public}, Recorder())
        with pytest.raises(ClientError):
            await client.send(DirectChat("bob"), "hi")

    run(scenario())


async def raw_session(net, name, peer):
    """Log in as ``name`` without ChattyClient and complete a handshake with
    ``peer``, to send hand-made encrypted messages (a modified client)."""
    conn = await raw_login(net.server, name, net.identities[name])
    handshake = Handshake(net.identities[name], net.identities[peer].public)
    offer = handshake.offer()
    await conn.send(Offer(peer=peer, ephemeral=offer.ephemeral, signature=offer.signature, reply=False))
    reply = await conn.receive()
    assert isinstance(reply, Offer) and reply.reply
    session = handshake.complete(HandshakeOffer(reply.ephemeral, reply.signature, reply.reply))
    return conn, session


async def send_raw(conn, session, sender, recipient, plaintext):
    ad = ChattyClient._associated_data(sender, recipient)
    counter, ciphertext = session.encrypt(plaintext, ad)
    await conn.send(Cipher(peer=recipient, counter=counter, ciphertext=ciphertext))


def test_relay_sees_the_same_size_for_texts_of_different_lengths():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await net.join("alice")
            _, bob_inbox = await net.join("bob")
            for text in ("k", "see you at eight, and please bring the chocolate cake" * 3):
                await alice.send(DirectChat("bob"), text)
                await bob_inbox.next_message()
            sizes = {len(Message.decode(w).ciphertext) for w in net.server.seen if b'"cipher"' in w}
            assert sizes == {PADDED_SIZES[0] + TAG_SIZE}

    run(scenario())


def test_unpadded_body_is_rejected_as_a_malformed_message():
    # A modified client sends a well-formed body without padding.
    async def scenario():
        async with network("alice", "bob") as net:
            _, alice_inbox = await net.join("alice")
            conn, session = await raw_session(net, "bob", "alice")
            await send_raw(conn, session, "bob", "alice", ChatBody(text="unpadded", group=None).encode())
            await alice_inbox.wait_for_notice("bob", "malformed")
            assert alice_inbox.messages.empty()
            await send_raw(conn, session, "bob", "alice", pad(ChatBody(text="padded", group=None).encode()))
            assert await alice_inbox.next_message() == ("bob", "padded", None)
            await conn.close()

    run(scenario())


# --- delivery accounting ----------------------------------------------------------

FAST = {"ack_delay": 0.05, "confirm_timeout": 0.5}  # short timers, so tests are quick


async def until(condition):
    """Wait until ``condition()`` holds (or fail after TIMEOUT)."""
    async def poll():
        while not condition():
            await asyncio.sleep(0.01)

    await asyncio.wait_for(poll(), TIMEOUT)


def accounting_notices(inbox):
    return [n for n in inbox.notices if any(w in n for w in ("missing", "never delivered", "not confirmed"))]


class MeddlingRelay(SpyServer):
    """A malicious relay the test steers: it drops, or garbles once, what alice encrypts."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.mode = None  # None, "drop" or "garble"
        self.dropped = 0

    def _route(self, sender, message):
        if isinstance(message, Cipher) and sender.username == "alice" and self.mode:
            if self.mode == "drop":
                self.dropped += 1
                return
            self.mode = None
            message = dataclasses.replace(message, ciphertext=b"\x00" * len(message.ciphertext))
        super()._route(sender, message)


def test_withheld_last_message_is_reported_as_not_confirmed():
    # No later message reveals a gap at the end, so only the missing
    # acknowledgement can tell the sender.
    async def scenario():
        async with network("alice", "bob", server_cls=MeddlingRelay) as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "meet at 8")
            assert (await bob_inbox.next_message())[1] == "meet at 8"
            net.server.mode = "drop"
            await alice.send(DirectChat("bob"), "bring the documents")
            await alice_inbox.wait_for_notice("not confirmed", "bob")
            assert accounting_notices(alice_inbox) == [n for n in alice_inbox.notices if "not confirmed" in n]
            assert len(accounting_notices(alice_inbox)) == 1 and "1 message(s) to bob" in alice_inbox.notices[-1]
            assert bob_inbox.messages.empty() and bob_inbox.notices == []

    run(scenario())


def test_normal_traffic_is_confirmed_without_warnings():
    async def scenario():
        async with network("alice", "bob", "carol") as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            bob, bob_inbox = await net.join("bob", **FAST)
            _, carol_inbox = await net.join("carol", **FAST)
            for i in range(5):
                await alice.send(GroupChat("friends", ["bob", "carol"]), f"hi {i}")
                await bob.send(DirectChat("alice"), f"yo {i}")
            for inbox in (bob_inbox, carol_inbox, alice_inbox):
                for _ in range(5):
                    await inbox.next_message()
            await asyncio.sleep(3 * FAST["confirm_timeout"])  # every timer has run out
            for inbox in (alice_inbox, bob_inbox, carol_inbox):
                assert inbox.notices == [] and inbox.messages.empty()

    run(scenario())


def test_acks_are_never_shown_and_never_acknowledged():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "one message")
            assert (await bob_inbox.next_message())[1] == "one message"
            await until(lambda: net.server.ciphers("bob"))
            await asyncio.sleep(10 * FAST["ack_delay"])  # long enough for any ack ping-pong
            assert len(net.server.ciphers("alice")) == 1  # the text; bob's ack was not acked
            assert len(net.server.ciphers("bob")) == 1    # a single idle ack
            assert alice_inbox.messages.empty() and bob_inbox.messages.empty()
            assert alice_inbox.notices == [] and bob_inbox.notices == []

    run(scenario())


def test_a_reply_carries_the_ack_so_no_separate_ack_is_sent():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await net.join("alice", ack_delay=0.3, confirm_timeout=1.0)
            bob, bob_inbox = await net.join("bob", ack_delay=0.3, confirm_timeout=1.0)
            await alice.send(DirectChat("bob"), "pizza?")
            await bob_inbox.next_message()
            await bob.send(DirectChat("alice"), "yes")  # well within bob's ack delay
            await alice_inbox.next_message()
            await asyncio.sleep(1.5)  # past every timer: alice idle-acks bob's reply
            assert len(net.server.ciphers("bob")) == 1
            assert len(net.server.ciphers("alice")) == 2
            assert alice_inbox.notices == [] and bob_inbox.notices == []

    run(scenario())


def test_forced_rekey_reports_messages_lost_at_the_end_of_the_previous_session():
    # The relay withholds the tail of the session, then forces a re-key so the
    # counters restart and no later message in the old session reveals the gap.
    async def scenario():
        async with network("alice", "bob", server_cls=MeddlingRelay) as net:
            alice, _ = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "one")
            assert (await bob_inbox.next_message())[1] == "one"
            net.server.mode = "drop"
            await alice.send(DirectChat("bob"), "two")
            await alice.send(DirectChat("bob"), "three")
            await until(lambda: net.server.dropped == 2)
            net.server.mode = "garble"
            await alice.send(DirectChat("bob"), "four")
            await bob_inbox.wait_for_notice("could not decrypt")
            await bob_inbox.wait_for_notice("previous session", "never delivered")
            lost = [n for n in bob_inbox.notices if "never delivered" in n]
            assert lost == [n for n in lost if "3 message(s) from alice" in n] and len(lost) == 1
            assert bob_inbox.messages.empty()

    run(scenario())


def test_a_bounced_automatic_ack_does_not_claim_a_message_was_lost():
    # Bob only received; his automatic ack bounces because Alice already quit.
    # He wrote nothing, so he must not be told a message was not delivered.
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "bye")
            await bob_inbox.next_message()
            await alice.close()
            await until(lambda: "alice" not in net.server._online)
            await bob_inbox.wait_for_notice("alice", "not online")
            assert not any("not delivered" in n for n in bob_inbox.notices)

    run(scenario())


def test_messages_to_an_offline_peer_are_not_also_reported_unconfirmed():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            bob, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "hi")
            await bob_inbox.next_message()
            await bob.close()
            await until(lambda: "bob" not in net.server._online)
            await alice.send(DirectChat("bob"), "still there?")
            await alice_inbox.wait_for_notice("bob", "not online")
            await asyncio.sleep(2 * FAST["confirm_timeout"])
            # One notice: unconfirmed messages are named in it, never reported separately.
            (notice,) = alice_inbox.notices
            assert "not online" in notice

    run(scenario())


# --- periodic re-key --------------------------------------------------------------

def session_of(client, peer):
    return client._links[peer].session


async def rekeyed(client, peer, old):
    await until(lambda: peer in client._links and session_of(client, peer) is not old)


def test_rekey_after_n_messages_stops_using_the_old_session():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await net.join("alice", rekey_after_messages=3, **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "m0")
            await until(lambda: "bob" in alice._links)
            old = session_of(alice, "bob")
            for i in range(1, 3):
                await alice.send(DirectChat("bob"), f"m{i}")
            await rekeyed(alice, "bob", old)
            for i in range(3, 5):
                await alice.send(DirectChat("bob"), f"m{i}")
            assert [(await bob_inbox.next_message())[1] for _ in range(5)] == [f"m{i}" for i in range(5)]
            assert old.next_send_counter == 3  # nothing more was sent with the old keys
            assert alice_inbox.notices == [] and bob_inbox.notices == []

    run(scenario())


def test_rekey_after_some_time_in_use():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await net.join("alice", rekey_after_seconds=0.2, **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "early")
            await until(lambda: "bob" in alice._links)
            old = session_of(alice, "bob")
            await asyncio.sleep(0.3)
            assert session_of(alice, "bob") is old  # only a session in use is re-keyed
            await alice.send(DirectChat("bob"), "later")
            await rekeyed(alice, "bob", old)
            await alice.send(DirectChat("bob"), "fresh keys")
            assert [(await bob_inbox.next_message())[1] for _ in range(3)] == ["early", "later", "fresh keys"]
            assert alice_inbox.notices == [] and bob_inbox.notices == []

    run(scenario())


UNLIMITED = {"rate": 1000.0, "burst": 1000}  # bursts of test traffic, not a flood


def test_messages_in_flight_during_a_rekey_are_delivered_without_warnings():
    # Alice keeps writing while her re-key is under way: Bob switches to the
    # new session first, then still receives her messages in the old one.
    async def scenario():
        async with network("alice", "bob", **UNLIMITED) as net:
            alice, alice_inbox = await net.join("alice", rekey_after_messages=2, **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "m0")
            await until(lambda: "bob" in alice._links)
            first = session_of(alice, "bob")
            for i in range(1, 20):
                await alice.send(DirectChat("bob"), f"m{i}")
            assert [(await bob_inbox.next_message())[1] for _ in range(20)] == [f"m{i}" for i in range(20)]
            await rekeyed(alice, "bob", first)  # Bob's answer may arrive after his last message
            await asyncio.sleep(2 * FAST["confirm_timeout"])
            assert alice_inbox.notices == [] and bob_inbox.notices == []

    run(scenario())


def test_many_messages_across_several_rekeys_both_ways():
    async def scenario():
        async with network("alice", "bob", **UNLIMITED) as net:
            alice, alice_inbox = await net.join("alice", rekey_after_messages=3, **FAST)
            bob, bob_inbox = await net.join("bob", rekey_after_messages=4, **FAST)
            await alice.send(DirectChat("bob"), "hi")
            await bob_inbox.next_message()
            first = session_of(alice, "bob")
            for i in range(30):  # both sides re-key, often at the same moment
                await asyncio.gather(alice.send(DirectChat("bob"), f"a{i}"), bob.send(DirectChat("alice"), f"b{i}"))
            assert [(await bob_inbox.next_message())[1] for _ in range(30)] == [f"a{i}" for i in range(30)]
            assert [(await alice_inbox.next_message())[1] for _ in range(30)] == [f"b{i}" for i in range(30)]
            await asyncio.sleep(2 * FAST["confirm_timeout"])
            assert alice_inbox.notices == [] and bob_inbox.notices == []
            assert alice_inbox.messages.empty() and bob_inbox.messages.empty()
            assert session_of(alice, "bob") is not first
            # Both ended on the same session: it still works both ways.
            await alice.send(DirectChat("bob"), "still in sync?")
            await bob.send(DirectChat("alice"), "yes")
            assert (await bob_inbox.next_message())[1] == "still in sync?"
            assert (await alice_inbox.next_message())[1] == "yes"

    run(scenario())


def test_stolen_session_keys_stop_working_after_a_rekey():
    # Post-compromise security: someone who copied Bob's session keys (a
    # memory snapshot) can read Alice's messages only until the next re-key.
    async def scenario():
        async with network("alice", "bob") as net:
            alice, _ = await net.join("alice", rekey_after_messages=3, **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "m0")
            await bob_inbox.next_message()
            snapshot = copy.deepcopy(session_of(net.clients["bob"], "alice"))
            old = session_of(alice, "bob")
            await alice.send(DirectChat("bob"), "m1")
            await alice.send(DirectChat("bob"), "m2")
            await rekeyed(alice, "bob", old)
            sent_before = len(net.server.ciphers("alice"))
            for i in range(3, 9):
                await alice.send(DirectChat("bob"), f"m{i}")
            for _ in range(8):
                await bob_inbox.next_message()

            ad = ChattyClient._associated_data("alice", "bob")
            m1 = net.server.ciphers("alice")[1]
            assert b"m1" in copy.deepcopy(snapshot).decrypt(m1.counter, m1.ciphertext, ad)  # the thief could
            after = net.server.ciphers("alice")[sent_before:]
            assert len(after) >= 6
            for cipher in after:
                if cipher.counter < snapshot.next_receive_counter:
                    continue  # rejected by the counter alone; proves nothing
                with pytest.raises(CryptoError, match="failed authentication"):
                    copy.deepcopy(snapshot).decrypt(cipher.counter, cipher.ciphertext, ad)

    run(scenario())


class HoldingRelay(SpyServer):
    """Holds back alice's next encrypted message until the test releases it,
    so it arrives after a re-key (a slow or malicious relay)."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.hold = False
        self.held = None

    def _route(self, sender, message):
        if self.hold and sender.username == "alice" and isinstance(message, Cipher):
            self.hold, self.held = False, (sender, message)
            return
        super()._route(sender, message)

    def release(self):
        super()._route(*self.held)


@pytest.mark.parametrize("release", ["within the grace period", "after a newer message", "after the grace period"])
def test_old_session_accepts_late_messages_only_briefly(release):
    async def scenario():
        async with network("alice", "bob", server_cls=HoldingRelay) as net:
            alice, _ = await net.join("alice", rekey_after_messages=1, ack_delay=2.0, confirm_timeout=5.0)
            _, bob_inbox = await net.join("bob", old_session_grace=0.3, **FAST)
            await alice.send(DirectChat("bob"), "hello")
            await bob_inbox.next_message()
            old = session_of(alice, "bob")
            net.server.hold = True
            await alice.send(DirectChat("bob"), "late")  # the last message of the old session
            await rekeyed(alice, "bob", old)
            if release == "after a newer message":
                await alice.send(DirectChat("bob"), "newer")
                assert (await bob_inbox.next_message())[1] == "newer"
            elif release == "after the grace period":
                await asyncio.sleep(0.4)
            net.server.release()
            if release == "within the grace period":
                assert (await bob_inbox.next_message())[1] == "late"
                assert bob_inbox.notices == []
            else:  # the old keys are no longer accepted
                await bob_inbox.wait_for_notice("could not decrypt", "alice")
                assert bob_inbox.messages.empty()

    run(scenario())


def test_old_session_is_not_accepted_after_a_rekey_we_started():
    # Alice answers Bob's re-key and switches before answering, so nothing
    # authentic can follow in the old session. Someone holding its keys (a
    # memory snapshot) who injects a message through the relay is refused
    # at once, not only after the grace period.
    async def scenario():
        async with network("alice", "bob") as net:
            slow = {"ack_delay": 2.0, "confirm_timeout": 5.0}  # no message follows in the new session
            alice, _ = await net.join("alice", **slow)
            bob, bob_inbox = await net.join("bob", rekey_after_messages=1, old_session_grace=30.0, **slow)
            await alice.send(DirectChat("bob"), "hello")
            await bob_inbox.next_message()
            stolen = copy.deepcopy(session_of(alice, "bob"))
            old = session_of(bob, "alice")
            await bob.send(DirectChat("alice"), "hi")  # bob's first message: he re-keys
            await rekeyed(bob, "alice", old)

            ad = ChattyClient._associated_data("alice", "bob")
            counter, ciphertext = stolen.encrypt(pad(ChatBody(text="forged", group=None).encode()), ad)
            net.server._route(net.server._online["alice"], Cipher(peer="bob", counter=counter, ciphertext=ciphertext))
            await bob_inbox.wait_for_notice("could not decrypt", "alice")
            assert bob_inbox.messages.empty()

    run(scenario())


class OfferBlockingRelay(SpyServer):
    """Withholds alice's handshake offers while ``block`` is set."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.block = False

    def _route(self, sender, message):
        if self.block and sender.username == "alice" and isinstance(message, Offer):
            return
        super()._route(sender, message)


def test_a_rekey_that_does_not_complete_is_reported_and_retried():
    # A relay that withholds re-key offers would otherwise keep the old
    # (possibly stolen) keys in use forever without anyone noticing.
    async def scenario():
        async with network("alice", "bob", server_cls=OfferBlockingRelay) as net:
            alice, alice_inbox = await net.join("alice", rekey_after_messages=2, **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "m0")
            await bob_inbox.next_message()
            old = session_of(alice, "bob")
            net.server.block = True
            await alice.send(DirectChat("bob"), "m1")  # alice's re-key offer is withheld
            assert (await bob_inbox.next_message())[1] == "m1"  # still sent, with the old keys
            await alice_inbox.wait_for_notice("WARNING", "renew", "bob")
            assert session_of(alice, "bob") is old

            net.server.block = False
            await alice.send(DirectChat("bob"), "m2")  # the next message tries again
            await rekeyed(alice, "bob", old)
            assert (await bob_inbox.next_message())[1] == "m2"
            assert len([n for n in alice_inbox.notices if "renew" in n]) == 1
            assert bob_inbox.notices == []

    run(scenario())


def test_messages_waiting_for_an_unanswered_handshake_are_reported():
    # Bob has not added alice, so he ignores her handshake: her messages wait.
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", contacts={}, **FAST)
            await alice.send(DirectChat("bob"), "hi")
            await alice.send(DirectChat("bob"), "are you there?")
            await alice_inbox.wait_for_notice("2 message(s) to bob", "not sent")
            assert bob_inbox.messages.empty()

    run(scenario())


def test_after_a_gap_later_messages_are_confirmed_again():
    # Acks only confirm messages with nothing missing before them, so after a
    # gap the session could never confirm anything again. Report once, then
    # re-key so that delivery accounting starts afresh.
    async def scenario():
        async with network("alice", "bob", server_cls=MeddlingRelay) as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "one")
            await bob_inbox.next_message()
            net.server.mode = "drop"
            await alice.send(DirectChat("bob"), "two")
            await until(lambda: net.server.dropped == 1)
            net.server.mode = None
            await alice.send(DirectChat("bob"), "three")
            assert (await bob_inbox.next_message())[1] == "three"
            await alice_inbox.wait_for_notice("not confirmed", "bob")
            await alice.send(DirectChat("bob"), "four")
            assert (await bob_inbox.next_message())[1] == "four"
            await asyncio.sleep(3 * FAST["confirm_timeout"])
            assert len(accounting_notices(alice_inbox)) == 1
            assert len(bob_inbox.notices) == 1 and "1 message(s) from alice are missing" in bob_inbox.notices[0]

    run(scenario())


def test_unconfirmed_messages_are_reported_when_the_peer_starts_over():
    # Bob restarts. His new session cannot vouch for messages Alice sent in the
    # old one, so they must not count as confirmed by his acks.
    async def scenario():
        async with network("alice", "bob", server_cls=MeddlingRelay) as net:
            # A long confirm timeout: only the report at Bob's first message counts.
            alice, alice_inbox = await net.join("alice", ack_delay=0.05, confirm_timeout=5.0)
            bob, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "one")
            await bob_inbox.next_message()
            await until(lambda: net.server.ciphers("bob"))  # bob's ack of "one"
            net.server.mode = "drop"
            await alice.send(DirectChat("bob"), "two")
            await until(lambda: net.server.dropped == 1)
            net.server.mode = None

            await bob.close()
            await until(lambda: "bob" not in net.server._online)
            bob, bob_inbox = await net.join("bob", **FAST)
            await bob.send(DirectChat("alice"), "back")
            assert (await alice_inbox.next_message())[1] == "back"
            try:
                await alice_inbox.wait_for_notice("1 message(s) to bob", "not confirmed")
            finally:
                print("DBG2", alice_inbox.notices, alice._links["bob"].unconfirmed, alice._links["bob"].confirm_timer)

    run(scenario())


class DropNextRelay(SpyServer):
    """Drops the next encrypted message from ``victim`` once armed."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.victim = None

    def _route(self, sender, message):
        if isinstance(message, Cipher) and sender.username == self.victim:
            self.victim = None
            return
        super()._route(sender, message)


async def restart_with_first_message_withheld(net, bob_options):
    """Alice's "two" and, after Bob restarts, his first message are withheld."""
    alice, alice_inbox = await net.join("alice", ack_delay=0.05, confirm_timeout=2.0)
    bob, bob_inbox = await net.join("bob", **FAST)
    await alice.send(DirectChat("bob"), "one")
    await bob_inbox.next_message()
    await until(lambda: net.server.ciphers("bob"))  # bob's ack of "one"
    net.server.victim = "alice"
    await alice.send(DirectChat("bob"), "two")
    await until(lambda: net.server.victim is None)

    await bob.close()
    await until(lambda: "bob" not in net.server._online)
    net.server.victim = "bob"
    bob, bob_inbox = await net.join("bob", **bob_options)
    await bob.send(DirectChat("alice"), "back")
    # Alice announces the old session; Bob's idle ack of it shows the gap.
    await alice_inbox.wait_for_notice("1 message(s) from bob are missing")
    return alice_inbox


def test_acks_of_a_restarted_peer_do_not_confirm_old_messages_when_its_first_message_is_withheld():
    # As above, but the relay also withholds Bob's first message in the new
    # session: the one that shows he started over. His later acks still must
    # not confirm what Alice sent in the old session, which he never had.
    async def scenario():
        async with network("alice", "bob", server_cls=DropNextRelay) as net:
            # No re-key by Bob until Alice's "two" has timed out.
            alice_inbox = await restart_with_first_message_withheld(net, {"ack_delay": 0.05, "confirm_timeout": 5.0})
            await alice_inbox.wait_for_notice("1 message(s) to bob", "not confirmed")

    run(scenario())


def test_old_messages_are_not_confirmed_through_a_later_session():
    # As above, but Bob soon re-keys again (his "back" is unconfirmed). He
    # continues from the session after his restart, which never held Alice's
    # "two", so his acks in the next session must not confirm it either.
    async def scenario():
        async with network("alice", "bob", server_cls=DropNextRelay) as net:
            alice_inbox = await restart_with_first_message_withheld(net, FAST)
            await alice_inbox.wait_for_notice("1 message(s) to bob", "not confirmed")

    run(scenario())


class ForgingRelay(MeddlingRelay):
    """In "forge" mode, answers alice's next encrypted message with a false
    "not online" instead of delivering it."""

    def _route(self, sender, message):
        if self.mode == "forge" and sender.username == "alice" and isinstance(message, Cipher):
            self.mode = None
            sender.deliver(Undeliverable(peer=message.peer))
            return
        super()._route(sender, message)


def test_a_false_not_online_does_not_hide_unconfirmed_messages():
    # The relay withholds "two", then claims Bob went offline, which throws
    # away the session and with it the pending confirmation of "two".
    async def scenario():
        async with network("alice", "bob", server_cls=ForgingRelay) as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "one")
            await bob_inbox.next_message()
            await until(lambda: not alice._links["bob"].unconfirmed)  # "one" was confirmed
            net.server.mode = "drop"
            await alice.send(DirectChat("bob"), "two")
            net.server.mode = "forge"
            await alice.send(DirectChat("bob"), "three")
            await alice_inbox.wait_for_notice("bob", "not online")
            (notice,) = alice_inbox.notices
            assert "2 message(s) to bob not confirmed delivered" in notice

    run(scenario())


def test_a_peer_that_quits_confirms_what_it_received():
    # "bye", and Bob quits before his idle ack is due: Alice must not be told
    # that her last message may have been withheld.
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            # Also due for a re-key, which is pointless when quitting.
            bob, bob_inbox = await net.join("bob", ack_delay=2.0, rekey_after_messages=1)
            await alice.send(DirectChat("bob"), "bye")
            await bob_inbox.next_message()
            await bob.close()
            await asyncio.sleep(2 * FAST["confirm_timeout"])
            assert alice_inbox.notices == []
            assert not alice._links["bob"].unconfirmed
            assert [m.reply for s, m in net.server.routed if s == "bob" and isinstance(m, Offer)] == [True]

    run(scenario())


class LateReplyRelay(SpyServer):
    """Holds back bob's handshake replies until the test releases them."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.held = []

    def _route(self, sender, message):
        if sender.username == "bob" and isinstance(message, Offer) and message.reply:
            self.held.append((sender, message))
            return
        super()._route(sender, message)

    def release(self):
        for sender, message in self.held:
            super()._route(sender, message)


def test_a_late_reply_cannot_complete_a_newer_handshake():
    # Bob's reply to Alice's first request arrives only after she gave up on
    # it and asked again. Taking it for the answer to the new request would
    # give her a session Bob does not have, and lose her messages.
    async def scenario():
        async with network("alice", "bob", server_cls=LateReplyRelay) as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "one")
            await alice_inbox.wait_for_notice("1 message(s) to bob", "not sent yet")
            await alice.send(DirectChat("bob"), "two")  # asks again
            await until(lambda: len(net.server.held) == 2)
            net.server.release()  # the late reply first, then the new one
            assert [(await bob_inbox.next_message())[1] for _ in range(2)] == ["one", "two"]
            assert bob_inbox.notices == []

    run(scenario())


def test_acks_are_not_acknowledged_after_a_rekey_either():
    # Only a session's first message announces the previous session, and only
    # that announcement is acked: acks carrying it again would be acked in
    # turn, forever (until the next re-key).
    async def scenario():
        async with network("alice", "bob", server_cls=MeddlingRelay) as net:
            alice, _ = await net.join("alice", **FAST)
            bob, bob_inbox = await net.join("bob", **FAST)
            await bob.send(DirectChat("alice"), "hi")  # both send in the first session
            await net.listeners["alice"].next_message()
            await alice.send(DirectChat("bob"), "one")
            await bob_inbox.next_message()
            old = session_of(alice, "bob")
            net.server.mode = "garble"
            await alice.send(DirectChat("bob"), "two")  # bob cannot decrypt it: re-key
            await rekeyed(alice, "bob", old)
            await asyncio.sleep(10 * FAST["ack_delay"])  # any ping-pong is under way by now
            sent = len(net.server.ciphers("alice")) + len(net.server.ciphers("bob"))
            await asyncio.sleep(10 * FAST["ack_delay"])
            assert len(net.server.ciphers("alice")) + len(net.server.ciphers("bob")) == sent

    run(scenario())


def test_a_message_after_a_gap_does_not_confirm_the_missing_one():
    async def scenario():
        async with network("alice", "bob", server_cls=MeddlingRelay) as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "one")
            await bob_inbox.next_message()
            net.server.mode = "drop"
            await alice.send(DirectChat("bob"), "two")
            await until(lambda: net.server.dropped == 1)
            net.server.mode = None
            await alice.send(DirectChat("bob"), "three")
            assert (await bob_inbox.next_message())[1] == "three"
            await alice_inbox.wait_for_notice("not confirmed", "bob")
            assert "2 message(s) to bob" in alice_inbox.notices[0]  # "two" and "three"

    run(scenario())


def test_messages_carried_over_are_not_reported_again_later():
    # Bob restarts; Alice reports her unconfirmed message at his first
    # message, and must not be woken again by the deadline it had.
    async def scenario():
        async with network("alice", "bob", server_cls=MeddlingRelay) as net:
            alice, alice_inbox = await net.join("alice", ack_delay=0.05, confirm_timeout=1.0)
            bob, bob_inbox = await net.join("bob", ack_delay=0.05, confirm_timeout=1.0)
            await alice.send(DirectChat("bob"), "one")
            await bob_inbox.next_message()
            await until(lambda: net.server.ciphers("bob"))  # bob's ack of "one"
            net.server.mode = "drop"
            await alice.send(DirectChat("bob"), "two")
            await until(lambda: net.server.dropped == 1)
            net.server.mode = None

            await bob.close()
            await until(lambda: "bob" not in net.server._online)
            # Bob's next ack comes after that deadline.
            bob, bob_inbox = await net.join("bob", ack_delay=2.0, confirm_timeout=1.0)
            await bob.send(DirectChat("alice"), "back")
            await alice_inbox.wait_for_notice("1 message(s) to bob", "not confirmed")
            await asyncio.sleep(1.2)  # past the deadline of "two"
            assert len(accounting_notices(alice_inbox)) == 1

    run(scenario())


def test_a_reply_to_a_handshake_given_up_on_is_ignored_quietly():
    # It is late, not forged: no warning, and nothing is answered.
    async def scenario():
        async with network("alice", "bob", server_cls=LateReplyRelay) as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "one")
            await alice_inbox.wait_for_notice("1 message(s) to bob", "not sent yet")
            offers = len([m for s, m in net.server.routed if s == "alice" and isinstance(m, Offer)])
            net.server.release()
            await asyncio.sleep(0.2)  # time to (wrongly) react
            assert len(alice_inbox.notices) == 1 and "bob" not in alice._links
            assert len([m for s, m in net.server.routed if s == "alice" and isinstance(m, Offer)]) == offers

    run(scenario())


def test_timers_of_a_replaced_session_have_no_effect():
    # A timer can fire just before its session is replaced; the task it starts
    # then waits for the lock and runs afterwards. It must not use the old keys.
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await net.join("alice", rekey_after_messages=2, **FAST)
            bob, bob_inbox = await net.join("bob", **FAST)
            await alice.send(DirectChat("bob"), "m0")
            await until(lambda: "bob" in alice._links)
            old = alice._links["bob"]
            await alice.send(DirectChat("bob"), "m1")
            await rekeyed(alice, "bob", old.session)
            for _ in range(2):
                await bob_inbox.next_message()
            # Traffic has settled: Bob has confirmed m0 and m1 in the new session
            # (after Alice's announcement of them there), and nobody owes an ack.
            new, bobs = alice._links["bob"], bob._links["alice"]
            await until(lambda: not new.unconfirmed and not new.ack_due and not bobs.ack_due)
            routed = len(net.server.routed)
            old.ack_due = True  # it owed an ack when its timer fired
            await alice._send_idle_ack("bob", old)
            await alice._renew("bob", old)  # its confirmation deadline had passed
            await asyncio.sleep(0.2)  # time for anything sent to reach the relay
            assert len(net.server.routed) == routed
            assert alice_inbox.notices == [] and bob_inbox.notices == []

    run(scenario())


def test_nothing_is_reported_after_closing():
    async def scenario():
        async with network("alice", "bob") as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            _, bob_inbox = await net.join("bob", ack_delay=2.0)  # no ack before alice's deadline
            await alice.send(DirectChat("bob"), "hi")
            await bob_inbox.next_message()
            await alice.close()
            await asyncio.sleep(2 * FAST["confirm_timeout"])
            assert alice_inbox.notices == []

    run(scenario())


class HoldBobRelay(SpyServer):
    """Holds back bob's next encrypted message until the test releases it."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.hold = False
        self.held = None

    def _route(self, sender, message):
        if self.hold and sender.username == "bob" and isinstance(message, Cipher):
            self.hold, self.held = False, (sender, message)
            return
        super()._route(sender, message)


def test_a_late_message_in_the_old_session_does_not_count_for_the_new_one():
    # Bob's last message in the old session arrives after Alice switched. Its
    # accounting is about the old session: taken for the new one's first
    # message, it would say Bob started over.
    async def scenario():
        async with network("alice", "bob", server_cls=HoldBobRelay) as net:
            alice, alice_inbox = await net.join("alice", **FAST)
            bob, bob_inbox = await net.join("bob", rekey_after_messages=1, ack_delay=2.0, confirm_timeout=5.0)
            await alice.send(DirectChat("bob"), "a0")
            await bob_inbox.next_message()
            old = session_of(alice, "bob")
            net.server.hold = True
            await bob.send(DirectChat("alice"), "b0")  # held; bob re-keys right after it
            await rekeyed(alice, "bob", old)  # "a0" is carried over, still unconfirmed
            net.server._route(*net.server.held)
            assert await alice_inbox.next_message() == ("bob", "b0", None)
            await asyncio.sleep(0.1)
            assert alice_inbox.notices == []

    run(scenario())
