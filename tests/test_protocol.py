import asyncio
import contextlib
import base64
import json

import pytest

from chatty.protocol import (
    MAX_FRAME,
    Auth,
    Challenge,
    Cipher,
    Connection,
    ConnectionClosed,
    Error,
    Hello,
    Message,
    Offer,
    Ping,
    ProtocolError,
    Routed,
    Undeliverable,
    Welcome,
    auth_payload,
)

KEY = b"\x01" * 32
SIG = b"\x02" * 64

SAMPLES = [
    Hello(username="alice", identity=KEY),
    Challenge(nonce=KEY, server="relay.example.org"),
    Auth(signature=SIG),
    Welcome(),
    Ping(),
    Offer(peer="bob", ephemeral=KEY, signature=SIG, reply=False),
    Offer(peer="bob", ephemeral=KEY, signature=SIG, reply=True),
    Undeliverable(peer="bob"),
    Cipher(peer="bob", counter=7, ciphertext=b"\x00" * 40),
    Error(reason="bob is not online"),
]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


# --- message encoding / validation ---------------------------------------

@pytest.mark.parametrize("msg", SAMPLES, ids=lambda m: type(m).__name__)
def test_roundtrip_every_message_type(msg):
    assert Message.decode(msg.encode()) == msg


def test_routed_messages_share_a_base_class():
    assert isinstance(Offer(peer="bob", ephemeral=KEY, signature=SIG, reply=False), Routed)
    assert isinstance(Cipher(peer="bob", counter=0, ciphertext=b"x" * 16), Routed)
    assert not isinstance(Hello(username="a", identity=KEY), Routed)
    # Only the server may say a message was undeliverable; clients cannot route it.
    assert not isinstance(Undeliverable(peer="bob"), Routed)


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"\xff\xfe",                                         # not UTF-8
        b"[]",                                               # not an object
        b'{"type": "welcome", "type": "error"}',             # duplicate keys
        b'{"type": "nope"}',                                 # unknown type
        b'{"no_type": 1}',
        b'{"type": "welcome", "extra": 1}',                  # unexpected field
        b'{"type": "error"}',                                # missing field
        b'{"type": "error", "reason": 5}',                   # wrong type
        b'{"type": "cipher", "peer": "bob", "counter": NaN, "ciphertext": "AAAA"}',
        b'{"type": []}',                                     # unhashable type
        b'{"type": {"a": 1}}',
        '{"type": "welcome"}'.encode("utf-16"),              # only UTF-8 accepted
        # deep nesting (named: pytest puts a test's name into an environment
        # variable, and Windows refuses one of 100,000 characters)
        pytest.param(b"[" * 100_000, id="deep-nesting"),
    ],
)
def test_malformed_messages_are_rejected(raw):
    with pytest.raises(ProtocolError):
        Message.decode(raw)


@pytest.mark.parametrize(
    "fields",
    [
        {"counter": -1},
        {"counter": 2**64},
        {"counter": True},                  # bool is not an int here
        {"counter": 1.5},
        {"ciphertext": ""},                 # empty
        {"ciphertext": "***"},              # not base64
        {"ciphertext": "AAB="},             # non-canonical base64
        {"ciphertext": b64(b"x" * (MAX_FRAME))},  # too large
        {"peer": "Bob!"},                   # illegal username
        {"peer": ""},
        {"peer": "a" * 33},
    ],
)
def test_invalid_field_values_are_rejected(fields):
    data = {"type": "cipher", "peer": "bob", "counter": 0, "ciphertext": b64(b"x" * 16)}
    data.update(fields)
    with pytest.raises(ProtocolError):
        Message.decode(json.dumps(data).encode())


@pytest.mark.parametrize("reply", [1, 0, "true", None])
def test_bool_field_rejects_non_bools(reply):
    data = {"type": "offer", "peer": "bob", "ephemeral": b64(KEY), "signature": b64(SIG), "reply": reply}
    with pytest.raises(ProtocolError):
        Message.decode(json.dumps(data).encode())


def test_blob_with_wrong_exact_size_is_rejected():
    raw = json.dumps({"type": "challenge", "nonce": b64(b"x" * 31), "server": "relay"}).encode()
    with pytest.raises(ProtocolError):
        Message.decode(raw)


@pytest.mark.parametrize("server", ["", "Relay.org", "relay org", "relay/x", "a" * 254])
def test_challenge_rejects_invalid_server_names(server):
    with pytest.raises(ProtocolError):
        Challenge(nonce=KEY, server=server)


def test_challenge_accepts_hostnames_and_ip_addresses():
    for server in ("relay.example.org", "10.0.0.1", "::1", "fe80::1"):
        assert Challenge(nonce=KEY, server=server).server == server


def test_auth_payload_binds_nonce_username_and_server_unambiguously():
    payloads = {
        auth_payload(KEY, "alice", "relay"),
        auth_payload(KEY, "bob", "relay"),
        auth_payload(KEY, "alice", "other"),
        auth_payload(b"\x03" * 32, "alice", "relay"),
        # Moving characters between server and username must change the bytes.
        auth_payload(KEY, "ab", "c"),
        auth_payload(KEY, "b", "ca"),
    }
    assert len(payloads) == 6


def test_invalid_messages_cannot_be_constructed():
    with pytest.raises(ProtocolError):
        Hello(username="alice", identity=b"short")
    with pytest.raises(ProtocolError):
        Cipher(peer="bob", counter=-5, ciphertext=b"x")


@pytest.mark.parametrize("reason", ["\x1b[2J fake screen", "line\nbreak", "bell\x07", "‮RTL override"])
def test_text_rejects_control_characters(reason):
    # Prevents terminal escape-sequence injection when the text is displayed.
    with pytest.raises(ProtocolError):
        Error(reason=reason)


def test_error_reason_is_length_limited():
    with pytest.raises(ProtocolError):
        Error(reason="x" * 1000)


# --- framing over a real stream -------------------------------------------

@contextlib.asynccontextmanager
async def socket_pair(read_timeout=None):
    """Yield (raw client writer, client Connection, server-side Connection)."""
    accepted: asyncio.Future = asyncio.get_running_loop().create_future()

    async def on_connect(reader, writer):
        accepted.set_result(Connection(reader, writer, read_timeout=read_timeout))

    server = await asyncio.start_server(on_connect, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    client, server_side = Connection(reader, writer), await accepted
    try:
        yield writer, client, server_side
    finally:
        await client.close()
        await server_side.close()
        server.close()
        await server.wait_closed()


def test_connection_send_and_receive():
    async def scenario():
        async with socket_pair() as (_, client, server_side):
            for msg in SAMPLES:
                await client.send(msg)
            return [await server_side.receive() for _ in SAMPLES]

    assert asyncio.run(scenario()) == SAMPLES


@pytest.mark.parametrize("length", [0, MAX_FRAME + 1, 2**32 - 1])
def test_bad_frame_length_is_rejected_before_reading_body(length):
    async def scenario():
        async with socket_pair() as (raw, _, server_side):
            # Announce the frame but send no body: the reader must reject the
            # header immediately rather than wait for (or allocate) the body.
            raw.write(length.to_bytes(4, "big"))
            await raw.drain()
            with pytest.raises(ProtocolError):
                await asyncio.wait_for(server_side.receive(), timeout=1)

    asyncio.run(scenario())


def test_closed_connection_raises_connection_closed():
    async def scenario():
        async with socket_pair() as (_, client, server_side):
            await client.close()
            with pytest.raises(ConnectionClosed):
                await server_side.receive()

    asyncio.run(scenario())


def test_read_timeout():
    async def scenario():
        async with socket_pair(read_timeout=0.05) as (_, _client, server_side):
            with pytest.raises(ConnectionClosed):
                await server_side.receive()

    asyncio.run(scenario())


def test_sending_oversized_message_is_refused():
    class HugeMessage:
        def encode(self) -> bytes:
            return b"x" * (MAX_FRAME + 1)

    async def scenario():
        async with socket_pair() as (_, client, _server_side):
            with pytest.raises(ProtocolError):
                await client.send(HugeMessage())

    asyncio.run(scenario())
