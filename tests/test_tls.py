"""The relay's own certificate, and clients that pin it."""

import asyncio
import hashlib
import ipaddress
import ssl
import stat

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from chatty import tls
from chatty.client import ChattyClient, ClientListener, LoginError
from chatty.crypto import Identity
from chatty.protocol import Connection
from chatty.server import RelayServer

HOST = "127.0.0.1"
TIMEOUT = 3


class Recorder(ClientListener):
    def on_message(self, sender, text, group):
        pass

    def on_notice(self, text):
        pass


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def server_context(cert, key):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(cert, key)
    return context


def der_of(cert_path):
    return x509.load_pem_x509_certificate(cert_path.read_bytes()).public_bytes(serialization.Encoding.DER)


# --- the certificate -----------------------------------------------------------

def test_certificate_is_made_once_and_then_reused(tmp_path):
    cert, key = tls.ensure_certificate(tmp_path / "relay", "relay.example.org")
    first = cert.read_bytes(), key.read_bytes()
    assert tls.ensure_certificate(tmp_path / "relay", "relay.example.org") == (cert, key)
    assert (cert.read_bytes(), key.read_bytes()) == first


def test_private_key_and_directory_are_private(tmp_path, private):
    directory = tmp_path / "relay"
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)
    cert, key = tls.ensure_certificate(directory, "relay.example.org")
    assert private(directory, 0o700)
    assert private(key, 0o600)
    assert b"PRIVATE KEY" in key.read_bytes() and b"ENCRYPTED" not in key.read_bytes()


def test_a_directory_with_other_files_is_refused_and_left_alone(tmp_path):
    # e.g. `chatty serve --dir ~`: never make someone's home private, or fill it.
    directory = tmp_path / "home"
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)
    before = mode(directory)  # 0o755; Windows has no such modes, and shows 0o777
    (directory / "notes.txt").write_text("mine")
    with pytest.raises(FileExistsError, match="of its own"):
        tls.ensure_certificate(directory, "relay.example.org")
    assert mode(directory) == before
    assert sorted(p.name for p in directory.iterdir()) == ["notes.txt"]


def test_an_interrupted_first_run_is_not_a_foreign_directory(tmp_path):
    directory = tmp_path / "relay"
    directory.mkdir()
    (directory / (tls.KEY_FILE + ".tmp")).write_bytes(b"half a key")
    cert, key = tls.ensure_certificate(directory, "relay.example.org")
    server_context(cert, key)


def test_a_missing_key_makes_a_new_certificate(tmp_path):
    cert, key = tls.ensure_certificate(tmp_path, "relay.example.org")
    old = tls.certificate_fingerprint(cert)
    key.unlink()
    tls.ensure_certificate(tmp_path, "relay.example.org")
    assert tls.certificate_fingerprint(cert) != old
    server_context(cert, key)  # the pair matches


@pytest.mark.parametrize("name, alt", [
    ("relay.example.org", x509.DNSName("relay.example.org")),
    ("192.0.2.7", x509.IPAddress(ipaddress.ip_address("192.0.2.7"))),
])
def test_certificate_names_the_relay(tmp_path, name, alt):
    cert, _ = tls.ensure_certificate(tmp_path, name)
    parsed = x509.load_pem_x509_certificate(cert.read_bytes())
    assert list(parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) == [alt]


def test_fingerprint_is_the_sha256_of_the_certificate(tmp_path):
    cert, _ = tls.ensure_certificate(tmp_path, "relay.example.org")
    assert tls.certificate_fingerprint(cert) == hashlib.sha256(der_of(cert)).digest()


def test_parse_fingerprint():
    value = bytes(range(32))
    assert tls.parse_fingerprint(tls.format_fingerprint(value)) == value
    assert tls.parse_fingerprint(":".join(f"{b:02X}" for b in value)) == value  # openssl's style
    for bad in ("", "ab" * 31, "ab" * 33, "zz" * 32, " " + "ab" * 32, "ab " * 32):
        with pytest.raises(ValueError):
            tls.parse_fingerprint(bad)


# --- pinning ------------------------------------------------------------------

async def pinned_login(tmp_path, pin_of):
    """Log in to a real relay that uses the made certificate, pinning ``pin_of(cert)``."""
    cert, key = tls.ensure_certificate(tmp_path / "relay", HOST)
    server = RelayServer(name=HOST)
    await server.start(HOST, 0, ssl=server_context(cert, key))
    client = ChattyClient("alice", Identity.generate(), {}, Recorder())
    try:
        await client.connect(HOST, server.port, pin=pin_of(cert))
        return client
    finally:
        await client.close()
        await server.stop()


def test_login_with_the_pinned_certificate(tmp_path):
    client = asyncio.run(pinned_login(tmp_path, tls.certificate_fingerprint))
    assert client._conn is not None


def test_a_different_certificate_is_refused(tmp_path):
    with pytest.raises(LoginError, match="certificate"):
        asyncio.run(pinned_login(tmp_path, lambda cert: bytes(32)))


def test_a_relay_without_the_pinned_certificate_never_receives_a_byte(tmp_path):
    # An impostor at the relay's address, with a certificate of its own.
    real, _ = tls.ensure_certificate(tmp_path / "real", HOST)
    fake_cert, fake_key = tls.ensure_certificate(tmp_path / "fake", HOST)

    async def scenario():
        received = asyncio.get_running_loop().create_future()

        async def impostor(reader, writer):
            try:
                data = await reader.read()
            except (ssl.SSLError, ConnectionError):
                data = b""
            received.set_result(data)
            writer.close()

        server = await asyncio.start_server(impostor, HOST, 0, ssl=server_context(fake_cert, fake_key))
        port = server.sockets[0].getsockname()[1]
        client = ChattyClient("alice", Identity.generate(), {}, Recorder())
        try:
            with pytest.raises(LoginError, match="certificate"):
                await client.connect(HOST, port, pin=tls.certificate_fingerprint(real))
            return await asyncio.wait_for(received, TIMEOUT)
        finally:
            server.close()
            await server.wait_closed()

    assert asyncio.run(scenario()) == b""


def test_a_pinned_relay_that_does_not_speak_tls_is_refused():
    async def scenario():
        server = RelayServer(name=HOST)
        await server.start(HOST, 0)  # no TLS: nothing to pin
        client = ChattyClient("alice", Identity.generate(), {}, Recorder())
        try:
            with pytest.raises(LoginError):
                await client.connect(HOST, server.port, pin=bytes(32), timeout=TIMEOUT)
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_the_made_certificate_also_works_as_a_trusted_ca(tmp_path):
    # `chatty chat HOST --tls-ca relay.crt` keeps working with the made certificate.
    async def scenario():
        cert, key = tls.ensure_certificate(tmp_path, HOST)
        server = RelayServer(name=HOST)
        await server.start(HOST, 0, ssl=server_context(cert, key))
        client = ChattyClient("alice", Identity.generate(), {}, Recorder())
        try:
            await client.connect(HOST, server.port, ssl=ssl.create_default_context(cafile=str(cert)))
        finally:
            await client.close()
            await server.stop()

    asyncio.run(scenario())


def test_no_certificate_has_no_fingerprint():
    assert tls.peer_fingerprint(None) == b""


def test_pinned_context_refuses_old_tls():
    # Python's default for PROTOCOL_TLS_CLIENT; checked so it stays that way.
    assert tls.pinned_context().minimum_version == ssl.TLSVersion.TLSv1_2


def test_closing_while_the_relay_still_sends_is_not_an_error(tmp_path):
    # Over TLS, data that arrives after our close_notify (say, a friend's
    # message relayed just as we quit) makes the close itself fail in ssl.
    cert, key = tls.ensure_certificate(tmp_path, HOST)

    async def scenario():
        sending = asyncio.Event()

        async def chatter(reader, writer):
            try:
                while True:
                    writer.write(b"x" * 1024)
                    await writer.drain()
                    sending.set()
                    await asyncio.sleep(0)
            except (ConnectionError, ssl.SSLError, OSError):
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(chatter, HOST, 0, ssl=server_context(cert, key))
        try:
            port = server.sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection(HOST, port, ssl=tls.pinned_context())
            await asyncio.wait_for(sending.wait(), TIMEOUT)
            await asyncio.wait_for(Connection(reader, writer).close(), TIMEOUT)
        finally:
            server.close()
            await server.wait_closed()

    for _ in range(20):
        asyncio.run(scenario())
