"""TLS for relays without a certificate authority: pin the certificate itself.

``chatty serve`` makes a self-signed certificate on first use and keeps
reusing it. Clients remember the SHA-256 of that certificate (its
*fingerprint*, like an SSH host key) and check it right after the TLS
handshake, before sending a single byte: a relay with any other certificate
never sees even the login hello.

TLS hides metadata (who talks to whom) from the network. Messages are
end-to-end encrypted either way, so the relay's certificate only protects
that metadata and your login, never message content.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import os
import re
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CERT_FILE = "relay.crt"
KEY_FILE = "relay.key"
_VALIDITY = datetime.timedelta(days=3650)  # a pin does not expire; see README for renewal


def fingerprint(der: bytes) -> bytes:
    """The SHA-256 of a certificate in DER form."""
    return hashlib.sha256(der).digest()


def certificate_fingerprint(path: Path) -> bytes:
    """The fingerprint of a PEM certificate file."""
    cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    return fingerprint(cert.public_bytes(serialization.Encoding.DER))


def format_fingerprint(value: bytes) -> str:
    return value.hex()


def parse_fingerprint(text: str) -> bytes:
    """64 hex characters; colons (as ``openssl x509 -fingerprint`` prints) are allowed."""
    compact = text.replace(":", "").lower()
    if not re.fullmatch("[0-9a-f]{64}", compact):
        raise ValueError("a certificate fingerprint is 64 hex characters (SHA-256)")
    return bytes.fromhex(compact)


def ensure_certificate(directory: Path, name: str) -> tuple[Path, Path]:
    """Return ``(certificate, private key)`` in ``directory``, made on first use.

    The key file is 0600 and the directory 0700. The certificate is written
    after the key, so its presence means both are complete. The directory
    must hold nothing else: it is made private, and a mistyped ``--dir ~``
    must not do that to your home directory.
    """
    directory = Path(directory)
    cert_path, key_path = directory / CERT_FILE, directory / KEY_FILE
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    ours = {CERT_FILE, KEY_FILE, CERT_FILE + ".tmp", KEY_FILE + ".tmp"}
    if any(entry.name not in ours for entry in directory.iterdir()):
        raise FileExistsError(f"{directory} holds other files; give the relay's certificate a directory "
                              "of its own (Chatty makes it if it does not exist)")
    os.chmod(directory, 0o700)
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + _VALIDITY)
        .add_extension(x509.SubjectAlternativeName([_alt_name(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    _write_private(key_path, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    _write_private(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _alt_name(name: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def _write_private(path: Path, data: bytes) -> None:
    """Write atomically, readable by the owner only."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def pinned_context() -> ssl.SSLContext:
    """A client context that encrypts, but leaves checking the certificate to the pin.

    Only safe together with ``peer_fingerprint`` compared to the pin before
    anything is sent.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def peer_fingerprint(ssl_object: ssl.SSLObject | None) -> bytes:
    """The fingerprint of the certificate the other side presented (empty if none)."""
    der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
    return fingerprint(der) if der else b""
