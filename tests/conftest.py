from pathlib import Path

import pytest

from chatty import crypto, keystore


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    """Use the cheapest allowed scrypt cost so the suite stays fast.

    Tests that check the production cost set it back explicitly.
    """
    monkeypatch.setattr(crypto, "SCRYPT_N", crypto.SCRYPT_N_MIN)


class MemoryAnchor(keystore.RollbackAnchor):
    """Stands in for the OS keyring: kept outside the Chatty home directory."""

    def __init__(self):
        self.value = None

    def load(self):
        return self.value

    def store(self, version, digest):
        self.value = (version, digest)


@pytest.fixture(autouse=True)
def anchors(monkeypatch):
    """Give every home directory its own in-memory anchor, shared by all
    KeyStores of that home (like the keyring), so tests never touch the real
    OS keyring. Returns ``{resolved home: MemoryAnchor}``."""
    by_home = {}
    monkeypatch.setattr(
        keystore, "default_anchor", lambda home: by_home.setdefault(Path(home).resolve(), MemoryAnchor())
    )
    return by_home
