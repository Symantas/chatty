import os
import stat
import subprocess
import sys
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


_OTHER_PEOPLE = {  # Windows security identifiers that stand for someone other than you
    "S-1-1-0",  # Everyone
    "S-1-5-7",  # Anonymous
    "S-1-5-11",  # Authenticated Users
    "S-1-5-32-545",  # Users
    "S-1-5-32-546",  # Guests
}


def _let_in(path: Path) -> set[str]:
    """Who the access control list of ``path`` lets in, as Windows security identifiers."""
    script = ("(Get-Acl -LiteralPath $env:CHATTY_ACL_PATH).Access | Where-Object AccessControlType -eq Allow | "
              "ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }")
    result = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                            env={**os.environ, "CHATTY_ACL_PATH": str(path)},
                            capture_output=True, text=True, timeout=60, check=True)
    return set(result.stdout.split())


@pytest.fixture
def private():
    """``private(path, mode)``: whether only you can use ``path``.

    POSIX: its mode is exactly ``mode``. Windows has no such modes: there a
    file is as private as the folder it is in (in your user profile: you,
    the system and administrators), so no one else may be let in.
    """
    def check(path: Path, mode: int) -> bool:
        if sys.platform != "win32":
            return stat.S_IMODE(path.stat().st_mode) == mode
        let_in = _let_in(path)
        return bool(let_in) and not let_in & _OTHER_PEOPLE

    return check
