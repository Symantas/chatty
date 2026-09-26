"""requirements.lock: one hash-pinned list for Windows, macOS and Linux, which
the installers use. (That the hashes are PyPI's, and that it installs, is
checked by installing it: see the CI workflow.)"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN = re.compile(r"^([a-z0-9-]+)==(\S+?)(?: ; (.+?))? \\\n((?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\n)+)", re.MULTILINE)


def pins():
    """``{name: marker}`` for every pinned package (marker None: every platform)."""
    text = (ROOT / "requirements.lock").read_text()
    found = {name: marker or None for name, _, marker, _ in PIN.findall(text)}
    names = re.findall(r"^([a-z0-9-]+)==", text, re.MULTILINE)
    assert sorted(found) == sorted(names), "every pin is exact and has hashes"
    return found


def test_everything_chatty_needs_is_pinned_for_every_platform():
    locked = pins()
    for name in ("cryptography", "prompt-toolkit", "keyring", "setuptools"):  # setuptools builds Chatty
        assert locked.get(name, "missing") is None, name


def test_each_platform_gets_what_its_os_keyring_needs():
    locked = pins()
    assert locked["pywin32-ctypes"] == "sys_platform == 'win32'"  # Windows Credential Locker
    assert locked["secretstorage"] == locked["jeepney"] == "sys_platform == 'linux'"  # Secret Service


def test_rollback_protection_is_installed_by_default():
    [dependencies] = re.findall(r"^dependencies = \[(.*)\]$", (ROOT / "pyproject.toml").read_text(), re.MULTILINE)
    assert '"keyring>=' in dependencies
