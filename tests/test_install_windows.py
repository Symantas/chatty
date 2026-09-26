"""install.bat (with install.ps1), the Windows installer: its checks, run
without installing anything. A real install downloads packages; the CI
workflow runs one on Windows (.github/workflows/tests.yml)."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BAT, PS1 = ROOT / "install.bat", ROOT / "install.ps1"

windows = pytest.mark.skipif(sys.platform != "win32", reason="runs install.bat, which needs Windows")


def test_the_windows_files_have_windows_line_endings():
    # cmd.exe misreads some batch files with Unix line endings (see .gitattributes).
    for path in (BAT, PS1):
        data = path.read_bytes()
        assert data.count(b"\n") == data.count(b"\r\n") > 0, path.name


def test_install_ps1_is_plain_ascii():
    # Windows PowerShell 5.1 reads a script without a byte order mark in the ANSI code page.
    PS1.read_bytes().decode("ascii")


def install(tmp_path, *args, python, bat=BAT):
    env = {**os.environ, "LOCALAPPDATA": str(tmp_path / "AppData"), "PYTHON": python}
    return subprocess.run([os.environ.get("COMSPEC", "cmd.exe"), "/c", str(bat), *args], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)


def stand_in_python(tmp_path, answer):
    """A 'python' that tells its version and platform, as install.ps1 asks, and does nothing else."""
    path = tmp_path / "python.cmd"
    path.write_text(f"@echo {answer}\n")
    return str(path)


@windows
@pytest.mark.parametrize("answer, message", [
    (None, "none was found"),
    ("3.8.1 win-amd64", "'{python}' is Python 3.8.1"),
    ("3.12.1 win32", "needs the 64-bit (x64) Python"),  # Chatty's cryptography is pinned for x64
])
def test_refuses_a_python_it_cannot_use(tmp_path, answer, message):
    python = str(tmp_path / "missing" / "python.exe") if answer is None else stand_in_python(tmp_path, answer)
    result = install(tmp_path, "/quiet", python=python)
    out = result.stdout + result.stderr
    assert result.returncode == 1, out
    assert message.format(python=python) in out and "https://www.python.org/downloads/" in out
    assert "as the PYTHON environment variable says" in out  # which may be set for other programs
    assert not (tmp_path / "AppData").exists()  # nothing made


@windows
def test_refuses_unknown_options(tmp_path):
    result = install(tmp_path, "/bogus", python=stand_in_python(tmp_path, "3.12.1 win-amd64"))
    assert result.returncode == 1 and "/quiet" in result.stdout
    assert not (tmp_path / "AppData").exists()


@windows
def test_asks_to_unpack_the_zip_first(tmp_path):
    # Opened from inside the ZIP, Windows extracts install.bat alone into a temporary folder.
    alone = tmp_path / "Temp1_chatty-main.zip" / "install.bat"
    alone.parent.mkdir()
    alone.write_bytes(BAT.read_bytes())
    result = install(tmp_path, "/quiet", python=stand_in_python(tmp_path, "3.12.1 win-amd64"), bat=alone)
    assert result.returncode == 1 and "Unpack the whole ZIP first" in result.stdout, result.stdout + result.stderr
    assert not (tmp_path / "AppData").exists()
