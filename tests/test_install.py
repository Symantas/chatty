"""install.sh, run offline: its checks, and with a stand-in python that installs
nothing. (A real install downloads packages, so it is tried by hand into a
throwaway HOME; see the README's Development section.)"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="install.sh is the Linux and macOS installer; "
                                "Windows has install.bat (test_install_windows.py)")

SCRIPT = Path(__file__).resolve().parent.parent / "install.sh"


def install(tmp_path, *args, python=None):
    env = {**os.environ, "HOME": str(tmp_path)}
    env.pop("XDG_DATA_HOME", None)
    if python:
        env["PYTHON"] = python
    return subprocess.run(["sh", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60)


def fake_python(tmp_path, version):
    path = tmp_path / "python"
    path.write_text(f"#!/bin/sh\n[ \"$1\" = -V ] && echo 'Python {version}'\nexit 1\n")
    path.chmod(0o755)
    return str(path)


def test_is_valid_posix_sh():
    subprocess.run(["sh", "-n", str(SCRIPT)], check=True)


@pytest.mark.parametrize("python, message", [
    ("/nonexistent/python3", "was not found"),
    (None, "is Python 3.8.1"),  # replaced by a stub below
])
def test_refuses_without_python_3_10(tmp_path, python, message):
    result = install(tmp_path, python=python or fake_python(tmp_path, "3.8.1"))
    assert result.returncode == 1 and "Python 3.10 or newer" in result.stderr and message in result.stderr
    assert not (tmp_path / ".local").exists()


def test_refuses_unknown_options(tmp_path):
    result = install(tmp_path, "--bogus")
    assert result.returncode == 1 and "--keyring" in result.stderr
    assert not (tmp_path / ".local").exists()


def offline_python(tmp_path):
    """A stand-in python3 that makes a venv but installs nothing, to run the whole script offline."""
    path = tmp_path / "stub" / "python3"
    path.parent.mkdir()
    path.write_text(
        '#!/bin/sh\n'
        'if [ "$1 $2" = "-m venv" ]; then mkdir -p "$4/bin" && cp "$0" "$4/bin/python" && touch "$4/bin/chatty"; fi\n'
        'exit 0\n'
    )
    path.chmod(0o755)
    return str(path)


@pytest.mark.parametrize("shell, rc", [("/bin/zsh", "~/.zshrc"), ("/bin/bash", "~/.bashrc"), ("/bin/sh", "~/.profile")])
def test_path_advice_names_the_file_your_shell_reads(tmp_path, monkeypatch, shell, rc):
    monkeypatch.setenv("SHELL", shell)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    result = install(tmp_path, python=offline_python(tmp_path))
    assert result.returncode == 0, result.stderr
    assert (tmp_path / ".local" / "bin" / "chatty").is_symlink()
    assert f"""echo 'export PATH="$HOME/.local/bin:$PATH"' >> {rc}""" in result.stdout


def test_no_path_advice_when_already_on_path(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", f"{tmp_path}/.local/bin:/usr/bin:/bin")
    result = install(tmp_path, python=offline_python(tmp_path))
    assert result.returncode == 0 and "Start with: chatty" in result.stdout and "export PATH" not in result.stdout
