"""install.sh's checks. (A full install downloads packages, so it is tried by
hand into a throwaway HOME; see the README's Development section.)"""

import os
import subprocess
from pathlib import Path

import pytest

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
