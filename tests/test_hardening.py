"""Process hardening is checked in a child process: it cannot be undone, and
the test runner itself must stay debuggable."""

import subprocess
import sys
from pathlib import Path

import pytest

_PROBE = """
import ctypes, resource, sys
{before}
from chatty.hardening import harden_process
harden_process()
harden_process()  # calling it twice is harmless
print(resource.getrlimit(resource.RLIMIT_CORE))
if sys.platform.startswith("linux"):
    print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))  # PR_GET_DUMPABLE
"""


def probe(before: str = "") -> list[str]:
    result = subprocess.run(
        [sys.executable, "-c", _PROBE.format(before=before)],
        capture_output=True, text=True, timeout=30, cwd=Path(__file__).parents[1],
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.split("\n")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no core dump limit (resource module); "
                    "test_is_a_harmless_no_op_where_unsupported runs there for real")
def test_core_dumps_are_disabled():
    assert probe()[0] == "(0, 0)"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="prctl is Linux-only")
def test_process_is_not_dumpable():
    # Not dumpable: other processes of the same user cannot ptrace it or read its memory.
    assert probe()[1] == "0"


def test_is_a_harmless_no_op_where_unsupported():
    # Simulate a platform without these interfaces (e.g. Windows): no crash.
    unsupported = "sys.modules['resource'] = None; sys.modules['ctypes'] = None; sys.platform = 'win32'"
    result = subprocess.run(
        [sys.executable, "-c", f"import sys; {unsupported}\n"
         "from chatty.hardening import harden_process; harden_process(); print('ok')"],
        capture_output=True, text=True, timeout=30, cwd=Path(__file__).parents[1],
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_child_starts_unhardened():
    # Guards the tests above: without the call, the probe would see defaults.
    result = subprocess.run(
        [sys.executable, "-c", "import ctypes, sys; print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0)"
         " if sys.platform.startswith('linux') else 1)"],
        capture_output=True, text=True, timeout=30,
    )
    assert result.stdout.strip() == "1"
