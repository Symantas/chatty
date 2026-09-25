"""Best-effort protection of this process's memory (keys, passphrase).

It narrows cheap attacks; it cannot stop malware running as you (see README).
"""

from __future__ import annotations

import sys

_PR_SET_DUMPABLE = 4


def harden_process() -> None:
    """Keep secrets out of core dumps and away from same-user debuggers.

    * ``RLIMIT_CORE = 0``: a crash never writes keys or the passphrase to disk.
    * Linux ``prctl(PR_SET_DUMPABLE, 0)``, as ssh-agent does: other processes of
      the same user can no longer ptrace this one or read its memory.

    A silent no-op where the OS lacks either interface: nothing else depends on it.
    """
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):  # no resource module (Windows) or not allowed
        pass
    if sys.platform.startswith("linux"):
        try:
            import ctypes

            ctypes.CDLL(None).prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
        except (ImportError, OSError, AttributeError):  # no ctypes / libc without prctl
            pass
