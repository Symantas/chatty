"""The whole quick start, driving the real `chatty` command in separate processes:
setup -> serve (automatic TLS) -> invite -> add (both ways) -> chat."""

import os
import queue
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from chatty.invite import Invite

PW = "correct horse battery"
WAIT = 30  # seconds; an upper bound for slow machines, not a sleep

_LAUNCHER = Path(sys.executable).with_name("chatty")
CHATTY = [str(_LAUNCHER)] if _LAUNCHER.exists() else [sys.executable, "-m", "chatty.cli"]


class Process:
    """A running `chatty`, with its output (stdout and stderr) read line by line."""

    def __init__(self, home, *args, stdin=""):
        env = {**os.environ, "CHATTY_HOME": str(home), "PYTHONUNBUFFERED": "1"}
        # A new session has no controlling terminal, so getpass reads the
        # passphrase from stdin, as it does when Chatty is scripted.
        self.proc = subprocess.Popen(
            [*CHATTY, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=env, text=True, start_new_session=True,
        )
        self.lines: queue.Queue = queue.Queue()
        self.seen: list[str] = []
        self._pumping = threading.Thread(target=self._pump, daemon=True)
        self._pumping.start()
        self.write(stdin)

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.put(line.rstrip("\n"))
        self.lines.put(None)

    def write(self, text):
        if text:
            self.proc.stdin.write(text)
            self.proc.stdin.flush()

    def expect(self, pattern):
        """Wait for an output line matching ``pattern``; returns the match."""
        for line in self.seen:
            if match := re.search(pattern, line):
                return match
        while True:
            try:
                line = self.lines.get(timeout=WAIT)
            except queue.Empty:
                pytest.fail(f"no {pattern!r} within {WAIT}s; output so far:\n" + "\n".join(self.seen))
            if line is None:
                pytest.fail(f"exited without {pattern!r}; output:\n" + "\n".join(self.seen))
            self.seen.append(line)
            if match := re.search(pattern, line):
                return match

    def finish(self):
        """Close stdin, wait for the exit; returns (exit code, all output)."""
        self.proc.stdin.close()
        code = self.proc.wait(WAIT)
        while (line := self.lines.get(timeout=WAIT)) is not None:
            self.seen.append(line)
        return code, "\n".join(self.seen)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(WAIT)
        self._pumping.join(WAIT)  # the output reaches its end once the process is gone
        for pipe in (self.proc.stdin, self.proc.stdout):
            pipe.close()


@pytest.fixture
def processes():
    started = []

    def start(home, *args, stdin=""):
        started.append(Process(home, *args, stdin=stdin))
        return started[-1]

    yield start
    for process in started:
        process.stop()


def run(start, home, *args, stdin=""):
    code, out = start(home, *args, stdin=stdin).finish()
    assert code == 0, out
    return out


def invite_in(out):
    return Invite.decode(re.search(r"^chatty1\.\S+$", out, re.MULTILINE).group())


def test_two_friends_set_up_exchange_invites_and_chat(tmp_path, processes):
    alice, bob = tmp_path / "alice", tmp_path / "bob"

    # 1. Each sets up: plain `chatty`, or `chatty setup`.
    run(processes, alice, stdin=f"alice\n{PW}\n{PW}\n\n")
    run(processes, bob, "setup", stdin=f"bob\n{PW}\n{PW}\n\n")

    # 2. Alice hosts the relay: TLS with its own certificate, her contacts only.
    relay = processes(alice, "serve", "--name", "127.0.0.1", "--host", "127.0.0.1", "--port", "0", stdin=f"{PW}\n")
    fingerprint = relay.expect(r"Certificate fingerprint: ([0-9a-f]{64})")[1]
    relay.expect(r"^chatty1\.")
    alice_invite = invite_in("\n".join(relay.seen))
    assert alice_invite.username == "alice"
    assert alice_invite.relay.fingerprint.hex() == fingerprint

    # 3. Bob adds Alice from her invite, after confirming her safety number,
    #    and so learns the relay and its pinned certificate.
    out = run(processes, bob, "add", alice_invite.encode(), stdin=f"yes\n{PW}\n")
    assert alice_invite.key.fingerprint in out
    bob_invite = invite_in(run(processes, bob, "invite", stdin=f"{PW}\n"))
    assert bob_invite.relay == alice_invite.relay

    # 4. Alice adds Bob while her relay runs: he may log in without a restart.
    out = run(processes, alice, "add", bob_invite.encode(), stdin=f"yes\n{PW}\n")
    assert bob_invite.key.fingerprint in out

    # 5. Both just run `chatty`: the saved relay, pinned; the only contact selected.
    alice_chat = processes(alice, stdin=f"{PW}\n")
    alice_chat.expect(r"^\* connected to 127\.0\.0\.1:\d+ as alice")
    alice_chat.expect(r"talking to bob")
    bob_chat = processes(bob, stdin=f"{PW}\n")
    bob_chat.expect(r"^\* connected to 127\.0\.0\.1:\d+ as bob")
    bob_chat.expect(r"talking to alice")

    bob_chat.write("hello alice\n")
    alice_chat.expect(r"\] bob: hello alice$")
    alice_chat.write("hi bob\n")
    bob_chat.expect(r"\] alice: hi bob$")

    for chat in (alice_chat, bob_chat):
        chat.write("/quit\n")
        code, out = chat.finish()
        assert code == 0, out


def test_a_relay_with_another_certificate_is_refused(tmp_path, processes):
    alice, bob = tmp_path / "alice", tmp_path / "bob"
    run(processes, alice, stdin=f"alice\n{PW}\n{PW}\n\n")
    run(processes, bob, stdin=f"bob\n{PW}\n{PW}\n\n")
    relay = processes(alice, "serve", "--name", "127.0.0.1", "--host", "127.0.0.1", "--port", "0", stdin=f"{PW}\n")
    port = relay.expect(r"^Chatty relay 127\.0\.0\.1 on 127\.0\.0\.1:(\d+)")[1]
    run(processes, bob, "relay", "127.0.0.1", "--port", port, "--fingerprint", "00" * 32, stdin=f"{PW}\n")

    code, out = processes(bob, stdin=f"{PW}\n").finish()
    assert code == 1 and "did not show the certificate you pinned" in out
    assert "connected" not in out
