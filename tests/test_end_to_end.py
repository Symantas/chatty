"""The whole quick start, driving the real `chatty` command in separate processes:
setup -> serve (automatic TLS) -> invite -> add (both ways) -> chat."""

import os
import queue
import re
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pyte
import pytest

if sys.platform != "win32":  # pseudo-terminals: POSIX only
    import fcntl
    import pty
    import termios

from chatty.invite import Invite
from chatty.keystore import KeyStore

PW = "correct horse battery"
WAIT = 30  # seconds; an upper bound for slow machines, not a sleep

# Like the rest of the tests, never touch the real OS keyring (Chatty installs keyring support).
NO_KEYRING = {"PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring"}

_LAUNCHER = Path(sys.executable).with_name("chatty")
CHATTY = [str(_LAUNCHER)] if _LAUNCHER.exists() else [sys.executable, "-m", "chatty.cli"]


class Process:
    """A running `chatty`, with its output (stdout and stderr) read line by line."""

    def __init__(self, home, *args, stdin=""):
        # Output in UTF-8 on every platform (Windows would use its code page for a pipe).
        env = {**os.environ, "CHATTY_HOME": str(home), "PYTHONIOENCODING": "utf-8", **NO_KEYRING}
        env.pop("PYTHONUNBUFFERED", None)  # as a script runs it: output into a pipe must still come at once
        # A new session has no controlling terminal, so getpass reads the
        # passphrase from stdin, as it does when Chatty is scripted (on
        # Windows, where a new session means nothing, Chatty itself does).
        self.proc = subprocess.Popen(
            [*CHATTY, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=env, encoding="utf-8", start_new_session=True,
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


# --- as a person at a terminal sees it ------------------------------------------

# Windows has no pseudo-terminals like these; there test_screen.py drives the same
# chat screen through prompt_toolkit's pipe input.
posix_terminal = pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX pseudo-terminal (pty)")


def _take_terminal():
    """In the child, after setsid: make the pseudo-terminal its controlling terminal,
    so it is what getpass and prompt_toolkit talk to, as in a real terminal."""
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


class Terminal:
    """A running `chatty` in a pseudo-terminal: what it draws, and a keyboard."""

    def __init__(self, home, *args):
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
        env = {**os.environ, "CHATTY_HOME": str(home), "TERM": "xterm", **NO_KEYRING}
        self.proc = subprocess.Popen(
            [*CHATTY, *args], stdin=slave, stdout=slave, stderr=slave, env=env,
            start_new_session=True, preexec_fn=_take_terminal,
        )
        os.close(slave)
        self._master = master
        self._drawn = ""
        self._lock = threading.Lock()
        self._pumping = threading.Thread(target=self._pump, daemon=True)
        self._pumping.start()

    def _pump(self):
        answered = 0
        while True:
            try:
                data = os.read(self._master, 4096)
            except OSError:  # the other side is gone
                return
            if not data:
                return
            with self._lock:
                self._drawn += data.decode("utf-8", "replace")
                asked = self._drawn.count("\x1b[6n")
            for _ in range(asked - answered):  # answer cursor position requests, as terminals do
                self.write("\x1b[1;1R")
            answered = asked

    @property
    def drawn(self):
        with self._lock:
            return self._drawn

    def write(self, text):
        os.write(self._master, text.encode())

    def expect(self, text, start=0):
        """Wait until ``text`` is drawn after position ``start``; returns where it ends."""
        deadline = time.monotonic() + WAIT
        while (found := self.drawn.find(text, start)) < 0:
            if time.monotonic() > deadline or self.proc.poll() is not None and self.drawn.find(text, start) < 0:
                pytest.fail(f"{text!r} not drawn within {WAIT}s; the terminal shows:\n{self.drawn!r}")
            time.sleep(0.01)
        return found + len(text)

    def finish(self):
        code = self.proc.wait(WAIT)
        self._pumping.join(WAIT)
        return code, self.drawn

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(WAIT)
        os.close(self._master)
        self._pumping.join(WAIT)


@pytest.fixture
def friends(tmp_path, processes, monkeypatch):
    """alice and bob, each the other's verified contact, and alice's relay running.

    Returns the relay, and the arguments that start a chat on it.
    """
    monkeypatch.setenv("HOME", str(tmp_path))  # nothing is ever saved into the real home
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # Windows' home
    stores = {}
    for name in ("alice", "bob"):
        stores[name] = KeyStore(tmp_path / name)
        stores[name].create(name, PW.encode())  # with the tests' fast passphrase hashing
    stores["alice"].add_contact("bob", stores["bob"].public_key)
    stores["bob"].add_contact("alice", stores["alice"].public_key)
    relay = processes(tmp_path / "alice", "serve", "--name", "127.0.0.1", "--host", "127.0.0.1",
                      "--port", "0", stdin=f"{PW}\n")
    port = relay.expect(r"^Chatty relay 127\.0\.0\.1 on 127\.0\.0\.1:(\d+)")[1]
    fingerprint = relay.expect(r"Certificate fingerprint: ([0-9a-f]{64})")[1]
    return relay, ["chat", "127.0.0.1", "--port", port, "--fingerprint", fingerprint]


@pytest.fixture
def terminals():
    started = []

    def start(home, *args):
        started.append(Terminal(home, *args))
        return started[-1]

    yield start
    for terminal in started:
        terminal.stop()


def chatting_in_a_terminal(terminals, home, chat):
    """Start a chat in a terminal; returns it, and where its first prompt ends."""
    terminal = terminals(home, *chat)
    terminal.expect("Passphrase:")
    terminal.write(f"{PW}\r")
    return terminal, terminal.expect(">", terminal.expect("talking to "))


def on_screen(drawn, rows=24, columns=100):
    """What the terminal shows now: its lines, without trailing spaces."""
    screen = pyte.Screen(columns, rows)
    pyte.Stream(screen).feed(drawn)
    return [line.rstrip() for line in screen.display]


def until_shown(terminal, text):
    """Wait until ``text`` is on the terminal's screen now; returns its lines."""
    deadline = time.monotonic() + WAIT
    while True:
        shown = on_screen(terminal.drawn)
        if any(text in line for line in shown):
            return shown
        if time.monotonic() > deadline or terminal.proc.poll() is not None:
            pytest.fail(f"{text!r} not shown within {WAIT}s; the screen shows:\n" + "\n".join(shown))
        time.sleep(0.02)


@posix_terminal
def test_the_chat_app_in_a_terminal(tmp_path, friends, processes, terminals):
    _, chat = friends
    alice = processes(tmp_path / "alice", *chat, stdin=f"{PW}\n")
    alice.expect(r"talking to bob")
    bob = terminals(tmp_path / "bob", *chat)
    bob.expect("Passphrase:")
    bob.write(f"{PW}\r")
    shown = until_shown(bob, "to alice>")
    assert "Chatty · bob" in shown[0] and "connected" in shown[0]
    assert any("▸ alice" in line for line in shown)  # the only contact is open

    bob.write("hello wor")
    until_shown(bob, "to alice> hello wor")
    alice.write("incoming!\n")
    shown = until_shown(bob, "alice: incoming!")
    assert shown[-2].startswith("to alice> hello wor")  # what bob was typing is untouched
    bob.write("ld\r")
    alice.expect(r"\] bob: hello world$")
    until_shown(bob, "you: hello world")  # what you sent, in the chat

    bob.write("\x0e")  # Ctrl-N: from alice to the next chat, Home
    until_shown(bob, "▸ Home")
    alice.write("are you there?\n")
    shown = until_shown(bob, "new: alice (1)")
    assert any(line.strip().startswith("alice  1") for line in shown)  # unread, in the list
    bob.write("\x10")  # Ctrl-P: back to alice
    until_shown(bob, "alice: are you there?")

    bob.write("\x11")  # Ctrl-Q
    code, drawn = bob.finish()
    assert code == 0 and "Traceback" not in drawn
    assert drawn.rindex("\x1b[?1049l") > drawn.rindex("\x1b[?1049h")  # the terminal was given back
    alice.write("/quit\n")
    assert alice.finish()[0] == 0


@posix_terminal
@pytest.mark.parametrize("key", ["\x04", "\x03"])  # leave with Ctrl-D or Ctrl-C
def test_what_you_type_in_a_terminal_survives_incoming_messages(tmp_path, friends, processes, terminals, key):
    _, chat = friends
    chat = [*chat, "--simple"]  # the plain prompt, that draws messages above it
    alice = processes(tmp_path / "alice", *chat, stdin=f"{PW}\n")
    alice.expect(r"talking to bob")
    bob, prompt = chatting_in_a_terminal(terminals, tmp_path / "bob", chat)

    bob.write("hello wor")
    typed = bob.expect("hello wor", prompt)
    alice.write("incoming!\n")
    shown = bob.expect("incoming!", typed)
    bob.expect("hello wor", shown)  # the half-typed line is drawn again below the message
    bob.write("ld\r")
    alice.expect(r"\] bob: hello world$")  # and arrives unbroken

    bob.write(key)
    code, drawn = bob.finish()
    assert code == 0 and "Traceback" not in drawn and "error" not in drawn
    alice.write("/quit\n")
    assert alice.finish()[0] == 0


@posix_terminal
def test_a_chat_in_a_terminal_ends_cleanly_when_the_relay_goes_away(tmp_path, friends, terminals):
    relay, chat = friends
    bob, prompt = chatting_in_a_terminal(terminals, tmp_path / "bob", [*chat, "--simple"])
    bob.write("half-typed")
    bob.expect("half-typed", prompt)
    relay.stop()
    code, drawn = bob.finish()
    assert code == 0 and "disconnected from the server" in drawn and "Traceback" not in drawn
    assert drawn.rindex("\x1b[?2004l") > drawn.rindex("\x1b[?2004h")  # the terminal was given back


@posix_terminal
def test_the_chat_app_says_when_the_relay_goes_away_and_waits_for_you(tmp_path, friends, terminals):
    relay, chat = friends
    bob = terminals(tmp_path / "bob", *chat)
    bob.expect("Passphrase:")
    bob.write(f"{PW}\r")
    until_shown(bob, "to alice>")
    relay.stop()
    shown = until_shown(bob, "press Enter to leave")  # not gone before you could read why
    assert any("disconnected from the server" in line for line in shown)
    assert "disconnected" in shown[0]
    bob.write("\r")
    code, drawn = bob.finish()
    assert code == 0 and "Traceback" not in drawn


def test_friends_send_a_file_in_the_chat(tmp_path, friends, processes, private):
    _, chat = friends
    data = os.urandom(50_000)
    (tmp_path / "holiday photo.jpg").write_bytes(data)
    alice = processes(tmp_path / "alice", *chat, stdin=f"{PW}\n")
    alice.expect(r"talking to bob")
    bob = processes(tmp_path / "bob", *chat, stdin=f"{PW}\n")
    bob.expect(r"talking to alice")

    bob.write(f"/send {tmp_path / 'holiday photo.jpg'}\n")
    bob.expect(r"^\* sent holiday photo\.jpg to alice$")
    saved = Path(alice.expect(r"\] bob sent holiday photo\.jpg \(48\.8 KB\) → saved to (.+)$")[1])
    assert saved == tmp_path / "alice" / "received" / "holiday photo.jpg"  # no ~/Downloads here
    assert saved.read_bytes() == data and private(saved, 0o600)

    for process in (alice, bob):
        process.write("/quit\n")
        code, out = process.finish()
        assert code == 0, out


# --- the host just runs `chatty`: the relay runs in the chat ----------------------------

def free_port():
    import socket
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_the_host_s_chat_runs_the_relay_and_lets_friends_in_as_they_are_added(tmp_path, processes):
    from chatty.keystore import Relay
    from chatty.tls import certificate_fingerprint, ensure_certificate

    names = ("alice", "bob", "dave")
    stores = {name: KeyStore(tmp_path / name) for name in names}
    for name, store in stores.items():
        store.create(name, PW.encode())  # with the tests' fast passphrase hashing
    # alice's relay, as 'chatty host' makes it: its certificate in her Chatty home.
    cert, _ = ensure_certificate(tmp_path / "alice" / "relay", "127.0.0.1")
    relay = Relay("127.0.0.1", free_port(), certificate_fingerprint(cert))
    for store in stores.values():
        store.set_relay(relay)  # what each friend's invite from alice brought
    stores["alice"].add_contact("bob", stores["bob"].public_key)
    for name in ("bob", "dave"):
        stores[name].add_contact("alice", stores["alice"].public_key)

    alice = processes(tmp_path / "alice", stdin=f"{PW}\n")  # just `chatty`
    alice.expect(r"^\* connected to 127\.0\.0\.1:\d+ as alice")
    alice.expect(r"your relay runs in this chat")
    bob = processes(tmp_path / "bob", stdin=f"{PW}\n")
    bob.expect(r"talking to alice")
    bob.write("hi from bob\n")
    alice.expect(r"\] bob: hi from bob$")

    # dave is not alice's contact yet: her relay turns him away, and asks her to let him in.
    code, out = processes(tmp_path / "dave", stdin=f"{PW}\n").finish()
    assert code == 1 and "not a member" in out
    assert Invite.decode(re.search(r"^chatty1\.\S+$", out, re.MULTILINE).group()).username == "dave"
    alice.expect(r"dave asks to join your relay.*/accept dave")

    # She lets him in (after comparing safety numbers), without his invite code: he gets in at once.
    alice.write("/accept dave\n")
    alice.expect(stores["dave"].public_key.fingerprint)
    alice.expect(r"Do they match what dave reads to you")
    alice.write("yes\n")
    alice.expect(r"added dave")
    dave = processes(tmp_path / "dave", stdin=f"{PW}\n")
    dave.expect(r"talking to alice")
    dave.write("thanks!\n")
    alice.expect(r"\] dave: thanks!$")

    for chat in (bob, dave, alice):
        chat.write("/quit\n")
        code, out = chat.finish()
        assert code == 0, out


@posix_terminal
def test_a_friend_at_a_terminal_waits_until_the_host_lets_them_in(tmp_path, processes, terminals):
    """The quick start's join, as people do it: the friend's Chatty waits, the host types /accept."""
    from chatty.keystore import Relay
    from chatty.tls import certificate_fingerprint, ensure_certificate

    stores = {name: KeyStore(tmp_path / name) for name in ("alice", "bob")}
    for name, store in stores.items():
        store.create(name, PW.encode())
    cert, _ = ensure_certificate(tmp_path / "alice" / "relay", "127.0.0.1")
    relay = Relay("127.0.0.1", free_port(), certificate_fingerprint(cert))
    for store in stores.values():
        store.set_relay(relay)
    stores["bob"].add_contact("alice", stores["alice"].public_key)  # bob added alice's invite

    alice = processes(tmp_path / "alice", stdin=f"{PW}\n")
    alice.expect(r"your relay runs in this chat")
    bob = terminals(tmp_path / "bob")
    bob.expect("Passphrase:")
    bob.write(f"{PW}\r")
    bob.expect("has not let you in yet")
    assert "Try again?" not in bob.drawn  # nothing to answer: it waits

    alice.expect(r"bob asks to join your relay")
    alice.write("/accept\n")  # the only one waiting
    alice.expect(r"Do they match what bob reads to you")
    alice.write("yes\n")
    alice.expect(r"added bob")
    until_shown(bob, "to alice>")  # bob is in, talking to his only contact

    bob.write("\x11")  # Ctrl-Q
    assert bob.finish()[0] == 0
    alice.write("/quit\n")
    assert alice.finish()[0] == 0
