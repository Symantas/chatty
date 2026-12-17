import asyncio
import contextlib
import io
import json
import logging
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from chatty import cli, hosting, keystore, tls
from chatty.chats import DirectChat, GroupChat
from chatty.client import ClientError, LoginError
from chatty.crypto import Identity, PublicIdentity
from chatty.files import CHUNK_SIZE
from chatty.invite import Invite
from chatty.keystore import KeyStore, KeyStoreError, Relay

PW = "correct horse battery"


@pytest.fixture(autouse=True)
def hardening(monkeypatch):
    """Record process hardening instead of applying it to the test runner
    (it cannot be undone; tests/test_hardening.py checks the real thing)."""
    calls = []
    monkeypatch.setattr(cli, "harden_process", lambda: calls.append("harden"))
    return calls


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PW)
    return tmp_path / "home"


def opened(home):
    """A fresh KeyStore for ``home``, unlocked with the right passphrase."""
    store = KeyStore(home)
    store.unlock(PW.encode())
    return store


def chatty(home, *args):
    return cli.main(["--home", str(home), *args])


@pytest.fixture
def alice_home(home):
    assert chatty(home, "init", "alice") == 0
    return home


# --- identity & contacts commands ------------------------------------------

def test_init_prints_fingerprint(home, capsys):
    assert chatty(home, "init", "alice") == 0
    out = capsys.readouterr().out
    fingerprint = opened(home).public_key.fingerprint
    assert fingerprint in out


def test_init_passphrase_mismatch(home, monkeypatch, capsys):
    answers = iter([PW, "different"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    assert chatty(home, "init", "alice") == 1
    assert "do not match" in capsys.readouterr().err
    assert not KeyStore(home).exists()


def test_init_twice_fails(alice_home, capsys):
    assert chatty(alice_home, "init", "alice") == 1
    assert "already exists" in capsys.readouterr().err


def test_whoami(alice_home, capsys):
    capsys.readouterr()
    assert chatty(alice_home, "whoami") == 0
    out = capsys.readouterr().out
    store = opened(alice_home)
    assert "alice" in out and store.public_key.hex() in out and store.public_key.fingerprint in out


def test_whoami_refuses_a_store_re_signed_by_an_attacker(alice_home, tmp_path, capsys):
    # The attacker swaps in a store signed by their own key: whoami must not
    # show their key as yours (you might hand it to friends as your own).
    mallory = KeyStore(tmp_path / "mallory")
    mallory.create("alice", b"mallory passphrase")
    (alice_home / "store.json").write_bytes((mallory.home / "store.json").read_bytes())
    capsys.readouterr()
    assert chatty(alice_home, "whoami") == 1
    out, err = capsys.readouterr()
    assert mallory.public_key.fingerprint not in out + err
    assert mallory.public_key.hex() not in out + err
    assert "not signed by your identity" in err


@pytest.mark.parametrize("argv", [
    ["whoami"],
    ["contacts"],
    ["add-contact", "--yes", "bob", Identity.generate().public.hex()],
    ["chat", "127.0.0.1", "--port", "1"],  # unlocks, then fails to connect
    ["reanchor"],
])
def test_process_is_hardened_before_the_passphrase_is_read(alice_home, hardening, monkeypatch, argv):
    def getpass(prompt=""):
        hardening.append("passphrase")
        return PW

    monkeypatch.setattr(cli.getpass, "getpass", getpass)
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    hardening.clear()
    chatty(alice_home, *argv)
    assert hardening[:2] == ["harden", "passphrase"]


def help_shown(capsys, *argv):
    with pytest.raises(SystemExit) as exit:
        cli.main(list(argv))
    assert exit.value.code == 0
    return capsys.readouterr().out


@pytest.mark.parametrize("word", ["help", "/help", "-h", "--help"])
def test_help_is_shown_however_you_ask(capsys, word):
    out = help_shown(capsys, word)
    assert out == cli.build_parser().format_help() and "setup" in out and "chat" in out


@pytest.mark.parametrize("word", ["help", "/help"])
def test_help_about_one_command(capsys, word):
    assert help_shown(capsys, word, "serve") == help_shown(capsys, "serve", "--help")
    assert "--name" in help_shown(capsys, word, "serve")


class Piped(io.StringIO):
    def isatty(self):
        return False


@pytest.fixture
def piped_stdin(monkeypatch):
    """Chatty's standard input is a pipe, e.g. a script's, or Git Bash's terminal on Windows."""
    stdin = Piped(f"{PW}\n")
    monkeypatch.setattr(cli.sys, "stdin", stdin)
    monkeypatch.setattr(cli.sys, "__stdin__", stdin)
    return stdin


def test_on_windows_a_piped_passphrase_is_read_from_the_pipe(piped_stdin, monkeypatch, capsys):
    # Windows' getpass would read the console instead: nothing there, so it would wait forever.
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": pytest.fail("read the console"))
    with pytest.warns(cli.getpass.GetPassWarning):  # "may be echoed", as getpass says without a terminal
        assert cli.read_secret("Passphrase: ", platform="win32") == PW
    assert "Passphrase: " in capsys.readouterr().err


def test_elsewhere_getpass_reads_the_passphrase(piped_stdin, monkeypatch):
    # It reads the terminal, if there is one, else the pipe itself.
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "from getpass")
    assert cli.read_secret("Passphrase: ", platform="linux") == "from getpass"


def test_input_ending_at_the_passphrase_stops_cleanly(alice_home, monkeypatch, capsys):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": (_ for _ in ()).throw(EOFError))
    assert chatty(alice_home, "whoami") == 1
    assert "stopped" in capsys.readouterr().err


def test_letters_the_output_cannot_encode_are_replaced_not_a_crash(tmp_path):
    # Into a pipe or file, Windows encodes output in its code page, which may
    # lack a letter of your folder's name (or of a friend's message).
    home = tmp_path / "Šarūnas"
    result = subprocess.run(
        [sys.executable, "-m", "chatty.cli", "--home", str(home), "reanchor"], stdin=subprocess.DEVNULL,
        capture_output=True, timeout=60,
        env={**os.environ, "PYTHONIOENCODING": "ascii", "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring"},
        cwd=Path(__file__).parents[1],
    )
    assert b"Traceback" not in result.stderr and result.returncode == 1
    assert f"store.json now in {tmp_path / '?ar?nas'}".encode() in result.stdout


def test_init_hardens_the_process_before_asking_for_a_passphrase(home, hardening, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": hardening.append("passphrase") or PW)
    assert chatty(home, "init", "alice") == 0
    assert hardening[:2] == ["harden", "passphrase"]


def test_whoami_without_identity(home, capsys):
    assert chatty(home, "whoami") == 1
    assert "chatty init" in capsys.readouterr().err


def test_a_wrong_passphrase_gets_a_hint(alice_home, monkeypatch, capsys):
    # A Lithuanian keyboard types ąčęėįšųūž on the number row; Caps Lock swaps letters.
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "ąorrect horse battery")
    assert chatty(alice_home, "whoami") == 1
    err = capsys.readouterr().err
    assert "wrong passphrase" in err and "Caps Lock" in err and "keyboard layout" in err
    assert "cannot be recovered" in err


def test_other_errors_get_no_passphrase_hint(home, capsys):
    assert chatty(home, "whoami") == 1
    assert "Caps Lock" not in capsys.readouterr().err


def test_add_contact_requires_confirmation(alice_home, monkeypatch, capsys):
    bob = Identity.generate().public
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert chatty(alice_home, "add-contact", "bob", bob.hex()) == 1
    assert opened(alice_home).contact("bob") is None
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    assert chatty(alice_home, "add-contact", "bob", bob.hex()) == 0
    assert opened(alice_home).contact("bob") == bob
    assert bob.fingerprint in capsys.readouterr().out


def test_add_contact_with_yes_flag(alice_home):
    bob = Identity.generate().public
    assert chatty(alice_home, "add-contact", "--yes", "bob", bob.hex()) == 0
    assert opened(alice_home).contact("bob") == bob


def test_changing_contacts_needs_the_passphrase(alice_home, monkeypatch, capsys):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "wrong passphrase")
    assert chatty(alice_home, "add-contact", "--yes", "bob", Identity.generate().public.hex()) == 1
    assert opened(alice_home).contact("bob") is None
    assert "passphrase" in capsys.readouterr().err


def test_add_contact_bad_key(alice_home, capsys):
    assert chatty(alice_home, "add-contact", "--yes", "bob", "nothex") == 1
    assert "error" in capsys.readouterr().err


def test_contacts_and_remove(alice_home, capsys):
    bob = Identity.generate().public
    chatty(alice_home, "add-contact", "--yes", "bob", bob.hex())
    capsys.readouterr()
    assert chatty(alice_home, "contacts") == 0
    assert "bob" in capsys.readouterr().out
    assert chatty(alice_home, "remove-contact", "bob") == 0
    assert opened(alice_home).contact("bob") is None


def test_groups(alice_home, capsys):
    for name in ("bob", "carol"):
        chatty(alice_home, "add-contact", "--yes", name, Identity.generate().public.hex())
    assert chatty(alice_home, "group", "create", "friends", "bob") == 0
    assert chatty(alice_home, "group", "add", "friends", "carol") == 0
    capsys.readouterr()
    assert chatty(alice_home, "groups") == 0
    assert "friends: bob, carol" in capsys.readouterr().out
    assert chatty(alice_home, "group", "create", "bad", "mallory") == 1


def test_incomplete_command_shows_help(home, capsys):
    assert chatty(home, "group") == 2
    assert "create" in capsys.readouterr().out


# --- rollback protection ------------------------------------------------------

def test_rolled_back_store_is_refused_until_reanchored(alice_home, monkeypatch, capsys):
    chatty(alice_home, "add-contact", "--yes", "bob", Identity.generate().public.hex())
    with_bob = (alice_home / "store.json").read_bytes()
    chatty(alice_home, "remove-contact", "bob")  # e.g. bob's key was compromised
    (alice_home / "store.json").write_bytes(with_bob)  # an attacker puts the old file back
    capsys.readouterr()

    assert chatty(alice_home, "contacts") == 1
    assert "rolled back" in capsys.readouterr().err

    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert chatty(alice_home, "reanchor") == 1  # not confirmed: nothing changes
    assert chatty(alice_home, "contacts") == 1

    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    capsys.readouterr()
    assert chatty(alice_home, "reanchor") == 0
    assert "bob" in capsys.readouterr().out  # shows what is now trusted
    assert chatty(alice_home, "contacts") == 0
    assert "bob" in capsys.readouterr().out


def test_reanchor_needs_the_passphrase(alice_home, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "wrong passphrase")
    assert chatty(alice_home, "reanchor") == 1
    assert "passphrase" in capsys.readouterr().err


def test_warns_once_when_rollback_protection_is_off(alice_home, monkeypatch, capsys):
    monkeypatch.setattr(keystore, "default_anchor", lambda home: keystore.NullAnchor())
    capsys.readouterr()
    assert chatty(alice_home, "contacts") == 0
    assert capsys.readouterr().err.count("rollback protection is off") == 1


@pytest.mark.parametrize("argv", [
    ["whoami"], ["invite"], ["contacts"], ["remove-contact", "bob"], ["chat"], ["reanchor"],
])
def test_rollback_warning_where_the_contact_list_matters(alice_home, monkeypatch, capsys, argv):
    chatty(alice_home, "add-contact", "--yes", "bob", Identity.generate().public.hex())
    monkeypatch.setattr(keystore, "default_anchor", lambda home: keystore.NullAnchor())
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    capsys.readouterr()
    chatty(alice_home, *argv)
    assert capsys.readouterr().err.count("rollback protection is off") == 1


@pytest.mark.parametrize("argv", [
    ["add-contact", "--yes", "carol", Identity.generate().public.hex()],
    ["add", "--yes", Invite("dave", Identity.generate().public).encode()],
    ["relay"], ["relay", "relay.example.org"],
    ["group", "create", "friends", "bob"], ["groups"],
])
def test_no_rollback_nagging_on_everyday_commands(alice_home, monkeypatch, capsys, argv):
    # Said at setup, and by whoami, invite, contacts, chat...: not on every command.
    chatty(alice_home, "add-contact", "--yes", "bob", Identity.generate().public.hex())
    monkeypatch.setattr(keystore, "default_anchor", lambda home: keystore.NullAnchor())
    capsys.readouterr()
    assert chatty(alice_home, *argv) == 0
    assert "rollback" not in capsys.readouterr().err


def test_init_warns_when_rollback_protection_is_off(home, monkeypatch, capsys):
    monkeypatch.setattr(keystore, "default_anchor", lambda home: keystore.NullAnchor())
    assert chatty(home, "init", "alice") == 0
    assert capsys.readouterr().err.count("rollback protection is off") == 1


def test_no_rollback_warning_when_protected(alice_home, capsys):
    capsys.readouterr()
    assert chatty(alice_home, "contacts") == 0
    assert "rollback" not in capsys.readouterr().err


def test_live_contacts_fail_closed_on_a_rolled_back_store(alice_home):
    store = opened(alice_home)
    store.add_contact("bob", Identity.generate().public)
    with_bob = (alice_home / "store.json").read_bytes()
    live = cli.LiveContacts(store)
    store.remove_contact("bob")
    (alice_home / "store.json").write_bytes(with_bob)
    assert "bob" not in live and dict(live) == {}


# --- server helpers ---------------------------------------------------------

def test_load_members(tmp_path):
    bob = Identity.generate().public
    path = tmp_path / "members.json"
    path.write_text(json.dumps({"bob": bob.hex()}))
    assert cli.load_members(path) == {"bob": bob}


@pytest.mark.parametrize("content", ["[]", '{"Bob": "00"}', '{"bob": "zz"}', "not json"])
def test_load_members_rejects_bad_files(tmp_path, content):
    path = tmp_path / "members.json"
    path.write_text(content)
    with pytest.raises(cli.CliError):
        cli.load_members(path)


def test_serve_requires_a_valid_relay_name():
    parser = cli.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["serve", "--name", "not a hostname"])
    assert parser.parse_args(["serve", "--name", "Relay.Example.org"]).name == "relay.example.org"
    assert parser.parse_args(["serve"]).name is None  # your relay on this computer


# --- live contacts ----------------------------------------------------------

def test_live_contacts_follow_changes_made_elsewhere(alice_home):
    bob = Identity.generate().public
    live = cli.LiveContacts(opened(alice_home))
    assert dict(live) == {}
    opened(alice_home).add_contact("bob", bob)  # e.g. from another terminal
    assert live["bob"] == bob and "bob" in live and len(live) == 1
    opened(alice_home).remove_contact("bob")
    assert live.get("bob") is None and dict(live) == {}


def test_live_contacts_fail_closed_on_a_tampered_store(alice_home):
    store = opened(alice_home)
    store.add_contact("bob", Identity.generate().public)
    live = cli.LiveContacts(store)
    path = alice_home / "store.json"
    data = json.loads(path.read_text())
    data["contacts"]["bob"] = Identity.generate().public.hex()  # swapped behind our back
    path.write_text(json.dumps(data))
    assert "bob" not in live and live.get("bob") is None and len(live) == 0 and list(live) == []
    path.unlink()
    assert dict(live) == {}


# --- interactive shell ------------------------------------------------------

class FakeClient:
    def __init__(self, fail=None):
        self.sent = []
        self.fail = fail

    async def send(self, conversation, text):
        if self.fail:
            raise ClientError(self.fail)
        self.sent.append((type(conversation), conversation.recipients(), conversation.group, text))


@pytest.fixture
def shell(alice_home):
    store = KeyStore(alice_home)
    store.unlock(PW.encode())
    for name in ("bob", "carol"):
        store.add_contact(name, Identity.generate().public)
    store.create_group("friends", ["bob", "carol"])
    lines = []
    return cli.ChatShell(FakeClient(), store, lines.append), lines


def feed(shell, *lines):
    return [asyncio.run(shell.handle_line(line)) for line in lines]


def test_shell_direct_message(shell):
    sh, _ = shell
    feed(sh, "/msg bob hello there")
    assert sh.client.sent == [(DirectChat, ["bob"], None, "hello there")]


def test_shell_group_message(shell):
    sh, _ = shell
    feed(sh, "/group friends hi all")
    assert sh.client.sent == [(GroupChat, ["bob", "carol"], "friends", "hi all")]


def test_shell_to_sets_current_conversation(shell):
    sh, out = shell
    feed(sh, "just text")
    assert sh.client.sent == [] and any("/to" in line for line in out)
    feed(sh, "/to friends", "first", "/to bob", "second")
    assert [(s[1], s[3]) for s in sh.client.sent] == [(["bob", "carol"], "first"), (["bob"], "second")]


def test_shell_unknown_target(shell):
    sh, out = shell
    feed(sh, "/to nobody", "/group nogroup hi")
    assert sh.client.sent == []
    assert sum("unknown" in line for line in out) == 2


def test_shell_verify_shows_both_fingerprints(shell):
    sh, out = shell
    feed(sh, "/verify bob")
    text = "\n".join(out)
    assert sh.store.contact("bob").fingerprint in text
    assert sh.store.public_key.fingerprint in text


@pytest.mark.parametrize("line", ["/to bob", "/msg bob hi", "/group friends hi", "/verify bob", "/contacts"])
def test_shell_fails_closed_when_the_store_is_tampered_with_mid_chat(shell, alice_home, line):
    sh, out = shell
    path = alice_home / "store.json"
    data = json.loads(path.read_text())
    data["contacts"]["bob"] = Identity.generate().public.hex()  # swapped behind our back
    path.write_text(json.dumps(data))
    assert feed(sh, line) == [True]  # the chat goes on...
    assert sh.client.sent == [] and sh.current is None  # ...but nothing is trusted
    assert any("contact list" in text and "modified outside Chatty" in text for text in out)
    forged = PublicIdentity.from_hex(data["contacts"]["bob"]).fingerprint
    assert not any(forged in text for text in out)


def test_shell_client_errors_are_shown_not_raised(shell):
    sh, out = shell
    sh.client = FakeClient(fail="bob is weird")
    feed(sh, "/msg bob hi")
    assert any("bob is weird" in line for line in out)


def test_shell_quit_and_help(shell):
    sh, out = shell
    assert feed(sh, "/help", "/bogus", "", "/quit") == [True, True, True, False]
    assert any("/msg" in line for line in out)


def test_shell_usage_errors(shell):
    sh, out = shell
    feed(sh, "/msg", "/msg bob", "/to", "/verify")
    assert sh.client.sent == []
    assert sum("usage" in line for line in out) == 4


def test_terminal_listener_formats_messages():
    lines = []
    listener = cli.TerminalListener(lines.append, clock=lambda: "12:00", groups=lambda: {"friends": ["bob"]})
    listener.on_message("bob", "hi", None)
    listener.on_message("bob", "hi all", "friends")
    listener.on_notice("bob is not online")
    assert lines == ["[12:00] bob: hi", "[12:00] [friends] bob: hi all", "* bob is not online"]


def test_terminal_listener_flags_unconfirmed_group_labels():
    # The sender chooses the group label; only trust it if they are in *your* group.
    lines = []
    listener = cli.TerminalListener(lines.append, clock=lambda: "12:00", groups=lambda: {"family": ["bob"]})
    listener.on_message("carol", "send money", "family")
    listener.on_message("carol", "hi", "unknowngroup")
    assert lines == [
        "[12:00] [family (unconfirmed)] carol: send money",
        "[12:00] [unknowngroup (unconfirmed)] carol: hi",
    ]


def test_serve_hardens_the_process_before_loading_the_tls_key(hardening, monkeypatch):
    # The relay's TLS private key is a secret in its memory too.
    monkeypatch.setattr(cli.ssl.SSLContext, "load_cert_chain", lambda self, cert, key: hardening.append("key"))
    cli.server_tls("relay.crt", "relay.key")
    assert hardening == ["harden", "key"]


# --- invites ------------------------------------------------------------------

RELAY = Relay("relay.example.org", 7878, bytes(range(32)))


def answers(monkeypatch, *replies):
    """Answer input() prompts in order; returns the prompts that were asked."""
    replies, asked = iter(replies), []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or next(replies))
    return asked


def friend_invite(name="bob", relay=None):
    key = Identity.generate().public
    return key, Invite(name, key, relay).encode()


def code_in(out):
    [code] = [line for line in out.splitlines() if line.startswith("chatty1.")]
    return Invite.decode(code)


def test_invite_is_one_line_with_your_verified_key(alice_home, capsys):
    capsys.readouterr()
    assert chatty(alice_home, "invite") == 0
    out = capsys.readouterr().out
    store = opened(alice_home)
    assert code_in(out) == Invite("alice", store.public_key, None)
    assert "chatty add" in out and store.public_key.fingerprint in out


def test_invite_includes_your_saved_relay(alice_home, capsys):
    opened(alice_home).set_relay(RELAY)
    capsys.readouterr()
    assert chatty(alice_home, "invite") == 0
    assert code_in(capsys.readouterr().out).relay == RELAY


def test_invite_needs_the_passphrase(alice_home, monkeypatch, capsys):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "wrong passphrase")
    capsys.readouterr()
    assert chatty(alice_home, "invite") == 1
    assert "chatty1." not in capsys.readouterr().out


def test_add_shows_the_safety_number_and_requires_confirmation(alice_home, monkeypatch, capsys):
    bob, code = friend_invite()
    asked = answers(monkeypatch, "n")
    assert chatty(alice_home, "add", code) == 1
    assert opened(alice_home).contact("bob") is None
    assert "in person or on a call" in asked[0]
    assert bob.fingerprint in capsys.readouterr().out
    answers(monkeypatch, "yes")
    assert chatty(alice_home, "add", code) == 0
    assert opened(alice_home).contact("bob") == bob


def test_add_with_yes_flag(alice_home, monkeypatch):
    bob, code = friend_invite()
    assert answers(monkeypatch) == []  # nothing may be asked
    assert chatty(alice_home, "add", "--yes", code) == 0
    assert opened(alice_home).contact("bob") == bob


def test_add_refuses_a_mistyped_code_before_asking_anything(alice_home, monkeypatch, hardening, capsys):
    _, code = friend_invite(relay=RELAY)
    typo = code[:20] + ("A" if code[20] != "A" else "B") + code[21:]
    asked = answers(monkeypatch)
    hardening.clear()
    assert chatty(alice_home, "add", typo) == 1
    assert "invite code" in capsys.readouterr().err
    assert asked == [] and hardening == []  # no question, no passphrase
    assert opened(alice_home).contacts() == {}


def test_add_needs_the_passphrase(alice_home, monkeypatch, capsys):
    _, code = friend_invite(relay=RELAY)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "wrong passphrase")
    assert chatty(alice_home, "add", "--yes", code) == 1
    assert opened(alice_home).contacts() == {} and opened(alice_home).relay() is None


def test_add_saves_the_relay_when_you_have_none(alice_home, monkeypatch, capsys):
    _, code = friend_invite(relay=RELAY)
    answers(monkeypatch, "y")
    assert chatty(alice_home, "add", code) == 0
    assert opened(alice_home).relay() == RELAY
    assert "relay.example.org" in capsys.readouterr().out


def test_add_keeps_your_relay_when_the_code_names_none(alice_home):
    opened(alice_home).set_relay(RELAY)
    _, code = friend_invite()
    assert chatty(alice_home, "add", "--yes", code) == 0
    assert opened(alice_home).relay() == RELAY


def test_add_asks_before_switching_to_a_different_relay(alice_home, monkeypatch, capsys):
    opened(alice_home).set_relay(RELAY)
    other = Relay("other.example.org", 7878, bytes(32))
    bob, code = friend_invite(relay=other)
    asked = answers(monkeypatch, "yes", "n")
    assert chatty(alice_home, "add", code) == 0
    assert opened(alice_home).contact("bob") == bob  # added either way
    assert opened(alice_home).relay() == RELAY  # not switched
    assert "other.example.org" in asked[1]
    assert "chatty relay other.example.org" in capsys.readouterr().out  # how to switch later

    opened(alice_home).remove_contact("bob")
    answers(monkeypatch, "yes", "yes")
    assert chatty(alice_home, "add", code) == 0
    assert opened(alice_home).relay() == other


def test_add_treats_a_new_certificate_as_a_different_relay(alice_home, monkeypatch):
    opened(alice_home).set_relay(RELAY)
    _, code = friend_invite(relay=Relay(RELAY.host, RELAY.port, bytes(32)))
    asked = answers(monkeypatch, "yes", "n")
    assert chatty(alice_home, "add", code) == 0
    assert len(asked) == 2 and opened(alice_home).relay() == RELAY


def test_add_with_yes_never_switches_relays(alice_home, capsys):
    opened(alice_home).set_relay(RELAY)
    _, code = friend_invite(relay=Relay("other.example.org", 7878, None))
    assert chatty(alice_home, "add", "--yes", code) == 0
    assert opened(alice_home).relay() == RELAY
    assert "chatty relay other.example.org" in capsys.readouterr().out


def test_add_refuses_your_own_invite(alice_home, capsys):
    assert chatty(alice_home, "invite") == 0
    code = code_in(capsys.readouterr().out).encode()
    assert chatty(alice_home, "add", "--yes", code) == 1
    assert "yourself" in capsys.readouterr().err


# --- relay settings -----------------------------------------------------------

def test_relay_sets_and_shows_the_saved_relay(alice_home, capsys):
    fingerprint = ":".join(f"{b:02X}" for b in RELAY.fingerprint)
    assert chatty(alice_home, "relay", "Relay.Example.org", "--port", "7878", "--fingerprint", fingerprint) == 0
    assert opened(alice_home).relay() == RELAY
    capsys.readouterr()
    assert chatty(alice_home, "relay") == 0
    out = capsys.readouterr().out
    assert "relay.example.org:7878" in out and RELAY.fingerprint.hex() in out


def test_relay_without_fingerprint_uses_the_default_port(alice_home):
    assert chatty(alice_home, "relay", "relay.example.org") == 0
    assert opened(alice_home).relay() == Relay("relay.example.org", cli.DEFAULT_PORT, None)


def test_relay_not_set(alice_home, capsys):
    capsys.readouterr()
    assert chatty(alice_home, "relay") == 0
    assert "chatty add" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [
    ["relay", "not a host"],
    ["relay", "relay.example.org", "--fingerprint", "abcd"],
    ["relay", "relay.example.org", "--port", "0"],
    ["relay", "relay.example.org", "--port", "70000"],
])
def test_relay_rejects_bad_settings(alice_home, argv, capsys):
    with pytest.raises(SystemExit):
        chatty(alice_home, *argv)
    assert opened(alice_home).relay() is None


def test_relay_needs_the_passphrase(alice_home, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "wrong passphrase")
    assert chatty(alice_home, "relay", "relay.example.org") == 1
    assert opened(alice_home).relay() is None


@pytest.mark.parametrize("argv", [
    ["invite"],
    ["add", Invite("bob", Identity.generate().public, RELAY).encode()],
    ["relay", "relay.example.org"],
    ["chat"],
])
def test_new_commands_harden_the_process_before_the_passphrase_is_read(alice_home, hardening, monkeypatch, argv):
    def getpass(prompt=""):
        hardening.append("passphrase")
        return PW

    monkeypatch.setattr(cli.getpass, "getpass", getpass)
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    hardening.clear()
    chatty(alice_home, *argv)
    assert hardening[:2] == ["harden", "passphrase"]


# --- where chat connects --------------------------------------------------------

@pytest.fixture
def dialed(monkeypatch):
    """Record where `chatty chat` connects, and stop it there."""
    calls = []

    async def connect(self, host, port, *, ssl=None, pin=None, timeout=10.0):
        calls.append((host, port, ssl, pin))
        raise LoginError("stopped by the test")

    monkeypatch.setattr(cli.ChattyClient, "connect", connect)
    return calls


def test_chat_uses_the_saved_relay_and_its_pin(alice_home, dialed):
    opened(alice_home).set_relay(RELAY)
    assert chatty(alice_home, "chat") == 1
    assert dialed == [("relay.example.org", 7878, None, RELAY.fingerprint)]


def test_chat_checks_an_unpinned_saved_relay_with_certificate_authorities(alice_home, dialed):
    opened(alice_home).set_relay(Relay("relay.example.org", 443))
    assert chatty(alice_home, "chat") == 1
    [(host, port, context, pin)] = dialed
    assert (host, port, pin) == ("relay.example.org", 443, None)
    assert context.verify_mode == cli.ssl.CERT_REQUIRED and context.check_hostname


def test_chat_with_a_host_ignores_the_saved_relay(alice_home, dialed):
    opened(alice_home).set_relay(RELAY)
    assert chatty(alice_home, "chat", "10.0.0.1") == 1
    assert chatty(alice_home, "chat", "10.0.0.1", "--port", "9000", "--tls") == 1
    assert [(h, p, pin) for h, p, _, pin in dialed] == [("10.0.0.1", cli.DEFAULT_PORT, None), ("10.0.0.1", 9000, None)]
    # TLS either way: it is the default now, and --tls is still accepted.
    assert all(context.verify_mode == cli.ssl.CERT_REQUIRED for _, _, context, _ in dialed)


def test_chat_without_a_saved_relay_says_how_to_get_one(alice_home, dialed, capsys):
    assert chatty(alice_home, "chat") == 1
    assert "chatty add" in capsys.readouterr().err and dialed == []


@pytest.mark.parametrize("option", [["--port", "9000"], ["--tls"], ["--tls-ca", "relay.crt"]])
def test_chat_options_without_a_host_are_refused(alice_home, dialed, option, capsys):
    opened(alice_home).set_relay(RELAY)
    assert chatty(alice_home, "chat", *option) == 1
    assert "HOST" in capsys.readouterr().err and dialed == []


def test_chat_never_dials_a_relay_from_a_tampered_store(alice_home, dialed, capsys):
    opened(alice_home).set_relay(RELAY)
    path = alice_home / "store.json"
    data = json.loads(path.read_text())
    data["relay"] = {"host": "evil.example", "port": 7878, "fingerprint": "00" * 32}
    path.write_text(json.dumps(data))
    assert chatty(alice_home, "chat") == 1
    assert dialed == [] and "modified outside Chatty" in capsys.readouterr().err


def test_chat_with_a_host_uses_tls_checked_by_certificate_authorities(alice_home, dialed):
    assert chatty(alice_home, "chat", "Relay.Example.org") == 1
    [(host, port, context, pin)] = dialed
    assert (host, port, pin) == ("relay.example.org", cli.DEFAULT_PORT, None)
    assert context.verify_mode == cli.ssl.CERT_REQUIRED and context.check_hostname


def test_chat_with_a_host_pins_a_given_fingerprint(alice_home, dialed):
    assert chatty(alice_home, "chat", "relay.example.org", "--fingerprint", RELAY.fingerprint.hex()) == 1
    assert dialed == [("relay.example.org", cli.DEFAULT_PORT, None, RELAY.fingerprint)]


def test_chat_without_tls_only_when_asked(alice_home, dialed):
    assert chatty(alice_home, "chat", "relay.example.org", "--no-tls") == 1
    assert dialed == [("relay.example.org", cli.DEFAULT_PORT, None, None)]


@pytest.mark.parametrize("argv, message", [
    (["--no-tls", "--fingerprint", RELAY.fingerprint.hex()], "not allowed with"),
    (["--no-tls", "--tls-ca", "relay.crt"], "not allowed with"),
    (["--no-tls", "--tls"], "not allowed with"),
    (["--fingerprint", RELAY.fingerprint.hex(), "--tls-ca", "relay.crt"], "not allowed with"),
    (["--fingerprint", "abcd"], "64 hex characters"),
])
def test_chat_refuses_conflicting_or_bad_tls_options(alice_home, dialed, argv, message, capsys):
    with pytest.raises(SystemExit):
        chatty(alice_home, "chat", "relay.example.org", *argv)
    assert message in capsys.readouterr().err and dialed == []


@pytest.mark.parametrize("option", [["--fingerprint", RELAY.fingerprint.hex()], ["--no-tls"]])
def test_chat_tls_options_without_a_host_are_refused(alice_home, dialed, option, capsys):
    opened(alice_home).set_relay(RELAY)
    assert chatty(alice_home, "chat", *option) == 1
    assert "HOST" in capsys.readouterr().err and dialed == []


@contextlib.contextmanager
def relay_running(tmp_path, *, tls_on):
    """A relay for anyone on 127.0.0.1 in its own thread; yields (port, certificate fingerprint)."""
    context, fingerprint = None, None
    if tls_on:
        cert, key = tls.ensure_certificate(tmp_path / "relay-cert", "127.0.0.1")
        context, fingerprint = cli.server_tls(str(cert), str(key)), tls.certificate_fingerprint(cert)
    loop = asyncio.new_event_loop()
    server = cli.RelayServer(name="127.0.0.1")
    loop.run_until_complete(server.start("127.0.0.1", 0, ssl=context))
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        yield server.port, fingerprint
    finally:
        asyncio.run_coroutine_threadsafe(server.stop(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        loop.close()


def test_chat_explains_a_relay_certificate_no_authority_vouches_for(alice_home, tmp_path, capsys):
    with relay_running(tmp_path, tls_on=True) as (port, _):
        assert chatty(alice_home, "chat", "127.0.0.1", "--port", str(port)) == 1
    err = capsys.readouterr().err
    assert "certificate" in err and "--fingerprint" in err and "chatty add" in err


def test_chat_explains_a_relay_without_tls(alice_home, tmp_path, capsys):
    with relay_running(tmp_path, tls_on=False) as (port, _):
        assert chatty(alice_home, "chat", "127.0.0.1", "--port", str(port)) == 1
        assert "--no-tls" in capsys.readouterr().err
        assert chatty(alice_home, "chat", "127.0.0.1", "--port", str(port), "--fingerprint", "00" * 32) == 1
        assert "--no-tls" in capsys.readouterr().err


def test_chat_explains_a_tls_relay_dialed_without_tls(alice_home, tmp_path, capsys):
    with relay_running(tmp_path, tls_on=True) as (port, _):
        assert chatty(alice_home, "chat", "127.0.0.1", "--port", str(port), "--no-tls") == 1
    assert "leave out --no-tls" in capsys.readouterr().err


def test_chat_asks_whether_the_relay_runs_when_nothing_listens(alice_home, tmp_path, capsys):
    with relay_running(tmp_path, tls_on=True) as (port, fingerprint):
        opened(alice_home).set_relay(Relay("127.0.0.1", port, fingerprint))
    assert chatty(alice_home, "chat") == 1  # the relay has stopped: its port is closed
    assert "Is the relay running?" in capsys.readouterr().err


def test_chat_says_what_to_do_when_the_pinned_certificate_changed(alice_home, tmp_path, capsys):
    with relay_running(tmp_path, tls_on=True) as (port, _):
        opened(alice_home).set_relay(Relay("127.0.0.1", port, bytes(32)))
        assert chatty(alice_home, "chat") == 1
    err = capsys.readouterr().err
    assert "did not show the certificate you pinned" in err
    assert "new invite code" in err and "chatty add" in err


# --- serve: allowlist and automatic TLS -------------------------------------------

def serve_args(home, *argv):
    return cli.build_parser().parse_args(["--home", str(home), "serve", "--name", "127.0.0.1", *argv])


class Silent(cli.ClientListener):
    def on_message(self, sender, text, group):
        pass

    def on_notice(self, text):
        pass


def logs_in(port, name, identity):
    """Try to log in to the relay on ``port``; True if admitted."""
    async def attempt():
        client = cli.ChattyClient(name, identity, {}, Silent())
        try:
            await client.connect("127.0.0.1", port, timeout=3)
        except LoginError as exc:
            assert "not a member" in str(exc)  # refused, not a relay that broke
            return False
        await client.close()
        return True

    return asyncio.run(attempt())


@pytest.fixture
def live_relay(alice_home):
    """A relay whose allowlist is alice's live contact list, in its own thread."""
    store = opened(alice_home)
    loop = asyncio.new_event_loop()
    server = cli.RelayServer(name="127.0.0.1", members=cli.LiveMembers(store))
    loop.run_until_complete(server.start("127.0.0.1", 0))
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    yield server
    asyncio.run_coroutine_threadsafe(server.stop(), loop).result(5)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)
    loop.close()


def test_relay_admits_the_operator_and_contacts_as_they_change(alice_home, live_relay):
    alice_identity = KeyStore(alice_home).unlock(PW.encode())
    bob, carol = Identity.generate(), Identity.generate()
    opened(alice_home).add_contact("bob", bob.public)
    port = live_relay.port

    assert logs_in(port, "alice", alice_identity)
    assert logs_in(port, "bob", bob)
    assert not logs_in(port, "carol", carol)  # not a contact
    assert not logs_in(port, "bob", carol)  # a contact's name, but not their key

    opened(alice_home).add_contact("carol", carol.public)  # no restart needed
    assert logs_in(port, "carol", carol)
    opened(alice_home).remove_contact("bob")
    assert not logs_in(port, "bob", bob)


def test_relay_admits_nobody_while_the_operator_store_is_tampered_with(alice_home, live_relay, caplog):
    alice_identity = KeyStore(alice_home).unlock(PW.encode())
    bob = Identity.generate()
    opened(alice_home).add_contact("bob", bob.public)
    opened_before_tampering = opened(alice_home)
    path = alice_home / "store.json"
    good = path.read_bytes()
    data = json.loads(good)
    data["contacts"]["mallory"] = Identity.generate().public.hex()
    path.write_text(json.dumps(data))

    assert dict(cli.LiveMembers(opened_before_tampering)) == {}
    assert not logs_in(live_relay.port, "bob", bob)
    assert not logs_in(live_relay.port, "alice", alice_identity)
    assert "admitting nobody" in caplog.text and "modified outside Chatty" in caplog.text

    path.write_bytes(good)
    assert logs_in(live_relay.port, "bob", bob)


def test_relay_admits_nobody_from_a_rolled_back_operator_store(alice_home, live_relay):
    bob = Identity.generate()
    opened(alice_home).add_contact("bob", bob.public)
    with_bob = (alice_home / "store.json").read_bytes()
    opened(alice_home).remove_contact("bob")
    (alice_home / "store.json").write_bytes(with_bob)
    assert not logs_in(live_relay.port, "bob", bob)


@pytest.fixture
def relay_must_not_start(monkeypatch):
    """For tests where serve must refuse: fail at once if a relay starts
    running anyway, instead of a regression hanging the whole suite."""
    async def must_not_run(self):
        raise AssertionError("the relay started although serve should have refused")

    monkeypatch.setattr(cli.RelayServer, "serve_forever", must_not_run)


def test_serve_refuses_to_run_an_open_relay_by_default(home, capsys, relay_must_not_start):
    assert chatty(home, "serve", "--name", "relay.example.org") == 1
    err = capsys.readouterr().err
    assert "chatty setup" in err and "--members" in err and "--open" in err
    assert not home.exists()  # nothing made, nothing served


def test_serve_members_and_open_do_not_mix(home, tmp_path):
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["serve", "--name", "x", "--open", "--members", str(tmp_path / "m.json")])


def test_serve_no_tls_does_not_mix_with_a_certificate(alice_home, capsys, relay_must_not_start):
    assert chatty(alice_home, "serve", "--name", "x", "--open", "--no-tls", "--tls-cert", "c", "--tls-key", "k") == 1
    assert "--no-tls" in capsys.readouterr().err


def test_serve_allowlist_is_the_live_contact_list_when_you_have_an_identity(alice_home, hardening, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": hardening.append("passphrase") or PW)
    hardening.clear()
    members, operator = cli.relay_members(serve_args(alice_home), KeyStore(alice_home))
    assert hardening[:2] == ["harden", "passphrase"]
    assert isinstance(members, cli.LiveMembers) and list(members) == ["alice"]
    assert operator.username == "alice"


def test_serve_with_members_file_or_open_asks_no_passphrase(alice_home, tmp_path, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": pytest.fail("asked for a passphrase"))
    bob = Identity.generate().public
    path = tmp_path / "members.json"
    path.write_text(json.dumps({"bob": bob.hex()}))
    assert cli.relay_members(serve_args(alice_home, "--members", str(path)), KeyStore(alice_home)) == \
        ({"bob": bob}, None)
    assert cli.relay_members(serve_args(alice_home, "--open"), KeyStore(alice_home)) == (None, None)


def test_serve_makes_a_certificate_in_the_chatty_home_and_reuses_it(home, hardening, private):
    context, fingerprint = cli.relay_tls(serve_args(home, "--open"), KeyStore(home))
    assert isinstance(context, cli.ssl.SSLContext) and context.minimum_version == cli.ssl.TLSVersion.TLSv1_2
    assert private(home, 0o700)
    assert private(home / "relay", 0o700)
    assert private(home / "relay" / "relay.key", 0o600)
    assert fingerprint == tls.certificate_fingerprint(home / "relay" / "relay.crt")
    assert cli.relay_tls(serve_args(home, "--open"), KeyStore(home))[1] == fingerprint
    assert hardening[0] == "harden"


def test_serve_hardens_the_process_before_making_the_tls_key(home, hardening, monkeypatch):
    make = cli.ensure_certificate
    monkeypatch.setattr(cli, "ensure_certificate", lambda *a: hardening.append("key") or make(*a))
    cli.relay_tls(serve_args(home, "--open"), KeyStore(home))
    assert hardening[:2] == ["harden", "key"]


def test_serve_certificate_directory_can_be_chosen(home, tmp_path):
    _, fingerprint = cli.relay_tls(serve_args(home, "--open", "--dir", str(tmp_path / "certs")), KeyStore(home))
    assert fingerprint == tls.certificate_fingerprint(tmp_path / "certs" / "relay.crt")
    assert not home.exists()


def test_serve_refuses_a_certificate_directory_with_other_files(home, tmp_path, capsys, relay_must_not_start):
    (tmp_path / "notes.txt").write_text("mine")
    assert chatty(home, "serve", "--name", "127.0.0.1", "--port", "0", "--open", "--dir", str(tmp_path)) == 1
    assert "of its own" in capsys.readouterr().err
    assert not (tmp_path / "relay.key").exists()


def test_serve_with_own_certificate_or_without_tls_pins_nothing(home, monkeypatch):
    monkeypatch.setattr(cli.ssl.SSLContext, "load_cert_chain", lambda self, cert, key: None)
    context, fingerprint = cli.relay_tls(serve_args(home, "--open", "--tls-cert", "c", "--tls-key", "k"), KeyStore(home))
    assert context is not None and fingerprint is None
    assert cli.relay_tls(serve_args(home, "--open", "--no-tls"), KeyStore(home)) == (None, None)
    assert not home.exists()


def test_serve_saves_its_relay_for_an_operator_without_one(alice_home, capsys):
    store = opened(alice_home)
    relay = Relay("127.0.0.1", 7878, bytes(range(32)))
    cli.announce(relay, store)
    assert opened(alice_home).relay() == relay
    out = capsys.readouterr().out
    assert relay.fingerprint.hex() in out
    assert cli.relay_command(relay) in out
    assert code_in(out) == Invite("alice", store.public_key, relay)  # ready to share


def test_serve_keeps_an_operator_relay_that_is_already_saved(alice_home, capsys):
    opened(alice_home).set_relay(RELAY)
    relay = Relay("127.0.0.1", 7878, bytes(32))
    cli.announce(relay, opened(alice_home))
    assert opened(alice_home).relay() == RELAY
    assert cli.relay_command(relay) in capsys.readouterr().out


def test_serve_without_identity_just_prints_how_to_use_it(capsys):
    relay = Relay("127.0.0.1", 7878, bytes(32))
    cli.announce(relay, None)
    out = capsys.readouterr().out
    assert cli.relay_command(relay) in out and "chatty1." not in out


def test_serve_saves_its_relay_then_forgets_the_operator_private_key(alice_home, capsys):
    args = serve_args(alice_home, "--port", "0")
    store, reader = opened(alice_home), opened(alice_home)
    context, fingerprint = cli.relay_tls(args, store)

    async def scenario():
        serving = asyncio.create_task(cli._serve(args, cli.LiveMembers(store), context, fingerprint, store))
        try:
            while reader.relay() is None:
                await asyncio.sleep(0.01)
            with pytest.raises(KeyStoreError, match="unlock"):
                store.add_contact("mallory", Identity.generate().public)  # nothing left to sign with
            assert list(cli.LiveMembers(store)) == ["alice"]  # the allowlist is still checked
            return reader.relay()
        finally:
            serving.cancel()
            await asyncio.gather(serving, return_exceptions=True)

    relay = asyncio.run(asyncio.wait_for(scenario(), 5))
    assert relay.host == "127.0.0.1" and relay.port > 0 and relay.fingerprint == fingerprint
    assert code_in(capsys.readouterr().out).relay == relay


def test_serve_hardens_the_process_before_the_passphrase_is_read(alice_home, hardening, monkeypatch):
    async def refuse(self, host, port, ssl=None):
        raise OSError("port taken")

    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": hardening.append("passphrase") or PW)
    monkeypatch.setattr(cli.RelayServer, "start", refuse)
    hardening.clear()
    assert chatty(alice_home, "serve", "--name", "127.0.0.1") == 1
    assert hardening[:2] == ["harden", "passphrase"]


def test_serve_without_tls_tells_friends_to_connect_without_tls(home, monkeypatch, capsys):
    async def stop_at_once(self):
        pass

    monkeypatch.setattr(cli.RelayServer, "serve_forever", stop_at_once)
    assert chatty(home, "serve", "--name", "127.0.0.1", "--port", "0", "--open", "--no-tls") == 0
    command = [line for line in capsys.readouterr().out.splitlines() if "chatty chat" in line]
    assert len(command) == 1 and command[0].endswith(" --no-tls")


def test_serve_makes_an_existing_chatty_home_private(home, private):
    home.mkdir(mode=0o755)
    home.chmod(0o755)
    cli.relay_tls(serve_args(home, "--open"), KeyStore(home))
    assert private(home, 0o700)


# --- guided setup and the default command -------------------------------------

def test_setup_creates_your_identity_and_shows_your_invite(home, monkeypatch, capsys):
    answers(monkeypatch, "alice", "", "")
    assert chatty(home, "setup") == 0
    store = opened(home)
    assert store.username == "alice" and store.contacts() == {}
    assert code_in(capsys.readouterr().out) == Invite("alice", store.public_key, None)


def test_setup_asks_again_for_an_invalid_username(home, monkeypatch, capsys):
    asked = answers(monkeypatch, "Alice Smith", "alice", "", "")
    assert chatty(home, "setup") == 0
    assert opened(home).username == "alice"
    assert sum("username" in prompt.lower() for prompt in asked) == 2


def test_setup_takes_a_username_with_capitals_in_lowercase_and_says_so(home, monkeypatch, capsys):
    asked = answers(monkeypatch, "Symantas", "", "")
    assert chatty(home, "setup") == 0
    assert opened(home).username == "symantas"
    assert sum("username" in prompt.lower() for prompt in asked) == 1  # not asked again
    assert "using symantas" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["Šarūnas", "Alice Smith", "a" * 33, "\u212aate"])  # \u212a: the Kelvin sign
def test_setup_says_which_characters_a_username_may_have(home, monkeypatch, capsys, name):
    answers(monkeypatch, name, "alice", "", "")
    assert chatty(home, "setup") == 0
    assert opened(home).username == "alice"  # only ASCII capitals are made lowercase
    out = capsys.readouterr().out
    assert f"{name!r} does not work as a username" in out
    assert "1 to 32" in out and "letters a-z, digits 0-9 and _" in out and "no spaces" in out


def test_init_takes_a_username_with_capitals_in_lowercase(home, capsys):
    assert chatty(home, "init", "Symantas") == 0
    assert opened(home).username == "symantas"
    assert "using symantas" in capsys.readouterr().out


def test_init_says_which_characters_a_username_may_have(home, capsys):
    assert chatty(home, "init", "Alice Smith") == 1
    assert "letters a-z, digits 0-9 and _" in capsys.readouterr().err
    assert not KeyStore(home).exists()


def test_setup_hardens_the_process_before_asking_for_a_passphrase(home, hardening, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": hardening.append("passphrase") or PW)
    answers(monkeypatch, "alice", "", "")
    assert chatty(home, "setup") == 0
    assert hardening[:2] == ["harden", "passphrase"]


def test_setup_passphrase_mismatch_creates_nothing(home, monkeypatch, capsys):
    replies = iter([PW, "different"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(replies))
    answers(monkeypatch, "alice")
    assert chatty(home, "setup") == 1
    assert "do not match" in capsys.readouterr().err
    assert not KeyStore(home).exists()


def test_setup_ended_early_creates_nothing(home, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": (_ for _ in ()).throw(EOFError))
    assert chatty(home, "setup") == 1
    assert not KeyStore(home).exists()


def test_setup_adds_a_friend_from_an_invite_after_verification(home, monkeypatch, hardening, capsys):
    bob, code = friend_invite(relay=RELAY)
    asked = answers(monkeypatch, "alice", code, "yes")
    passphrases = []
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": passphrases.append(prompt) or PW)
    assert chatty(home, "setup") == 0
    store = opened(home)
    assert store.contact("bob") == bob and store.relay() == RELAY
    assert "in person or on a call" in asked[2]
    assert len(passphrases) == 2  # chosen and repeated; not asked again to add bob
    out = capsys.readouterr().out
    assert bob.fingerprint in out
    assert code_in(out) == Invite("alice", store.public_key, RELAY)  # yours, with the relay


def test_setup_does_not_add_an_unverified_friend(home, monkeypatch, capsys):
    _, code = friend_invite(relay=RELAY)
    answers(monkeypatch, "alice", code, "n", "")
    assert chatty(home, "setup") == 0
    store = opened(home)
    assert store.contacts() == {} and store.relay() is None
    assert "chatty add" in capsys.readouterr().out  # how to do it later


def test_setup_asks_again_for_a_mistyped_invite(home, monkeypatch, capsys):
    bob, code = friend_invite()
    typo = code[:20] + ("A" if code[20] != "A" else "B") + code[21:]
    answers(monkeypatch, "alice", typo, code, "yes", "")
    assert chatty(home, "setup") == 0
    assert opened(home).contact("bob") == bob
    assert "invite code" in capsys.readouterr().out


def test_setup_twice_fails(alice_home, capsys):
    assert chatty(alice_home, "setup") == 1
    assert "already" in capsys.readouterr().err


def test_chatty_without_a_command_sets_you_up_first(home, monkeypatch):
    answers(monkeypatch, "alice", "", "")
    assert chatty(home) == 0
    assert opened(home).username == "alice"


def test_chatty_without_a_command_chats_on_your_saved_relay(alice_home, dialed):
    opened(alice_home).set_relay(RELAY)
    assert chatty(alice_home) == 1  # the test stops it at connect
    assert dialed == [("relay.example.org", 7878, None, RELAY.fingerprint)]


def test_chatty_without_a_command_and_no_relay_says_how_to_get_one(alice_home, dialed, capsys):
    assert chatty(alice_home) == 1
    assert "chatty add" in capsys.readouterr().err and dialed == []


def test_missing_identity_points_to_setup(home, capsys):
    assert chatty(home, "contacts") == 1
    assert "chatty setup" in capsys.readouterr().err


# --- starting a chat --------------------------------------------------------------

def greeted(alice_home, *contacts, groups=()):
    store = opened(alice_home)
    for name in contacts:
        store.add_contact(name, Identity.generate().public)
    for name in groups:
        store.create_group(name, list(contacts))
    lines = []
    sh = cli.ChatShell(FakeClient(), store, lines.append)
    sh.greet()
    return sh, lines


def test_greeting_with_one_contact_selects_them(alice_home):
    sh, out = greeted(alice_home, "bob")
    assert isinstance(sh.current, DirectChat) and sh.current.recipients() == ["bob"]
    assert any("bob" in line and "/help" in line for line in out)
    assert feed(sh, "hi") == [True] and sh.client.sent == [(DirectChat, ["bob"], None, "hi")]


def test_greeting_lists_contacts_and_groups(alice_home):
    sh, out = greeted(alice_home, "bob", "carol", groups=["friends"])
    assert sh.current is None
    text = "\n".join(out)
    assert "bob" in text and "carol" in text and "friends" in text and "/to" in text


def test_greeting_selects_the_only_contact_even_with_groups(alice_home):
    sh, _ = greeted(alice_home, "bob", groups=["pals"])
    assert isinstance(sh.current, DirectChat) and sh.current.recipients() == ["bob"]


def test_greeting_without_contacts_says_how_to_add_them_and_shows_your_invite(alice_home):
    sh, out = greeted(alice_home)
    assert sh.current is None and any("/add" in line for line in out)
    store = opened(alice_home)
    assert code_in("\n".join(out)) == Invite("alice", store.public_key, None)
    assert any(store.public_key.fingerprint in line for line in out)


def test_greeting_fails_closed_on_a_tampered_store(alice_home):
    store = opened(alice_home)
    store.add_contact("bob", Identity.generate().public)
    path = alice_home / "store.json"
    data = json.loads(path.read_text())
    data["contacts"]["bob"] = Identity.generate().public.hex()
    path.write_text(json.dumps(data))
    lines = []
    sh = cli.ChatShell(FakeClient(), store, lines.append)
    sh.greet()
    assert sh.current is None and any("contact list" in line for line in lines)


def test_setup_warns_when_rollback_protection_is_off(home, monkeypatch, capsys):
    monkeypatch.setattr(keystore, "default_anchor", lambda home: keystore.NullAnchor())
    answers(monkeypatch, "alice", "", "")
    assert chatty(home, "setup") == 0
    assert capsys.readouterr().err.count("rollback protection is off") == 1


# --- interrupted and ended prompts --------------------------------------------

@pytest.mark.parametrize("argv", [["setup"], ["contacts"], ["add", Invite("bob", Identity.generate().public).encode()]])
def test_ctrl_c_at_a_prompt_stops_without_a_traceback(home, monkeypatch, argv, capsys):
    def interrupt(prompt=""):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.getpass, "getpass", interrupt)
    monkeypatch.setattr("builtins.input", interrupt)
    assert chatty(home, *argv) == 130  # the shell's code for "interrupted"
    assert "stopped" in capsys.readouterr().err


def test_setup_ended_at_the_invite_question_still_finishes(home, monkeypatch, capsys):
    # The identity exists by then: end as if no invite was given, and show yours.
    replies = iter(["alice"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(replies, None) or (_ for _ in ()).throw(EOFError))
    assert chatty(home, "setup") == 0
    assert code_in(capsys.readouterr().out) == Invite("alice", opened(home).public_key, None)


# --- hosting the relay on this computer ---------------------------------------------

HOME_ADDRESS = hosting.Address(public="84.15.1.2", local="192.168.1.20", forwarded=True)


@pytest.fixture
def found(monkeypatch):
    """What looking for this computer's address finds (by default: all went well); records the ports asked."""
    asked, result = [], [HOME_ADDRESS]

    def find(port):
        asked.append(port)
        return result[0]

    monkeypatch.setattr(cli.hosting, "find_address", find)
    return asked, result


def test_setup_can_make_this_computer_the_relay(home, monkeypatch, capsys, found, private):
    asked = answers(monkeypatch, "alice", "", "yes")
    assert chatty(home, "setup") == 0
    assert "run the relay on this computer" in asked[2]
    store = opened(home)
    fingerprint = tls.certificate_fingerprint(home / "relay" / "relay.crt")
    assert store.relay() == Relay("84.15.1.2", 7878, fingerprint) and found[0] == [7878]
    assert private(home / "relay" / "relay.key", 0o600)
    out = capsys.readouterr().out
    assert "Your router now forwards port 7878 to this computer (192.168.1.20)." in out
    assert code_in(out) == Invite("alice", store.public_key, store.relay())  # friends need nothing else
    assert "chatty serve" in out


def test_setup_says_what_to_do_on_the_router_when_it_could_not(home, monkeypatch, capsys, found):
    found[1][0] = hosting.Address(public="84.15.1.2", local="192.168.1.20",
                                  notes=["Forward TCP port 7878 on your router to 192.168.1.20: ..."])
    answers(monkeypatch, "alice", "", "y")
    assert chatty(home, "setup") == 0
    assert "Forward TCP port 7878 on your router to 192.168.1.20" in capsys.readouterr().out
    assert opened(home).relay().host == "84.15.1.2"


def test_setup_finishes_when_no_address_is_found(home, monkeypatch, capsys, found):
    found[1][0] = hosting.Address(public=None, local=None, notes=["Could not find your public address."])
    answers(monkeypatch, "alice", "", "y")
    assert chatty(home, "setup") == 0
    out = capsys.readouterr().out
    assert "Could not find your public address." in out and "chatty host" in out
    store = opened(home)
    assert store.relay() is None and code_in(out) == Invite("alice", store.public_key, None)


def test_setup_does_not_offer_to_host_when_a_friend_s_invite_brought_a_relay(home, monkeypatch, found):
    _, code = friend_invite(relay=RELAY)
    asked = answers(monkeypatch, "alice", code, "yes")
    assert chatty(home, "setup") == 0
    assert not any("run the relay" in prompt for prompt in asked) and found[0] == []


def test_host_makes_this_computer_the_relay_and_prints_the_invite(alice_home, capsys, found):
    assert chatty(alice_home, "host", "--port", "8000") == 0
    store = opened(alice_home)
    assert store.relay().host == "84.15.1.2" and store.relay().port == 8000 and found[0] == [8000]
    assert code_in(capsys.readouterr().out).relay == store.relay()


@pytest.fixture
def served(monkeypatch):
    """Stop `chatty serve` just before the relay would start; returns what it would serve as."""
    calls = []

    async def serve(args, members, tls_context, fingerprint, operator, address=None):
        calls.append((args.name, args.port, fingerprint, address))

    monkeypatch.setattr(cli, "_serve", serve)
    return calls


def test_serve_without_a_name_sets_up_the_relay_on_this_computer(alice_home, found, served, capsys):
    assert chatty(alice_home, "serve") == 0
    ((name, port, fingerprint, _),) = served
    assert (name, port) == ("84.15.1.2", 7878)
    assert opened(alice_home).relay() == Relay(name, port, fingerprint)


def test_serve_without_a_name_serves_your_relay_and_opens_its_port_again(alice_home, found, served, capsys):
    assert chatty(alice_home, "host", "--port", "8000") == 0
    assert chatty(alice_home, "serve") == 0
    assert found[0] == [8000, 8000]  # the router is asked again: it may have forgotten
    assert served[0][:2] == ("84.15.1.2", 8000) and served[0][3] is HOME_ADDRESS
    assert "changed" not in capsys.readouterr().out


def test_serve_follows_a_changed_public_address_and_says_so(alice_home, found, served, capsys):
    assert chatty(alice_home, "host") == 0
    fingerprint = opened(alice_home).relay().fingerprint
    found[1][0] = hosting.Address(public="84.15.9.9", local="192.168.1.20", forwarded=True)
    assert chatty(alice_home, "serve") == 0
    assert served[0][0] == "84.15.9.9"
    assert opened(alice_home).relay() == Relay("84.15.9.9", 7878, fingerprint)
    out = capsys.readouterr().out
    assert "changed from 84.15.1.2 to 84.15.9.9" in out
    assert cli.relay_command(Relay("84.15.9.9", 7878, fingerprint)) in out


def test_serve_keeps_your_address_when_none_is_found_this_time(alice_home, found, served):
    assert chatty(alice_home, "host") == 0
    found[1][0] = hosting.Address(public=None, local="192.168.1.20")
    assert chatty(alice_home, "serve") == 0
    assert served[0][0] == "84.15.1.2"


def test_serve_does_not_take_a_friend_s_relay_for_its_own(alice_home, found, served):
    opened(alice_home).set_relay(RELAY)  # bob's relay: its certificate is not here
    assert chatty(alice_home, "serve") == 0
    assert served[0][0] == "84.15.1.2" and opened(alice_home).relay().host == "84.15.1.2"


@pytest.mark.parametrize("option", [["--open"], ["--no-tls"]])
def test_serve_needs_a_name_when_there_is_no_saved_relay_to_use(alice_home, found, served, option, capsys):
    assert chatty(alice_home, "serve", *option) == 1
    assert "--name" in capsys.readouterr().err and served == []


def test_a_port_forwarding_for_a_while_is_renewed_in_time():
    class Router:
        calls = []

        def forward(self, port, to):
            self.calls.append((port, to))
            return 0

    address = hosting.Address(public="84.15.1.2", local="192.168.1.20", forwarded=True, lease=0.04,
                              gateway=Router())

    async def scenario():
        renewing = asyncio.create_task(cli.keep_forwarding(address, 7878))
        while len(Router.calls) < 3:  # timers are coarse on Windows: wait for them, not a set time
            await asyncio.sleep(0.01)
        renewing.cancel()

    asyncio.run(asyncio.wait_for(scenario(), 5))
    assert Router.calls[:3] == [(7878, "192.168.1.20")] * 3


@pytest.mark.parametrize("argv", [
    ["chat", "relay.example.org", "--port", "70000"],
    ["chat", "relay.example.org", "--port", "0"],
    ["serve", "--name", "relay.example.org", "--port", "70000"],
    ["serve", "--name", "relay.example.org", "--port", "-1"],
])
def test_ports_out_of_range_are_refused_before_anything_runs(home, argv, capsys):
    with pytest.raises(SystemExit):
        chatty(home, *argv)
    assert "port number" in capsys.readouterr().err


def test_serve_port_zero_picks_a_free_port():
    assert cli.build_parser().parse_args(["serve", "--name", "x", "--port", "0"]).port == 0


# --- reading what you type ------------------------------------------------------

@pytest.mark.parametrize("error", [UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"), OSError("gone")])
def test_unreadable_input_ends_the_chat_instead_of_hanging_it(monkeypatch, error):
    class Broken:
        def __iter__(self):
            yield "hi\n"
            raise error

    monkeypatch.setattr(cli.sys, "stdin", Broken())

    async def read_all():
        lines = cli._stdin_lines()
        return [await asyncio.wait_for(lines.get(), 5) for _ in range(2)]

    assert asyncio.run(read_all()) == ["hi\n", None]


# --- sending and receiving files in the chat ----------------------------------------

class FileClient(FakeClient):
    """Also takes files: records every part, and reports progress like the real client."""

    def __init__(self, fail=None):
        super().__init__()
        self.files = []
        self.file_failure = fail

    async def send_file(self, conversation, parts, progress=None):
        for part in parts:
            if self.file_failure:
                raise ClientError(self.file_failure)
            self.files.append((conversation.recipients(), conversation.group, part))
            if progress:
                progress(part)
            await asyncio.sleep(0)


@pytest.fixture
def file_shell(shell):
    sh, out = shell
    sh.client = FileClient()
    return sh, out


def sending(sh, *lines):
    """Type ``lines``, then wait for the files they send (in the background) to be sent."""
    async def scenario():
        for line in lines:
            await sh.handle_line(line)
        await asyncio.wait_for(asyncio.gather(*sh.transfers), 5)

    asyncio.run(scenario())


def sent_files(sh):
    """{(recipients, group, name): content} of what the client was given."""
    files = {}
    for recipients, group, part in sh.client.files:
        key = (tuple(recipients), group, part.name)
        files[key] = files.get(key, b"") + part.data
    return files


def test_send_sends_a_file_to_the_current_chat(file_shell, tmp_path):
    sh, out = file_shell
    data = os.urandom(3 * CHUNK_SIZE + 1)
    (tmp_path / "photo.jpg").write_bytes(data)
    sending(sh, "/to bob", f"/send {tmp_path / 'photo.jpg'}")
    assert sent_files(sh) == {(("bob",), None, "photo.jpg"): data}
    assert [str(line) for line in out[-5:]] == [
        "* sending photo.jpg (60.0 KB) to bob; you can go on chatting",
        "* sending photo.jpg to bob: 25%",
        "* sending photo.jpg to bob: 50%",
        "* sending photo.jpg to bob: 75%",
        "* sent photo.jpg to bob",
    ]


@pytest.mark.parametrize("line, to", [
    ("/send bob {path}", (("bob",), None)),
    ("/send friends {path}", (("bob", "carol"), "friends")),
])
def test_send_to_a_named_contact_or_group(file_shell, tmp_path, line, to):
    sh, _ = file_shell
    (tmp_path / "notes.txt").write_bytes(b"notes")
    sending(sh, "/to carol", line.format(path=tmp_path / "notes.txt"))
    assert sent_files(sh) == {(*to, "notes.txt"): b"notes"}


@pytest.mark.parametrize("typed", [
    "{dir}/my notes.txt",  # spaces
    "'{dir}/my notes.txt'",  # quoted, as some terminals paste a dropped file
    '"{dir}/my notes.txt"',
    "{dir}/my\\ notes.txt",  # escaped
    "~/my notes.txt",
])
def test_send_takes_paths_as_typed_or_dropped_into_the_terminal(file_shell, tmp_path, monkeypatch, typed):
    sh, _ = file_shell
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # Windows' home
    (tmp_path / "my notes.txt").write_bytes(b"notes")
    sending(sh, "/to bob", "/send " + typed.format(dir=tmp_path))
    assert sent_files(sh) == {(("bob",), None, "my notes.txt"): b"notes"}


@pytest.mark.parametrize("lines, message", [
    (["/send"], "usage: /send"),
    (["/send {path}"], "choose who to send it to"),
    (["/to bob", "/send {dir}/missing.txt"], "not sent: cannot read"),
    (["/to bob", "/send {dir}"], "is not a file"),
    (["/to bob", "/send {dir}/big.bin"], "not sent: big.bin is 1.0 KB; you can send files up to 1023 bytes"),
])
def test_send_says_what_is_wrong(file_shell, tmp_path, lines, message):
    sh, out = file_shell
    sh.max_file_size = 1023
    (tmp_path / "big.bin").write_bytes(b"x" * 1024)
    sending(sh, *(line.format(dir=tmp_path, path=tmp_path / "big.bin") for line in lines))
    assert sh.client.files == [] and message in out[-1]


def test_a_failed_transfer_is_reported(file_shell, tmp_path):
    sh, out = file_shell
    sh.client = FileClient(fail="bob cannot be reached any more")
    (tmp_path / "a.txt").write_bytes(b"a")
    sending(sh, "/to bob", f"/send {tmp_path / 'a.txt'}")
    assert out[-1] == "* stopped sending a.txt: bob cannot be reached any more"


def test_leaving_the_chat_stops_sending(file_shell, tmp_path):
    class Stuck(FileClient):
        async def send_file(self, conversation, parts, progress=None):
            self.files.append(next(iter(parts)))
            await asyncio.Event().wait()  # until cancelled

    sh, out = file_shell
    sh.client = Stuck()
    (tmp_path / "big.bin").write_bytes(b"x" * (3 * CHUNK_SIZE))

    async def scenario():
        await sh.handle_line("/to bob")
        await sh.handle_line(f"/send {tmp_path / 'big.bin'}")
        while not sh.client.files:
            await asyncio.sleep(0)
        await asyncio.wait_for(sh.close(), 5)
        assert not sh.transfers

    asyncio.run(asyncio.wait_for(scenario(), 5))
    assert out[-1] == "* stopped sending big.bin: the chat ended"


def test_help_mentions_sending_files(shell):
    sh, out = shell
    feed(sh, "/help")
    assert "/send" in out[-1]


def test_terminal_listener_shows_where_a_received_file_was_saved(tmp_path):
    lines = []
    listener = cli.TerminalListener(lines.append, clock=lambda: "12:00", groups=lambda: {"friends": ["bob"]})
    listener.on_file("bob", "photo.jpg", 1258291, tmp_path / "photo.jpg", None)
    listener.on_file("bob", "notes.txt", 5, tmp_path / "notes.txt", "friends")
    assert lines == [
        f"[12:00] bob sent photo.jpg (1.2 MB) → saved to {tmp_path / 'photo.jpg'}",
        f"[12:00] [friends] bob sent notes.txt (5 bytes) → saved to {tmp_path / 'notes.txt'}",
    ]
    assert lines[0].parts[1] == ("sender", "bob")


def test_a_received_file_s_group_label_is_confirmed_against_your_groups(tmp_path):
    # The sender picks the label, as for messages: a file "from the family"
    # sent by someone not in your family group is flagged.
    lines = []
    listener = cli.TerminalListener(lines.append, clock=lambda: "12:00", groups=lambda: {"family": ["bob"]})
    listener.on_file("carol", "invoice.pdf", 5, tmp_path / "invoice.pdf", "family")
    assert lines == [
        f"[12:00] [family (unconfirmed)] carol sent invoice.pdf (5 bytes) → saved to {tmp_path / 'invoice.pdf'}",
    ]
    assert lines[0].parts[1] == ("warning", "[family (unconfirmed)] ")


def test_received_files_go_to_a_folder_in_downloads_if_there_is_one(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # Windows' home
    assert cli.downloads_folder(tmp_path / ".chatty") == tmp_path / ".chatty" / "received"
    (tmp_path / "Downloads").mkdir()
    assert cli.downloads_folder(tmp_path / ".chatty") == tmp_path / "Downloads" / "chatty"


@pytest.mark.parametrize("argv, size", [(["chat"], 25), (["chat", "--max-file-size", "100"], 100)])
def test_the_largest_file_can_be_chosen(argv, size):
    assert cli.build_parser().parse_args(argv).max_file_size == size


@pytest.mark.parametrize("value", ["0", "-1", "big"])
def test_the_largest_file_must_be_a_positive_number_of_mb(value, capsys):
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["chat", "--max-file-size", value])
    assert "--max-file-size" in capsys.readouterr().err


# --- straight into the chat, at a terminal ----------------------------------------------

@pytest.fixture
def at_a_terminal(monkeypatch):
    monkeypatch.setattr(cli, "interactive", lambda: True)


@pytest.fixture
def chats(monkeypatch):
    """Record the chats started (with the identity they were given), instead of connecting."""
    started = []

    def chat(args, store, identity=None):
        started.append((args.host, store.username, identity))

    monkeypatch.setattr(cli, "cmd_chat", chat)
    return started


def test_setup_at_a_terminal_opens_the_chat_without_asking_the_passphrase_again(
        home, monkeypatch, capsys, at_a_terminal, chats):
    _, code = friend_invite(relay=RELAY)
    asked = answers(monkeypatch, "alice", code, "yes", "")  # Enter: open the chat
    passphrases = []
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": passphrases.append(prompt) or PW)
    assert chatty(home, "setup") == 0
    assert "Open the chat now?" in asked[-1] and len(passphrases) == 2  # chosen and repeated, no more
    [(host, user, identity)] = chats
    assert (host, user) == (None, "alice") and identity.public == opened(home).public_key
    assert "must add your invite code" in capsys.readouterr().out


def test_setup_at_a_terminal_can_stop_before_the_chat(home, monkeypatch, capsys, at_a_terminal, chats):
    _, code = friend_invite(relay=RELAY)
    answers(monkeypatch, "alice", code, "yes", "n")
    assert chatty(home, "setup") == 0
    assert chats == [] and "chatty" in capsys.readouterr().out.splitlines()[-1]


def test_setup_without_a_relay_does_not_offer_the_chat(home, monkeypatch, at_a_terminal, chats):
    asked = answers(monkeypatch, "alice", "", "n")
    assert chatty(home, "setup") == 0
    assert chats == [] and not any("Open the chat" in prompt for prompt in asked)


def test_setup_hosting_says_the_chat_runs_the_relay(home, monkeypatch, capsys, found):
    answers(monkeypatch, "alice", "", "yes")
    assert chatty(home, "setup") == 0
    out = capsys.readouterr().out
    assert "runs your relay itself while it is open" in out and "chatty serve" in out


def test_chat_without_a_relay_at_a_terminal_offers_to_get_one(alice_home, monkeypatch, dialed, at_a_terminal):
    _, code = friend_invite(relay=RELAY)
    answers(monkeypatch, code, "yes", "n")  # add bob; not trying again after the test stops it
    assert chatty(alice_home) == 1  # the test stops it at connect: on the relay just learned
    assert opened(alice_home).contact("bob") and dialed == [("relay.example.org", 7878, None, RELAY.fingerprint)]


def test_a_failed_login_at_a_terminal_can_be_tried_again(alice_home, monkeypatch, capsys, at_a_terminal):
    opened(alice_home).set_relay(RELAY)
    tries = []

    async def connect(self, host, port, *, ssl=None, pin=None, timeout=10.0):
        tries.append(host)
        raise LoginError("server refused login: not a member of this relay: ask the relay's host to add you")

    monkeypatch.setattr(cli.ChattyClient, "connect", connect)
    asked = answers(monkeypatch, "", "", "n")  # try again, again, then stop
    assert chatty(alice_home) == 1
    assert len(tries) == 3 and all("Try again?" in prompt for prompt in asked)
    err = capsys.readouterr().err
    assert "Send them your invite code" in err and "not connected" in err
    codes = {line for line in err.splitlines() if line.startswith("chatty1.")}  # to send to the host
    assert [Invite.decode(code) for code in codes] == [Invite("alice", opened(alice_home).public_key, RELAY)]


def test_a_failed_login_in_a_script_is_not_retried(alice_home, dialed, capsys):
    opened(alice_home).set_relay(RELAY)
    assert chatty(alice_home) == 1 and len(dialed) == 1


def relay_record(message, level=logging.INFO):
    return logging.LogRecord("chatty.server", level, __file__, 1, message, None, None)


def test_the_relay_in_the_chat_tells_you_who_it_turned_away_without_flooding_you():
    shown, now = [], [0.0]
    notices = cli._RelayNotices(shown.append, clock=lambda: now[0])
    notices.emit(relay_record("dave is online"))  # comings and goings: not shown
    for _ in range(50):
        notices.emit(relay_record("login refused: dave is not a member of this relay"))
    assert shown == ["* your relay turned away dave: not one of your contacts. "
                     "To let them in: /add <their invite code>"]
    for number in range(50):  # a different stranger each time
        notices.emit(relay_record(f"login refused: x{number} is not a member of this relay"))
    assert len(shown) == cli._RelayNotices.MOST_PER_MINUTE
    now[0] = 61
    notices.emit(relay_record("login refused: dave is not a member of this relay"))
    notices.emit(relay_record("admitting nobody: your contact list cannot be trusted", logging.ERROR))
    assert "dave" in shown[-2] and shown[-1].startswith("* WARNING: your relay: admitting nobody")
