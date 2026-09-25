import asyncio
import json

import pytest

from chatty import cli, keystore
from chatty.chats import DirectChat, GroupChat
from chatty.client import ClientError, LoginError
from chatty.crypto import Identity, PublicIdentity
from chatty.invite import Invite
from chatty.keystore import KeyStore, Relay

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


def test_init_hardens_the_process_before_asking_for_a_passphrase(home, hardening, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": hardening.append("passphrase") or PW)
    assert chatty(home, "init", "alice") == 0
    assert hardening[:2] == ["harden", "passphrase"]


def test_whoami_without_identity(home, capsys):
    assert chatty(home, "whoami") == 1
    assert "chatty init" in capsys.readouterr().err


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


def test_no_command_shows_help(home, capsys):
    assert chatty(home) == 2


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
    for argv in (["serve"], ["serve", "--name", "not a hostname"]):
        with pytest.raises(SystemExit):
            parser.parse_args(argv)
    assert parser.parse_args(["serve", "--name", "Relay.Example.org"]).name == "relay.example.org"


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
    assert dialed[0][2] is None and dialed[1][2].verify_mode == cli.ssl.CERT_REQUIRED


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
