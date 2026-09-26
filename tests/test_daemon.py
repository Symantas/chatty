"""chatty-relay: this computer as the always-on relay."""

import asyncio
import json
import plistlib
import socket
import subprocess
from pathlib import Path

import pytest

from chatty import cli, daemon, hosting, keystore, tls
from chatty.client import ChattyClient, ClientListener, LoginError
from chatty.crypto import Identity
from chatty.keystore import KeyStore, KeyStoreError, Relay, UntilReadableAnchor

PW = b"correct horse battery"


class Silent(ClientListener):
    def on_message(self, sender, text, group):
        pass

    def on_notice(self, text):
        pass


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


@pytest.fixture
def alice(home):
    store = KeyStore(home)
    store.create("alice", PW)
    return store


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def local_only(port):
    """What looking for this computer's address finds, in a test: itself."""
    return hosting.Address(public="127.0.0.1", local=None)


# --- reading the contact list without the passphrase --------------------------------------

def test_the_contact_list_is_read_with_the_public_key_alone(alice, home):
    bob = Identity.generate().public
    alice.add_contact("bob", bob)
    store = KeyStore(home)
    store.open_public(alice.public_key)
    assert store.contacts() == {"bob": bob} and store.username == "alice"
    with pytest.raises(KeyStoreError, match="unlock"):  # nothing to sign changes with
        store.add_contact("carol", Identity.generate().public)


def test_another_public_key_does_not_open_the_store(alice, home):
    with pytest.raises(KeyStoreError, match="not signed by your identity"):
        KeyStore(home).open_public(Identity.generate().public)


def test_a_changed_contact_list_is_refused(alice, home):
    path = home / "store.json"
    data = json.loads(path.read_text())
    data["contacts"]["mallory"] = Identity.generate().public.hex()
    path.write_text(json.dumps(data))
    with pytest.raises(KeyStoreError, match="modified outside Chatty"):
        KeyStore(home).open_public(alice.public_key)


class LockedAnchor(keystore.RollbackAnchor):
    """The OS keyring before you log in: cannot be read, until ``unlock``."""

    def __init__(self, inner):
        self.inner, self.locked = inner, True

    def load(self):
        if self.locked:
            raise KeyStoreError("the keyring is locked")
        return self.inner.load()

    def store(self, version, digest):
        if self.locked:
            raise KeyStoreError("the keyring is locked")
        self.inner.store(version, digest)


def test_the_rollback_check_waits_for_the_keyring_and_is_made_once_it_opens(alice, home, anchors):
    public_key = alice.public_key
    alice.add_contact("bob", Identity.generate().public)
    old = (home / "store.json").read_bytes()
    alice.remove_contact("bob")
    (home / "store.json").write_bytes(old)  # bob put back by restoring an older copy
    locked, skipped = LockedAnchor(anchors[home.resolve()]), []
    store = KeyStore(home, anchor=UntilReadableAnchor(locked, skipped.append))
    store.open_public(public_key)  # before login: only the signature can be checked
    assert "bob" in store.contacts() and skipped == ["the keyring is locked"]
    store.contacts()
    assert len(skipped) == 1  # said once
    locked.locked = False  # you logged in
    with pytest.raises(KeyStoreError, match="rolled back"):
        store.contacts()


# --- the settings install records ----------------------------------------------------------

def test_the_service_settings_are_kept_privately(alice, home, private):
    daemon.save_config(home, "alice", alice.public_key)
    assert daemon.load_config(home) == ("alice", alice.public_key)
    assert private(home / "service", 0o700) and private(home / "service" / "service.json", 0o600)


def test_without_settings_the_relay_says_how_to_set_it_up(home):
    with pytest.raises(daemon.ServiceError, match="chatty-relay install"):
        daemon.load_config(home)
    (home / "service").mkdir(parents=True)
    (home / "service" / "service.json").write_text("{not json")
    with pytest.raises(daemon.ServiceError, match="install' again"):
        daemon.load_config(home)


# --- starting at boot ------------------------------------------------------------------------

def test_the_systemd_service_runs_the_relay_and_restarts_it(tmp_path):
    home = tmp_path / "50% of ąčę"
    unit = daemon.systemd_unit(home)
    assert "Restart=always" in unit and "WantedBy=default.target" in unit
    assert '"chatty.daemon" "--home"' in unit and '50%% of ąčę' in unit and '"run"' in unit


def test_the_launchd_daemon_runs_as_you_at_boot_and_stays_alive(tmp_path):
    home = tmp_path / "a & <b>"
    plist = plistlib.loads(daemon.launchd_plist(home, "alice").encode())
    assert plist["Label"] == daemon.LABEL and plist["UserName"] == "alice"
    assert plist["RunAtLoad"] is True and plist["KeepAlive"] is True
    assert plist["ProgramArguments"] == daemon.run_command(home)


def test_the_windows_task_starts_at_boot_as_you_and_opens_the_firewall(tmp_path):
    home = tmp_path / "O'Brien ąčę"
    script = daemon.windows_install_script(home, "PC\\alice", 7878)
    assert "-AtStartup" in script and "-LogonType S4U" in script and "-UserId 'PC\\alice'" in script
    assert "-RestartCount 999" in script and "-AllowStartIfOnBatteries" in script
    assert "New-NetFirewallRule" in script and "-LocalPort 7878" in script
    assert "O''Brien ąčę" in script  # quoted for PowerShell


class Recorder:
    def __init__(self, fail=None):
        self.commands, self.fail = [], fail

    def __call__(self, command, **kwargs):
        self.commands.append(command)
        failed = self.fail and self.fail in " ".join(command)
        return subprocess.CompletedProcess(command, 1 if failed else 0, "", "refused" if failed else "")


def test_on_linux_a_user_service_is_enabled_and_started_at_boot(home, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    run = Recorder()
    said = daemon.register(home, 7878, platform="linux", run=run, user="alice")
    unit = tmp_path / ".config" / "systemd" / "user" / "chatty-relay.service"
    assert unit.read_text() == daemon.systemd_unit(home)
    assert run.commands == [["systemctl", "--user", "daemon-reload"],
                            ["systemctl", "--user", "enable", "--now", "chatty-relay.service"],
                            ["loginctl", "enable-linger", "alice"]]
    assert "starts the relay when the computer starts" in said
    daemon.unregister(platform="linux", run=run)
    assert not unit.exists() and ["systemctl", "--user", "disable", "--now", "chatty-relay.service"] in run.commands


def test_a_refusal_says_what_failed(home, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(daemon.ServiceError, match="enable-linger.*refused"):
        daemon.register(home, 7878, platform="linux", run=Recorder(fail="enable-linger"), user="alice")


def test_on_macos_a_launch_daemon_is_installed_with_administrator_rights(home, capsys):
    run = Recorder()
    daemon.register(home, 7878, platform="darwin", run=run, user="alice")
    target = f"/Library/LaunchDaemons/{daemon.LABEL}.plist"
    install = next(c for c in run.commands if c[:2] == ["sudo", "install"])
    assert install[-1] == target and install[2:8] == ["-m", "644", "-o", "root", "-g", "wheel"]
    assert ["sudo", "launchctl", "bootstrap", "system", target] in run.commands
    assert "password" in capsys.readouterr().out
    daemon.unregister(platform="darwin", run=run)
    assert ["sudo", "rm", "-f", target] in run.commands


def test_on_windows_the_task_is_registered_with_administrator_rights(home, monkeypatch):
    monkeypatch.setenv("USERDOMAIN", "PC")
    run = Recorder()
    daemon.register(home, 7878, platform="win32", run=run, user="alice")
    (command,) = run.commands
    assert command[:3] == ["powershell", "-NoProfile", "-Command"] and "-Verb RunAs" in command[3]
    with pytest.raises(daemon.ServiceError, match="administrator rights refused"):
        daemon.register(home, 7878, platform="win32", run=Recorder(fail="powershell"), user="alice")


# --- keeping the computer awake ---------------------------------------------------------

class Child:
    def __init__(self, command, ends_at_once=False, **kwargs):
        self.command, self.kwargs, self.ends_at_once, self.terminated = command, kwargs, ends_at_once, False

    def wait(self, timeout=None):
        if not self.ends_at_once and not self.terminated:
            raise subprocess.TimeoutExpired(self.command, timeout)
        return 0

    def terminate(self):
        self.terminated = True


def test_macos_is_kept_awake_while_the_relay_runs():
    children = []
    with daemon.KeepAwake("darwin", popen=lambda c, **kw: children.append(Child(c, **kw)) or children[-1]) as awake:
        assert awake.how == "caffeinate"
        assert children[0].command[:4] == ["caffeinate", "-s", "-i", "-w"]
    assert children[0].terminated


def test_linux_is_kept_awake_with_systemd_inhibit(monkeypatch):
    monkeypatch.setattr(daemon.shutil, "which", lambda name: "/usr/bin/" + name)
    children = []
    with daemon.KeepAwake("linux", popen=lambda c, **kw: children.append(Child(c, **kw)) or children[-1]) as awake:
        assert awake.how == "systemd-inhibit"
        assert "--what=sleep:idle" in children[0].command and "--mode=block" in children[0].command
        assert children[0].kwargs["stderr"] is subprocess.DEVNULL
    assert children[0].terminated


def test_a_refused_inhibitor_is_reported_not_trusted(monkeypatch, caplog):
    monkeypatch.setattr(daemon.shutil, "which", lambda name: "/usr/bin/" + name)
    with daemon.KeepAwake("linux", popen=lambda c, **kw: Child(c, ends_at_once=True)) as awake:
        assert awake.how is None
    assert "cannot keep the computer awake" in caplog.text


def test_without_a_way_to_stay_awake_it_says_so(monkeypatch, caplog):
    monkeypatch.setattr(daemon.shutil, "which", lambda name: None)
    with daemon.KeepAwake("linux", popen=lambda *a, **kw: pytest.fail("started something")) as awake:
        assert awake.how is None
    assert "friends cannot chat" in caplog.text


# --- running for good -------------------------------------------------------------------

def test_a_failing_relay_is_started_again_waiting_longer_each_time():
    calls, sleeps = [], []

    def serve_once():
        calls.append(1)
        if len(calls) == 4:
            raise KeyboardInterrupt  # stopped by hand
        raise OSError("port taken")

    with pytest.raises(KeyboardInterrupt):
        daemon.supervise(serve_once, sleep=sleeps.append, clock=lambda: 0.0, first=5, most=12)
    assert sleeps == [5, 10, 12]


def test_a_relay_that_stops_by_itself_starts_again_at_once():
    sleeps = []
    daemon.supervise(lambda: None, sleep=sleeps.append, rounds=3)
    assert sleeps == []


def set_up_relay(alice, home, port):
    """alice's relay on this computer, on ``port``, and the settings install records."""
    cli.host_relay(alice, port, find=local_only)
    daemon.save_config(home, "alice", alice.public_key)
    return alice.relay()


def test_the_relay_runs_without_the_passphrase_and_admits_only_contacts(alice, home, capsys):
    bob = Identity.generate()
    alice.add_contact("bob", bob.public)
    relay = set_up_relay(alice, home, free_port())
    assert relay.fingerprint == tls.certificate_fingerprint(home / "relay" / "relay.crt")

    async def logs_in(name, identity):
        client = ChattyClient(name, identity, {}, Silent())
        try:
            await client.connect("127.0.0.1", relay.port, pin=relay.fingerprint, timeout=3)
        except LoginError:
            return False
        await client.close()
        return True

    async def scenario():
        running = asyncio.create_task(daemon.serve_until_moved(home, find=local_only, check_every=60))
        try:
            for _ in range(200):
                if daemon.listening(relay.port):
                    break
                await asyncio.sleep(0.02)
            assert await logs_in("bob", bob)
            assert not await logs_in("mallory", Identity.generate())
        finally:
            running.cancel()
            await asyncio.gather(running, return_exceptions=True)

    asyncio.run(asyncio.wait_for(scenario(), 10))


def test_the_relay_starts_again_under_a_new_public_address(alice, home):
    set_up_relay(alice, home, free_port())
    addresses = iter([local_only(0), hosting.Address(public="84.15.1.2", local="192.168.1.20")])

    async def scenario():
        await daemon.serve_until_moved(home, find=lambda port: next(addresses), check_every=0.05)

    asyncio.run(asyncio.wait_for(scenario(), 10))  # returns: the supervisor starts it under the new one


def test_without_a_relay_set_up_running_says_so(alice, home):
    daemon.save_config(home, "alice", alice.public_key)
    with pytest.raises(daemon.ServiceError, match="install' again"):
        asyncio.run(daemon.serve_until_moved(home, find=local_only))


# --- the commands -----------------------------------------------------------------------

def test_install_sets_up_the_relay_and_starts_it_at_boot(alice, home, monkeypatch, capsys):
    registered = []
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PW.decode())
    monkeypatch.setattr(cli.hosting, "find_address", local_only)
    monkeypatch.setattr(daemon, "register", lambda home, port: registered.append(port) or "started at boot")
    assert daemon.main(["--home", str(home), "install", "--yes", "--port", "8000"]) == 0
    assert registered == [8000] and daemon.load_config(home) == ("alice", alice.public_key)
    out = capsys.readouterr().out
    assert "started at boot" in out and "chatty1." in out
    assert KeyStore(home).exists() and alice.relay() == Relay("127.0.0.1", 8000, alice.relay().fingerprint)


def test_a_failed_install_leaves_nothing_set_up(alice, home, monkeypatch, capsys):
    def refuse(home, port):
        raise daemon.ServiceError("administrator rights refused")

    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PW.decode())
    monkeypatch.setattr(cli.hosting, "find_address", local_only)
    monkeypatch.setattr(daemon, "register", refuse)
    assert daemon.main(["--home", str(home), "install", "--yes"]) == 1
    assert "administrator rights refused" in capsys.readouterr().err
    assert not (home / "service" / "service.json").exists()


def test_install_asks_first(alice, home, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    monkeypatch.setattr(daemon, "register", lambda *a: pytest.fail("installed without asking"))
    assert daemon.main(["--home", str(home), "install"]) == 1
    assert "keeps the computer from going" in capsys.readouterr().out


def test_install_needs_chatty_set_up_first(home, capsys):
    assert daemon.main(["--home", str(home), "install", "--yes"]) == 1
    assert "chatty setup" in capsys.readouterr().err


def test_status_says_whether_the_relay_runs(alice, home, capsys):
    relay = set_up_relay(alice, home, free_port())
    assert daemon.main(["--home", str(home), "status"]) == 0
    out = capsys.readouterr().out
    assert "set up as the relay: yes" in out and "running: no" in out and relay.host in out
    assert daemon.main(["--home", str(home / "elsewhere"), "status"]) == 0
    assert "set up as the relay: no" in capsys.readouterr().out


def test_uninstall_stops_starting_at_boot_and_keeps_your_identity(alice, home, monkeypatch, capsys):
    set_up_relay(alice, home, free_port())
    undone = []
    monkeypatch.setattr(daemon, "unregister", lambda: undone.append(True))
    assert daemon.main(["--home", str(home), "uninstall"]) == 0
    assert undone and not (home / "service" / "service.json").exists() and KeyStore(home).exists()


def test_run_without_install_says_what_to_do(home, capsys, monkeypatch):
    monkeypatch.setattr(daemon, "setup_logging", lambda home: None)
    assert daemon.main(["--home", str(home), "run"]) == 1
    assert "chatty-relay install" in capsys.readouterr().err
