import json
import shutil
import stat
import subprocess
import sys
import threading
import time

import pytest

from chatty import keystore
from chatty.crypto import Identity, PublicIdentity
from chatty.keystore import KeyStore, KeyStoreError, Relay, default_anchor  # the real one, not conftest's

PW = b"correct horse battery"


@pytest.fixture
def store(tmp_path):
    ks = KeyStore(tmp_path / "home")
    ks.create("alice", PW)
    return ks


def opened(home):
    """A fresh KeyStore for ``home``, unlocked with the right passphrase."""
    ks = KeyStore(home)
    ks.unlock(PW)
    return ks


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


class TestIdentityStorage:
    def test_create_and_unlock(self, tmp_path):
        ks = KeyStore(tmp_path / "home")
        assert not ks.exists()
        identity = ks.create("alice", PW)
        assert ks.exists()
        reopened = KeyStore(tmp_path / "home")
        assert reopened.unlock(PW).public == identity.public
        assert reopened.username == "alice"

    def test_wrong_passphrase(self, store):
        with pytest.raises(KeyStoreError):
            store.unlock(b"wrong")

    def test_cannot_create_twice(self, store):
        with pytest.raises(KeyStoreError):
            store.create("alice", PW)

    def test_empty_passphrase_rejected(self, tmp_path):
        with pytest.raises(KeyStoreError):
            KeyStore(tmp_path / "home").create("alice", b"")

    @pytest.mark.parametrize("name", ["Alice", "", "a b", "../x", "a" * 33])
    def test_invalid_username_rejected(self, tmp_path, name):
        with pytest.raises(KeyStoreError):
            KeyStore(tmp_path / "home").create(name, PW)

    def test_private_permissions(self, store, private):
        assert private(store.home, 0o700)
        for f in store.home.iterdir():
            assert private(f, 0o600), f

    def test_the_private_check_sees_a_file_others_may_read(self, tmp_path, private):
        # What test_private_permissions relies on: private() is not simply true.
        path = tmp_path / "file"
        path.write_bytes(b"x")
        path.chmod(0o600)
        assert private(path, 0o600)
        if sys.platform == "win32":  # let Everyone (S-1-1-0) read it
            subprocess.run(["icacls", str(path), "/grant", "*S-1-1-0:(R)"], capture_output=True, check=True)
        else:
            path.chmod(0o644)
        assert not private(path, 0o600)

    def test_private_key_not_stored_in_plaintext(self, store):
        identity = store.unlock(PW)
        blob = (store.home / "identity.key").read_bytes()
        assert json.loads(blob)["kdf"] == "scrypt"
        assert identity.public.raw not in blob and identity.public.hex().encode() not in blob

    def test_str_passphrase_rejected_cleanly(self, tmp_path):
        with pytest.raises(KeyStoreError):
            KeyStore(tmp_path / "home").create("alice", "not-bytes")

    def test_missing_store(self, tmp_path):
        ks = KeyStore(tmp_path / "nothing")
        with pytest.raises(KeyStoreError):
            ks.unlock(PW)
        with pytest.raises(KeyStoreError):
            ks.username

    def test_a_home_deleted_while_unlocked_is_a_keystore_error(self, store):
        # A running chat only expects KeyStoreError (it then counts the list as empty).
        store.unlock(PW)
        shutil.rmtree(store.home)
        with pytest.raises(KeyStoreError, match="missing"):
            store.contacts()

    def test_unreadable_store_is_a_keystore_error(self, store):
        # One error type for "cannot trust the store", whatever the cause.
        path = store.home / "store.json"
        path.unlink()
        path.mkdir()  # reading it raises IsADirectoryError
        with pytest.raises(KeyStoreError, match="cannot read store.json"):
            store.contacts()


class TestContacts:
    def test_add_and_get_contact(self, store):
        bob = Identity.generate().public
        store.add_contact("bob", bob)
        assert opened(store.home).contact("bob") == bob
        assert store.contacts() == {"bob": bob}

    def test_unknown_contact_is_none(self, store):
        assert store.contact("nobody") is None

    def test_key_change_is_refused(self, store):
        store.add_contact("bob", Identity.generate().public)
        with pytest.raises(KeyStoreError):
            store.add_contact("bob", Identity.generate().public)

    def test_re_adding_same_key_is_harmless(self, store):
        bob = Identity.generate().public
        store.add_contact("bob", bob)
        store.add_contact("bob", bob)
        assert store.contact("bob") == bob

    def test_same_key_under_two_names_is_refused(self, store):
        bob = Identity.generate().public
        store.add_contact("bob", bob)
        with pytest.raises(KeyStoreError):
            store.add_contact("robert", bob)

    def test_cannot_add_yourself(self, store):
        with pytest.raises(KeyStoreError):
            store.add_contact("alice", Identity.generate().public)
        with pytest.raises(KeyStoreError):
            store.add_contact("me", store.unlock(PW).public)

    def test_remove_contact_allows_new_key(self, store):
        store.add_contact("bob", Identity.generate().public)
        store.remove_contact("bob")
        assert store.contact("bob") is None
        new = Identity.generate().public
        store.add_contact("bob", new)
        assert store.contact("bob") == new

    def test_remove_unknown_contact(self, store):
        with pytest.raises(KeyStoreError):
            store.remove_contact("nobody")

    def test_removing_contact_removes_them_from_groups(self, store):
        store.add_contact("bob", Identity.generate().public)
        store.add_contact("carol", Identity.generate().public)
        store.create_group("friends", ["bob", "carol"])
        store.remove_contact("bob")
        assert store.group("friends") == ["carol"]

    def test_changes_require_unlock(self, store):
        reopened = KeyStore(store.home)
        with pytest.raises(KeyStoreError, match="passphrase"):
            reopened.add_contact("bob", Identity.generate().public)
        reopened.unlock(PW)
        reopened.add_contact("bob", Identity.generate().public)

    def test_corrupt_json_is_rejected(self, store):
        (store.home / "store.json").write_text("{not json")
        with pytest.raises(KeyStoreError):
            store.contacts()


class TestTamperResistance:
    """An attacker who can write your files but does not know your passphrase."""

    @pytest.fixture
    def bob(self, store):
        key = Identity.generate().public
        store.add_contact("bob", key)
        return key

    def edit(self, store, change):
        path = store.home / "store.json"
        data = json.loads(path.read_text())
        change(data)
        path.write_text(json.dumps(data))

    def test_swapped_contact_key_is_detected(self, store, bob):
        self.edit(store, lambda d: d["contacts"].update(bob=Identity.generate().public.hex()))
        with pytest.raises(KeyStoreError, match="modified|not signed"):
            KeyStore(store.home).unlock(PW)

    @pytest.mark.parametrize("field, value", [
        ("username", "mallory"),
        ("groups", {"friends": ["bob"]}),
        ("signature", "00" * 64),
        ("signature", "not hex"),
    ])
    def test_any_edit_is_detected(self, store, bob, field, value):
        self.edit(store, lambda d: d.update({field: value}))
        with pytest.raises(KeyStoreError, match="modified|not signed|corrupt"):
            KeyStore(store.home).unlock(PW)

    def test_missing_signature_is_detected(self, store, bob):
        self.edit(store, lambda d: d.pop("signature"))
        with pytest.raises(KeyStoreError, match="modified|corrupt"):
            KeyStore(store.home).unlock(PW)

    def test_store_re_signed_by_attacker_is_rejected_at_unlock(self, store, bob):
        # The attacker replaces the whole file with one signed by their own key.
        mallory = KeyStore(store.home.parent / "mallory")
        mallory.create("alice", b"mallory's passphrase")
        mallory.add_contact("bob", Identity.generate().public)
        (store.home / "store.json").write_bytes((mallory.home / "store.json").read_bytes())
        victim = KeyStore(store.home)
        with pytest.raises(KeyStoreError, match="not signed by your identity"):
            victim.unlock(PW)
        with pytest.raises(KeyStoreError, match="unlock"):  # a failed unlock trusts nothing
            victim.contacts()

    def test_untampered_store_still_works(self, store, bob):
        assert opened(store.home).contact("bob") == bob

    @pytest.mark.parametrize("read", ["username", "public_key", "contacts", "groups"])
    def test_nothing_is_readable_before_unlock(self, store, read):
        # Before unlock the file can only be checked against the key inside it,
        # which an attacker who re-signs the whole file controls.
        with pytest.raises(KeyStoreError, match="unlock"):
            attr = getattr(KeyStore(store.home), read)
            attr() if callable(attr) else attr


class TestGroups:
    @pytest.fixture
    def friends(self, store):
        for name in ("bob", "carol"):
            store.add_contact(name, Identity.generate().public)
        return store

    def test_create_group(self, friends):
        friends.create_group("friends", ["bob", "carol"])
        assert opened(friends.home).group("friends") == ["bob", "carol"]
        assert friends.groups() == {"friends": ["bob", "carol"]}

    def test_members_must_be_contacts(self, friends):
        with pytest.raises(KeyStoreError):
            friends.create_group("friends", ["bob", "mallory"])

    def test_group_needs_members(self, friends):
        with pytest.raises(KeyStoreError):
            friends.create_group("empty", [])

    def test_duplicate_group_rejected(self, friends):
        friends.create_group("friends", ["bob"])
        with pytest.raises(KeyStoreError):
            friends.create_group("friends", ["carol"])

    def test_duplicate_members_collapsed(self, friends):
        friends.create_group("friends", ["bob", "bob", "carol"])
        assert friends.group("friends") == ["bob", "carol"]

    def test_add_member(self, friends):
        friends.create_group("friends", ["bob"])
        friends.add_group_member("friends", "carol")
        assert friends.group("friends") == ["bob", "carol"]

    def test_add_member_to_unknown_group(self, friends):
        with pytest.raises(KeyStoreError):
            friends.add_group_member("nope", "bob")

    def test_unknown_group_is_none(self, friends):
        assert friends.group("nope") is None


class TestPublicKeyText:
    def test_hex_roundtrip(self):
        pub = Identity.generate().public
        assert PublicIdentity.from_hex(pub.hex()) == pub

    @pytest.mark.parametrize("text", ["", "zz" * 32, "ab" * 31, "ab" * 33])
    def test_bad_hex(self, text):
        from chatty.crypto import CryptoError

        with pytest.raises(CryptoError):
            PublicIdentity.from_hex(text)


def version_of(home):
    return json.loads((home / "store.json").read_text())["version"]


class TestRollbackProtection:
    """An attacker who can write your files puts back an older, validly signed
    store.json, e.g. to bring back a contact you removed. The anchor
    (normally the OS keyring) remembers the newest version and its hash."""

    @pytest.fixture
    def history(self, store):
        """Snapshots of store.json: [with bob, bob removed]."""
        store.add_contact("bob", Identity.generate().public)
        with_bob = (store.home / "store.json").read_bytes()
        store.remove_contact("bob")
        return [with_bob, (store.home / "store.json").read_bytes()]

    def test_every_save_increments_the_version(self, store):
        first = version_of(store.home)
        store.add_contact("bob", Identity.generate().public)
        store.create_group("friends", ["bob"])
        assert version_of(store.home) == first + 2

    def test_restoring_an_older_signed_store_is_refused(self, store, history):
        (store.home / "store.json").write_bytes(history[0])
        with pytest.raises(KeyStoreError, match="rolled back"):
            KeyStore(store.home).unlock(PW)
        with pytest.raises(KeyStoreError, match="rolled back"):  # also in a running chat
            store.contacts()

    def test_same_version_with_different_content_is_refused(self, store, tmp_path):
        # A second copy of the home (a sync conflict, a backup) diverges from
        # the same version: both files are validly signed by you.
        fork = tmp_path / "fork"
        fork.mkdir(mode=0o700)
        for name in ("identity.key", "store.json"):
            (fork / name).write_bytes((store.home / name).read_bytes())
        forked = KeyStore(fork)
        forked.unlock(PW)
        forked.add_contact("mallory", Identity.generate().public)
        store.add_contact("bob", Identity.generate().public)
        assert version_of(fork) == version_of(store.home)

        (store.home / "store.json").write_bytes((fork / "store.json").read_bytes())
        with pytest.raises(KeyStoreError, match="different copy"):
            KeyStore(store.home).unlock(PW)

    def test_normal_saves_keep_working_across_reopen(self, store):
        for name in ("bob", "carol", "dave"):
            opened(store.home).add_contact(name, Identity.generate().public)
        reopened = opened(store.home)
        reopened.create_group("friends", ["bob", "carol"])
        reopened.remove_contact("dave")
        assert set(opened(store.home).contacts()) == {"bob", "carol"}

    def test_a_newer_store_than_anchored_is_accepted_and_anchored(self, store, anchors):
        # E.g. Chatty was interrupted after writing store.json, before the anchor.
        unanchored = KeyStore(store.home, anchor=keystore.NullAnchor())
        unanchored.unlock(PW)
        unanchored.add_contact("bob", Identity.generate().public)
        older = (store.home / "store.json").read_bytes()
        unanchored.add_contact("carol", Identity.generate().public)

        assert set(opened(store.home).contacts()) == {"bob", "carol"}
        assert anchors[store.home.resolve()].load()[0] == version_of(store.home)
        (store.home / "store.json").write_bytes(older)
        with pytest.raises(KeyStoreError, match="rolled back"):
            KeyStore(store.home).unlock(PW)

    def test_reanchor_accepts_a_deliberately_restored_backup(self, store, history):
        (store.home / "store.json").write_bytes(history[0])
        with pytest.raises(KeyStoreError, match="rolled back"):
            KeyStore(store.home).unlock(PW)
        KeyStore(store.home).reanchor(PW)
        restored = opened(store.home)
        assert set(restored.contacts()) == {"bob"}
        restored.add_contact("carol", Identity.generate().public)  # and saving works again
        assert set(opened(store.home).contacts()) == {"bob", "carol"}

    def test_reanchor_needs_the_passphrase(self, store, history):
        (store.home / "store.json").write_bytes(history[0])
        with pytest.raises(KeyStoreError):
            KeyStore(store.home).reanchor(b"wrong passphrase")
        with pytest.raises(KeyStoreError, match="rolled back"):
            KeyStore(store.home).unlock(PW)

    def test_reanchor_still_refuses_a_tampered_store(self, store, history):
        data = json.loads(history[0])
        data["contacts"]["bob"] = Identity.generate().public.hex()
        (store.home / "store.json").write_text(json.dumps(data))
        reanchoring = KeyStore(store.home)
        with pytest.raises(KeyStoreError, match="modified"):
            reanchoring.reanchor(PW)
        with pytest.raises(KeyStoreError, match="unlock"):  # nothing is trusted afterwards
            reanchoring.contacts()

    def test_store_from_before_versions_is_accepted_as_version_0(self, store, anchors):
        # store.json written by an older Chatty: no "version" field, nothing anchored.
        identity = store.unlock(PW)
        data = json.loads((store.home / "store.json").read_text())
        del data["version"], data["signature"]
        signature = identity.sign(keystore._signed_bytes(data))
        (store.home / "store.json").write_text(json.dumps({**data, "signature": signature.hex()}))
        anchors.clear()
        upgraded = opened(store.home)
        upgraded.add_contact("bob", Identity.generate().public)
        assert version_of(store.home) == 1
        assert opened(store.home).contact("bob") is not None

    @pytest.mark.parametrize("version", [-1, True, "3", 1.5])
    def test_a_signed_store_with_an_invalid_version_is_corrupt(self, store, version):
        identity = store.unlock(PW)
        data = json.loads((store.home / "store.json").read_text())
        del data["signature"]
        data["version"] = version
        signature = identity.sign(keystore._signed_bytes(data))
        (store.home / "store.json").write_text(json.dumps({**data, "signature": signature.hex()}))
        with pytest.raises(KeyStoreError, match="corrupt"):
            KeyStore(store.home, anchor=keystore.NullAnchor()).unlock(PW)

    def test_without_an_anchor_there_is_no_protection_and_it_says_so(self, store, history):
        unprotected = KeyStore(store.home, anchor=keystore.NullAnchor())
        assert not unprotected.rollback_protected
        assert opened(store.home).rollback_protected
        (store.home / "store.json").write_bytes(history[0])
        unprotected.unlock(PW)  # accepted: nothing remembers the newer version
        assert set(unprotected.contacts()) == {"bob"}


class FakeKeyring:
    """Mimics a keyring backend: ``get_password`` / ``set_password``."""

    def __init__(self, priority=5):
        self.priority = priority
        self.passwords = {}
        self.error = None

    def get_password(self, service, name):
        if self.error:
            raise self.error
        return self.passwords.get((service, name))

    def set_password(self, service, name, value):
        if self.error:
            raise self.error
        self.passwords[(service, name)] = value


class TestKeyringAnchor:
    def test_roundtrip_is_per_home_directory(self, tmp_path):
        backend = FakeKeyring()
        a, b = keystore.KeyringAnchor(tmp_path / "a", backend), keystore.KeyringAnchor(tmp_path / "b", backend)
        assert a.load() is None
        a.store(7, "ab" * 32)
        assert a.load() == (7, "ab" * 32) and b.load() is None
        assert keystore.KeyringAnchor(tmp_path / "x" / ".." / "a", backend).load() == (7, "ab" * 32)

    @pytest.mark.parametrize("value", ["", "7", "x:" + "ab" * 32, "-1:" + "ab" * 32, "7:" + "zz" * 32, "7:abc"])
    def test_corrupt_entry_fails_closed(self, tmp_path, value):
        backend = FakeKeyring()
        anchor = keystore.KeyringAnchor(tmp_path, backend)
        anchor.store(1, "ab" * 32)
        backend.passwords = {key: value for key in backend.passwords}
        with pytest.raises(KeyStoreError, match="reanchor"):
            anchor.load()

    def test_a_version_with_leading_zeros_is_corrupt(self, tmp_path):
        # One spelling per value, like everything else Chatty parses.
        backend = FakeKeyring()
        anchor = keystore.KeyringAnchor(tmp_path, backend)
        anchor.store(7, "ab" * 32)
        backend.passwords = {key: "07:" + "ab" * 32 for key in backend.passwords}
        with pytest.raises(KeyStoreError, match="reanchor"):
            anchor.load()

    class KeyringLocked(Exception):
        """Like keyring.errors.KeyringLocked (the package is optional here)."""

    class SecretServiceNotAvailable(Exception):
        """keyring does not wrap every backend error: SecretService raises
        secretstorage's own exceptions when D-Bus goes away, for example."""

    @pytest.mark.parametrize("error", [KeyringLocked("locked"), SecretServiceNotAvailable("no D-Bus")])
    def test_keyring_errors_become_keystore_errors(self, tmp_path, error):
        backend = FakeKeyring()
        backend.error = error
        anchor = keystore.KeyringAnchor(tmp_path, backend)
        with pytest.raises(KeyStoreError, match="keyring"):
            anchor.load()
        with pytest.raises(KeyStoreError, match="keyring"):
            anchor.store(1, "ab" * 32)

    def test_used_with_a_real_backend(self, tmp_path, monkeypatch):
        backend = FakeKeyring(priority=5)
        monkeypatch.setattr(keystore, "keyring", type("keyring", (), {"get_keyring": staticmethod(lambda: backend)}))
        anchor = default_anchor(tmp_path)
        assert isinstance(anchor, keystore.KeyringAnchor) and anchor.available

    # fail.Keyring has priority 0, null.Keyring -1, keyrings.alt's file-based ones < 1.
    @pytest.mark.parametrize("priority", [-1, 0, 0.5])
    def test_not_used_without_a_real_backend(self, tmp_path, monkeypatch, priority):
        backend = FakeKeyring(priority=priority)
        monkeypatch.setattr(keystore, "keyring", type("keyring", (), {"get_keyring": staticmethod(lambda: backend)}))
        anchor = default_anchor(tmp_path)
        assert isinstance(anchor, keystore.NullAnchor) and not anchor.available

    class Chainer:
        """Like keyring's ChainerBackend, which keyring picks when several
        backends are installed: priority 10, reads from each in turn."""

        priority = 10

        def __init__(self, *backends):
            self.backends = list(backends)

        def get_password(self, service, name):
            return next((v for b in self.backends if (v := b.get_password(service, name)) is not None), None)

        def set_password(self, service, name, value):
            self.backends[0].set_password(service, name, value)

    def test_a_chain_of_file_based_keyrings_is_not_used(self, tmp_path, monkeypatch):
        chainer = self.Chainer(FakeKeyring(priority=0.6), FakeKeyring(priority=0.5))
        monkeypatch.setattr(keystore, "keyring", type("keyring", (), {"get_keyring": staticmethod(lambda: chainer)}))
        assert isinstance(default_anchor(tmp_path), keystore.NullAnchor)

    def test_a_file_based_keyring_behind_a_real_one_is_never_read(self, tmp_path, monkeypatch):
        # Someone who can write files could plant an anchor there.
        real, plaintext = FakeKeyring(priority=5), FakeKeyring(priority=0.5)
        chainer = self.Chainer(real, plaintext)
        monkeypatch.setattr(keystore, "keyring", type("keyring", (), {"get_keyring": staticmethod(lambda: chainer)}))
        keystore.KeyringAnchor(tmp_path, plaintext).store(9, "ab" * 32)
        anchor = default_anchor(tmp_path)
        assert anchor.load() is None
        anchor.store(1, "cd" * 32)
        assert keystore.KeyringAnchor(tmp_path, real).load() == (1, "cd" * 32)

    def test_not_used_without_the_keyring_package(self, tmp_path, monkeypatch):
        monkeypatch.setattr(keystore, "keyring", None)
        assert isinstance(default_anchor(tmp_path), keystore.NullAnchor)


class TestConcurrentProcesses:
    """Two Chatty processes on one home, e.g. a running chat and
    ``chatty add-contact`` in another terminal."""

    FIRST = {  # what the first process does, and how to tell it was not lost
        "read": (lambda ks: ks.contacts(), lambda ks: True),
        "add contact": (lambda ks: ks.add_contact("erin", Identity.generate().public),
                        lambda ks: "erin" in ks.contacts()),
        "remove contact": (lambda ks: ks.remove_contact("dave"), lambda ks: "dave" not in ks.contacts()),
        "create group": (lambda ks: ks.create_group("club", ["bob"]), lambda ks: "club" in ks.groups()),
        "add group member": (lambda ks: ks.add_group_member("friends", "dave"),
                             lambda ks: ks.group("friends") == ["bob", "dave"]),
    }

    @pytest.mark.parametrize("first", FIRST)
    def test_a_change_waits_for_a_store_being_read_or_changed(self, store, anchors, first):
        store.add_contact("bob", Identity.generate().public)
        store.add_contact("dave", Identity.generate().public)
        store.create_group("friends", ["bob"])
        anchor = anchors[store.home.resolve()]
        load = anchor.load
        paused, go = threading.Event(), threading.Event()

        def pausing_load():  # the first one stops between reading store.json and the anchor
            if threading.current_thread().name == "first":
                paused.set()
                go.wait(5)
            return load()

        anchor.load = pausing_load
        errors = []

        def run(work):
            try:
                work()
            except Exception as exc:  # reported below
                errors.append(exc)

        one, two = opened(store.home), opened(store.home)
        work, done = self.FIRST[first]
        threads = [
            threading.Thread(target=run, args=(lambda: work(one),), name="first"),
            threading.Thread(target=run, args=(lambda: two.add_contact("carol", Identity.generate().public),)),
        ]
        threads[0].start()
        assert paused.wait(5)
        threads[1].start()
        time.sleep(0.2)  # time for the second one to (wrongly) go ahead
        go.set()
        for thread in threads:
            thread.join(5)
        assert errors == []
        final = opened(store.home)
        assert "carol" in final.contacts() and done(final)  # no change was lost

    def test_reads_do_not_wait_for_each_other(self, store, anchors):
        # A running chat reads the store for every message; a second chat or
        # command reading it must not stall behind it.
        anchor = anchors[store.home.resolve()]
        load = anchor.load
        paused, go = threading.Event(), threading.Event()

        def pausing_load():
            if threading.current_thread().name == "first":
                paused.set()
                go.wait(5)
            return load()

        anchor.load = pausing_load
        one, two = opened(store.home), opened(store.home)
        first = threading.Thread(target=one.contacts, name="first")
        first.start()
        try:
            assert paused.wait(5)
            second = threading.Thread(target=two.contacts)
            second.start()
            second.join(2)
            assert not second.is_alive()
        finally:
            go.set()
            first.join(5)


class TestRelaySettings:
    """Where to chat (host, port, pinned TLS certificate) is kept in the signed
    store, so it is as tamper-evident and rollback-protected as contacts."""

    RELAY = Relay("relay.example.org", 7878, bytes(range(32)))

    def test_no_relay_until_one_is_set(self, store):
        assert store.relay() is None

    def test_set_relay_survives_reopening(self, store):
        store.set_relay(self.RELAY)
        assert opened(store.home).relay() == self.RELAY
        store.set_relay(Relay("10.0.0.1", 9000))  # no pin: verified with the system's CAs
        assert opened(store.home).relay() == Relay("10.0.0.1", 9000, None)

    def test_relay_is_signed(self, store):
        store.set_relay(self.RELAY)
        path = store.home / "store.json"
        data = json.loads(path.read_text())
        data["relay"]["fingerprint"] = "ab" * 32  # an attacker pins their own relay
        path.write_text(json.dumps(data))
        with pytest.raises(KeyStoreError, match="modified"):
            KeyStore(store.home).unlock(PW)

    @pytest.mark.parametrize("change", [
        lambda d: d.update(relay={"host": "evil.example", "port": 7878, "fingerprint": None}),
        lambda d: d.update(relay=None),
        lambda d: d.pop("relay"),
    ])
    def test_any_relay_edit_is_detected(self, store, change):
        store.set_relay(self.RELAY)
        path = store.home / "store.json"
        data = json.loads(path.read_text())
        change(data)
        path.write_text(json.dumps(data))
        with pytest.raises(KeyStoreError, match="modified|corrupt"):
            KeyStore(store.home).unlock(PW)

    def test_an_old_relay_setting_cannot_be_rolled_back(self, store):
        store.set_relay(Relay("evil.example", 7878, bytes(32)))
        old = (store.home / "store.json").read_bytes()
        store.set_relay(self.RELAY)
        (store.home / "store.json").write_bytes(old)
        with pytest.raises(KeyStoreError, match="rolled back"):
            KeyStore(store.home).unlock(PW)

    def test_relay_is_not_readable_before_unlock(self, store):
        store.set_relay(self.RELAY)
        with pytest.raises(KeyStoreError, match="unlock"):
            KeyStore(store.home).relay()

    def test_setting_the_relay_needs_unlock(self, store):
        with pytest.raises(KeyStoreError, match="unlock"):
            KeyStore(store.home).set_relay(self.RELAY)

    def test_store_from_before_relays_is_accepted(self, store, anchors):
        # store.json written by an older Chatty: no "relay" field.
        identity = store.unlock(PW)
        data = json.loads((store.home / "store.json").read_text())
        del data["relay"], data["signature"]
        signature = identity.sign(keystore._signed_bytes(data))
        (store.home / "store.json").write_text(json.dumps({**data, "signature": signature.hex()}))
        anchors.clear()
        upgraded = opened(store.home)
        assert upgraded.relay() is None
        upgraded.set_relay(self.RELAY)
        assert opened(store.home).relay() == self.RELAY

    @pytest.mark.parametrize("relay", [
        "relay.example.org",
        {"host": "relay.example.org", "port": 7878},
        {"host": "relay.example.org", "port": 7878, "fingerprint": None, "extra": 1},
        {"host": "Relay.Example.org", "port": 7878, "fingerprint": None},
        {"host": "relay.example.org", "port": 0, "fingerprint": None},
        {"host": "relay.example.org", "port": 65536, "fingerprint": None},
        {"host": "relay.example.org", "port": "7878", "fingerprint": None},
        {"host": "relay.example.org", "port": True, "fingerprint": None},
        {"host": "relay.example.org", "port": 7878, "fingerprint": "ab" * 31},
        {"host": "relay.example.org", "port": 7878, "fingerprint": "AB" * 32},
        {"host": "relay.example.org", "port": 7878, "fingerprint": "zz" * 32},
        {"host": "relay.example.org", "port": 7878, "fingerprint": " ".join(["ab"] * 32)},
    ])
    def test_a_signed_but_invalid_relay_is_corrupt(self, store, relay):
        identity = store.unlock(PW)
        data = json.loads((store.home / "store.json").read_text())
        del data["signature"]
        data["relay"] = relay
        signature = identity.sign(keystore._signed_bytes(data))
        (store.home / "store.json").write_text(json.dumps({**data, "signature": signature.hex()}))
        with pytest.raises(KeyStoreError, match="corrupt"):
            KeyStore(store.home, anchor=keystore.NullAnchor()).unlock(PW)


class TestRelay:
    def test_host_is_validated_and_lowercase_only(self):
        for host in ("", "Relay.example.org", "a b", "x" * 254):
            with pytest.raises(ValueError):
                Relay(host, 7878)

    @pytest.mark.parametrize("port", [0, -1, 65536, "7878", True, 1.0])
    def test_port_is_validated(self, port):
        with pytest.raises(ValueError):
            Relay("relay.example.org", port)

    @pytest.mark.parametrize("fingerprint", [b"", bytes(31), bytes(33), "ab" * 32])
    def test_fingerprint_is_32_bytes(self, fingerprint):
        with pytest.raises(ValueError):
            Relay("relay.example.org", 7878, fingerprint)

    def test_str(self):
        assert str(Relay("relay.example.org", 7878)) == "relay.example.org:7878"


class TestReadOnly:
    """A long-running relay only needs to check its operator's store, not change it."""

    def test_reading_and_checking_go_on_without_the_private_key(self, store):
        bob = Identity.generate().public
        store.add_contact("bob", bob)
        store.drop_private_key()
        assert store.contacts() == {"bob": bob} and store.username == "alice"
        path = store.home / "store.json"
        data = json.loads(path.read_text())
        data["contacts"]["bob"] = Identity.generate().public.hex()
        path.write_text(json.dumps(data))
        with pytest.raises(KeyStoreError, match="modified"):
            store.contacts()

    def test_changes_need_the_private_key(self, store):
        store.drop_private_key()
        with pytest.raises(KeyStoreError, match="unlock"):
            store.add_contact("bob", Identity.generate().public)
        with pytest.raises(KeyStoreError, match="unlock"):
            store.set_relay(Relay("relay.example.org", 7878))
        assert opened(store.home).contacts() == {}

    def test_changes_made_elsewhere_are_seen(self, store):
        store.drop_private_key()
        bob = Identity.generate().public
        opened(store.home).add_contact("bob", bob)
        assert store.contact("bob") == bob


def test_a_signed_store_with_unknown_fields_is_corrupt(store):
    # Only fields this version understands: nothing in the file goes unchecked.
    identity = store.unlock(PW)
    data = json.loads((store.home / "store.json").read_text())
    del data["signature"]
    data["servers"] = ["evil.example"]
    signature = identity.sign(keystore._signed_bytes(data))
    (store.home / "store.json").write_text(json.dumps({**data, "signature": signature.hex()}))
    with pytest.raises(KeyStoreError, match="corrupt"):
        KeyStore(store.home, anchor=keystore.NullAnchor()).unlock(PW)
