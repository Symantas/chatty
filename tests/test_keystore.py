import json
import stat

import pytest

from chatty.crypto import Identity, PublicIdentity
from chatty.keystore import KeyStore, KeyStoreError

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

    def test_private_permissions(self, store):
        assert mode(store.home) == 0o700
        for f in store.home.iterdir():
            assert mode(f) == 0o600, f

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
