import base64
import json

import pytest

from chatty import crypto
from chatty.crypto import (
    CryptoError,
    Handshake,
    HandshakeOffer,
    Identity,
    PublicIdentity,
    Session,
)


@pytest.fixture
def alice():
    return Identity.generate()


@pytest.fixture
def bob():
    return Identity.generate()


def establish(a: Identity, b: Identity) -> tuple[Session, Session]:
    """Run a full handshake between two identities and return both sessions."""
    hs_a = Handshake(a, b.public)
    hs_b = Handshake(b, a.public)
    offer_a, offer_b = hs_a.offer(), hs_b.offer()
    return hs_a.complete(offer_b), hs_b.complete(offer_a)


# --- identities -------------------------------------------------------------

class TestIdentity:
    def test_sign_and_verify(self, alice):
        sig = alice.sign(b"hello")
        alice.public.verify(sig, b"hello")  # does not raise

    def test_verify_rejects_modified_data(self, alice):
        sig = alice.sign(b"hello")
        with pytest.raises(CryptoError):
            alice.public.verify(sig, b"hellO")

    def test_verify_rejects_other_signer(self, alice, bob):
        with pytest.raises(CryptoError):
            alice.public.verify(bob.sign(b"hello"), b"hello")

    def test_public_identity_roundtrip_and_equality(self, alice):
        copy = PublicIdentity(alice.public.raw)
        assert copy == alice.public
        assert hash(copy) == hash(alice.public)

    @pytest.mark.parametrize("raw", [b"", b"\x00" * 31, b"\x00" * 33, "not-bytes"])
    def test_public_identity_rejects_bad_length(self, raw):
        with pytest.raises(CryptoError):
            PublicIdentity(raw)

    def test_fingerprint_is_stable_readable_and_unique(self, alice, bob):
        fp = alice.public.fingerprint
        assert fp == PublicIdentity(alice.public.raw).fingerprint
        assert fp != bob.public.fingerprint
        groups = fp.split(" ")
        assert len(groups) == 8 and all(len(g) == 4 for g in groups)

    def test_encrypted_export_roundtrip(self, alice):
        blob = alice.export_encrypted(b"correct horse")
        assert alice.public.raw not in blob
        restored = Identity.import_encrypted(blob, b"correct horse")
        assert restored.public == alice.public

    def test_encrypted_import_wrong_passphrase(self, alice):
        blob = alice.export_encrypted(b"correct horse")
        with pytest.raises(CryptoError):
            Identity.import_encrypted(blob, b"wrong")

    def test_encrypted_export_requires_passphrase(self, alice):
        with pytest.raises(CryptoError):
            alice.export_encrypted(b"")

    def test_import_garbage(self):
        with pytest.raises(CryptoError):
            Identity.import_encrypted(b"garbage", b"pw")

    def test_export_uses_memory_hard_kdf(self, alice, monkeypatch):
        monkeypatch.setattr(crypto, "SCRYPT_N", crypto.PRODUCTION_SCRYPT_N)
        header = json.loads(alice.export_encrypted(b"pw"))
        assert header["kdf"] == "scrypt" and header["n"] >= 2**17

    @pytest.mark.parametrize("n", [2**10, 2**19, 3 * 2**14, "16384"])
    def test_import_rejects_unsafe_kdf_cost(self, alice, n):
        # Too cheap would be weak; too expensive could exhaust memory.
        data = json.loads(alice.export_encrypted(b"pw"))
        data["n"] = n
        with pytest.raises(CryptoError):
            Identity.import_encrypted(json.dumps(data).encode(), b"pw")

    @pytest.mark.parametrize("field", ["salt", "nonce", "ciphertext"])
    def test_import_detects_tampering(self, alice, field):
        data = json.loads(alice.export_encrypted(b"pw"))
        raw = bytearray(base64.b64decode(data[field]))
        raw[0] ^= 1
        data[field] = base64.b64encode(bytes(raw)).decode()
        with pytest.raises(CryptoError):
            Identity.import_encrypted(json.dumps(data).encode(), b"pw")

    @pytest.mark.parametrize("change", [{"format": "other"}, {"kdf": "pbkdf2"}, {"extra": 1}])
    def test_import_rejects_unknown_format(self, alice, change):
        data = json.loads(alice.export_encrypted(b"pw"))
        data.update(change)
        with pytest.raises(CryptoError):
            Identity.import_encrypted(json.dumps(data).encode(), b"pw")


# --- handshake ------------------------------------------------------------

class TestHandshake:
    def test_both_sides_can_talk(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        assert s_b.decrypt(*s_a.encrypt(b"hi bob", b"ad"), b"ad") == b"hi bob"
        assert s_a.decrypt(*s_b.encrypt(b"hi alice", b"ad"), b"ad") == b"hi alice"

    def test_directions_use_different_keys(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        counter, ct = s_a.encrypt(b"x", b"")
        # Bob's own sending chain must not be able to open Alice's message.
        with pytest.raises(CryptoError):
            s_a.decrypt(counter, ct, b"")

    def test_man_in_the_middle_is_rejected(self, alice, bob):
        mallory = Identity.generate()
        hs_a = Handshake(alice, bob.public)
        # Mallory pretends to be Bob but can only sign with her own key.
        forged = Handshake(mallory, alice.public).offer()
        with pytest.raises(CryptoError):
            hs_a.complete(forged)

    def test_offer_for_someone_else_is_rejected(self, alice, bob):
        carol = Identity.generate()
        # Bob's offer meant for Carol is replayed to Alice.
        offer_for_carol = Handshake(bob, carol.public).offer()
        with pytest.raises(CryptoError):
            Handshake(alice, bob.public).complete(offer_for_carol)

    def test_tampered_ephemeral_is_rejected(self, alice, bob):
        hs_a = Handshake(alice, bob.public)
        offer = Handshake(bob, alice.public).offer()
        evil = HandshakeOffer(ephemeral=Identity.generate().public.raw, signature=offer.signature)
        with pytest.raises(CryptoError):
            hs_a.complete(evil)

    def test_handshake_is_single_use(self, alice, bob):
        hs_a = Handshake(alice, bob.public)
        offer_b = Handshake(bob, alice.public).offer()
        hs_a.complete(offer_b)
        with pytest.raises(CryptoError):
            hs_a.complete(offer_b)

    def test_reply_flag_is_part_of_the_offer(self, alice, bob):
        hs_a = Handshake(alice, bob.public)
        hs_b = Handshake(bob, alice.public, reply=True)
        assert hs_a.offer().reply is False
        s_b = hs_b.complete(hs_a.offer())  # a reply names the offer it answers, so comes after
        assert hs_b.offer().reply is True
        s_a = hs_a.complete(hs_b.offer())
        assert s_b.decrypt(*s_a.encrypt(b"ok", b""), b"") == b"ok"

    def test_flipped_reply_flag_is_rejected(self, alice, bob):
        # The relay must not be able to turn a reply into a new offer (or back),
        # which could otherwise start an endless handshake ping-pong.
        hs_a = Handshake(alice, bob.public)
        answer = Handshake(bob, alice.public, reply=True)
        answer.complete(hs_a.offer())
        offer = answer.offer()
        flipped = HandshakeOffer(ephemeral=offer.ephemeral, signature=offer.signature, reply=False)
        with pytest.raises(CryptoError):
            hs_a.complete(flipped)

    def test_reply_to_another_offer_is_rejected(self, alice, bob):
        # A late or replayed reply to an earlier offer must not complete a newer
        # one: the two sides would derive different sessions.
        first, second = Handshake(alice, bob.public), Handshake(alice, bob.public)
        answer = Handshake(bob, alice.public, reply=True)
        answer.complete(first.offer())
        with pytest.raises(CryptoError):
            second.complete(answer.offer())
        assert first.complete(answer.offer())  # it does answer the first one

    def test_reply_is_made_only_after_completing_the_offer(self, alice, bob):
        with pytest.raises(CryptoError):
            Handshake(bob, alice.public, reply=True).offer()

    def test_reply_flag_must_be_bool(self):
        with pytest.raises(CryptoError):
            HandshakeOffer(ephemeral=b"\x01" * 32, signature=b"\x00" * 64, reply=1)

    def test_cannot_handshake_with_self(self, alice):
        with pytest.raises(CryptoError):
            Handshake(alice, alice.public)

    def test_low_order_point_is_rejected(self, alice, bob):
        # The all-zero X25519 point would give an all-zero shared secret.
        zero = b"\x00" * 32
        hs_a = Handshake(alice, bob.public)
        sig = bob.sign(Handshake.signed_payload(zero, bob.public, alice.public, reply=False))
        offer = HandshakeOffer(ephemeral=zero, signature=sig)
        with pytest.raises(CryptoError):
            hs_a.complete(offer)

    @pytest.mark.parametrize(
        "ephemeral, signature",
        [(b"\x01" * 31, b"\x00" * 64), (b"\x01" * 32, b"\x00" * 63), ("x" * 32, b"\x00" * 64), (b"\x01" * 32, None)],
    )
    def test_malformed_offer_is_rejected(self, alice, bob, ephemeral, signature):
        with pytest.raises(CryptoError):
            HandshakeOffer(ephemeral=ephemeral, signature=signature)

    def test_fresh_sessions_have_fresh_keys(self, alice, bob):
        s1, _ = establish(alice, bob)
        _, s2_b = establish(alice, bob)
        # A message from an old session cannot be read in a new one.
        with pytest.raises(CryptoError):
            s2_b.decrypt(*s1.encrypt(b"old", b""), b"")


# --- sessions ---------------------------------------------------------------

class TestSession:
    def test_many_messages_in_order(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        for i in range(50):
            msg = f"message {i}".encode()
            assert s_b.decrypt(*s_a.encrypt(msg, b""), b"") == msg

    def test_ciphertext_differs_for_same_plaintext(self, alice, bob):
        s_a, _ = establish(alice, bob)
        assert s_a.encrypt(b"same", b"")[1] != s_a.encrypt(b"same", b"")[1]

    def test_tampered_ciphertext_is_rejected(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        counter, ct = s_a.encrypt(b"secret", b"")
        flipped = bytes([ct[0] ^ 1]) + ct[1:]
        with pytest.raises(CryptoError):
            s_b.decrypt(counter, flipped, b"")

    def test_wrong_associated_data_is_rejected(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        counter, ct = s_a.encrypt(b"secret", b"to:bob")
        with pytest.raises(CryptoError):
            s_b.decrypt(counter, ct, b"to:carol")

    def test_wrong_counter_is_rejected(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        counter, ct = s_a.encrypt(b"secret", b"")
        with pytest.raises(CryptoError):
            s_b.decrypt(counter + 1, ct, b"")

    def test_replay_is_rejected(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        counter, ct = s_a.encrypt(b"pay 5 euro", b"")
        s_b.decrypt(counter, ct, b"")
        with pytest.raises(CryptoError):
            s_b.decrypt(counter, ct, b"")

    def test_older_message_after_newer_is_rejected(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        first = s_a.encrypt(b"1", b"")
        second = s_a.encrypt(b"2", b"")
        assert s_b.decrypt(*second, b"") == b"2"  # skips over the first
        with pytest.raises(CryptoError):
            s_b.decrypt(*first, b"")

    def test_lost_messages_are_tolerated(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        for _ in range(10):
            s_a.encrypt(b"lost", b"")
        assert s_b.decrypt(*s_a.encrypt(b"arrives", b""), b"") == b"arrives"

    def test_next_receive_counter_reveals_gaps(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        assert s_b.next_receive_counter == 0
        s_a.encrypt(b"withheld by the relay", b"")
        counter, ct = s_a.encrypt(b"later", b"")
        assert counter - s_b.next_receive_counter == 1  # one message is missing
        s_b.decrypt(counter, ct, b"")
        assert s_b.next_receive_counter == 2

    def test_gap_too_large_is_rejected(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        counter, ct = s_a.encrypt(b"x", b"")
        with pytest.raises(CryptoError):
            s_b.decrypt(counter + Session.MAX_SKIP + 1, ct, b"")

    def test_failed_decrypt_does_not_break_session(self, alice, bob):
        s_a, s_b = establish(alice, bob)
        counter, ct = s_a.encrypt(b"real", b"")
        with pytest.raises(CryptoError):
            s_b.decrypt(counter, b"\x00" * len(ct), b"")
        assert s_b.decrypt(counter, ct, b"") == b"real"

    @pytest.mark.parametrize("counter", [-1, 2**64, "0", 1.0, True])
    def test_invalid_counter_type_or_range(self, alice, bob, counter):
        _, s_b = establish(alice, bob)
        with pytest.raises(CryptoError):
            s_b.decrypt(counter, b"\x00" * 32, b"")

    def test_bad_chain_key_length(self):
        with pytest.raises(CryptoError):
            Session(b"short", b"\x00" * 32)
