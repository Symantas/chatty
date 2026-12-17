import string

import pytest

from chatty import invite
from chatty.crypto import Identity
from chatty.invite import Invite, InviteError
from chatty.keystore import Relay

KEY = Identity.generate().public
RELAY = Relay("relay.example.org", 7878, bytes(range(32)))


@pytest.mark.parametrize("relay", [None, RELAY, Relay("192.0.2.7", 1), Relay("::1", 65535, bytes(32))])
def test_roundtrip(relay):
    original = Invite("bob", KEY, relay)
    assert Invite.decode(original.encode()) == original


def test_one_short_pasteable_token():
    code = Invite("bob_the_builder", KEY, RELAY).encode()
    assert code.startswith("chatty1.")
    assert set(code[len("chatty1."):]) <= set(string.ascii_letters + string.digits + "-_")
    assert len(code) < 160  # fits one terminal line


def test_surrounding_whitespace_from_copy_and_paste_is_ignored():
    code = Invite("bob", KEY, RELAY).encode()
    assert Invite.decode(f"  {code}\n") == Invite("bob", KEY, RELAY)


def test_a_code_broken_over_lines_still_works_and_is_still_checked():
    # Copied from a narrow terminal or an e-mail, a long code comes in pieces.
    code = Invite("bob", KEY, RELAY).encode()
    assert Invite.decode(f"{code[:40]}\n{code[40:80]}\r\n  {code[80:]}") == Invite("bob", KEY, RELAY)
    assert Invite.decode(code[:12] + " " + code[12:]) == Invite("bob", KEY, RELAY)
    typo = code[:40] + "\n" + ("A" if code[40] != "A" else "B") + code[41:]
    with pytest.raises(InviteError):
        Invite.decode(typo)


def test_every_single_character_typo_is_caught():
    code = Invite("bob", KEY, RELAY).encode()
    alphabet = string.ascii_letters + string.digits + "-_"
    for i in range(len("chatty1."), len(code)):
        for replacement in (alphabet[(alphabet.index(code[i]) + 1) % 64], alphabet[(alphabet.index(code[i]) + 32) % 64]):
            typo = code[:i] + replacement + code[i + 1:]
            with pytest.raises(InviteError):
                Invite.decode(typo)


@pytest.mark.parametrize("mangle", [
    lambda c: c[:-1],  # cut short
    lambda c: c[:len(c) // 2],
    lambda c: c + "A",
    lambda c: c.replace("chatty1.", "chatty2."),
    lambda c: c.replace("chatty1.", ""),
    lambda c: c.replace("chatty1.", "CHATTY1."),
    lambda c: c[:12] + "=" + c[12:],
    lambda c: c + "==",
    lambda c: "",
])
def test_malformed_codes_are_refused(mangle):
    with pytest.raises(InviteError):
        Invite.decode(mangle(Invite("bob", KEY, RELAY).encode()))


def with_checksum(payload):
    """A code whose checksum is right, so only the content can be wrong."""
    return invite._armor(payload)


def user_part(name=b"bob", key=KEY.raw):
    return bytes([len(name)]) + name + key


def relay_part(host=b"relay.example.org", port=(7878).to_bytes(2, "big"), flag=b"\x01", fingerprint=bytes(32)):
    return bytes([len(host)]) + host + port + flag + fingerprint


def test_a_valid_hand_built_code_decodes():
    assert Invite.decode(with_checksum(user_part() + relay_part())) == \
        Invite("bob", KEY, Relay("relay.example.org", 7878, bytes(32)))
    assert Invite.decode(with_checksum(user_part())) == Invite("bob", KEY, None)
    no_pin = user_part() + relay_part(flag=b"\x00", fingerprint=b"")
    assert Invite.decode(with_checksum(no_pin)) == Invite("bob", KEY, Relay("relay.example.org", 7878))


@pytest.mark.parametrize("payload", [
    b"",
    user_part(name=b""),
    user_part(name=b"Bob"),
    user_part(name=b"bob\x1b"),
    user_part(name=b"b" * 33),
    user_part(name=b"\xff"),
    user_part(key=bytes(31)),
    user_part() + b"\x00",  # a relay with an empty host
    user_part() + relay_part(host=b"Relay.example.org"),
    user_part() + relay_part(host=b"relay example"),
    user_part() + relay_part(port=b"\x00\x00"),
    user_part() + relay_part(flag=b"\x02"),
    user_part() + relay_part(flag=b"\x02", fingerprint=b""),
    user_part() + relay_part(fingerprint=bytes(31)),
    user_part() + relay_part(flag=b"\x00", fingerprint=b"") + b"\x00",  # trailing data
    user_part() + relay_part() + b"\x00",  # trailing data
    user_part() + relay_part(host=b"relay.example.org")[:-1],
])
def test_codes_with_invalid_content_are_refused(payload):
    with pytest.raises(InviteError):
        Invite.decode(with_checksum(payload))
