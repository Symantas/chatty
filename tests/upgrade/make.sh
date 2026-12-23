#!/bin/sh
# Makes the homes in this folder with the released programs themselves, so that
# tests/upgrade.rs opens what people really have on disk (Linux x86-64 only).
#
#   tests/upgrade/make.sh WORK_DIR     downloads the releases, checks their SHA-256, makes the homes anew
#
# Every identity here is a throwaway made for this, its passphrase is below, and
# nobody is reachable at any address in them. Tor is tests/common/fake-tor.sh.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
work=$(cd "$1" && pwd)
unset CHATTY_HOME
export HOME="$work/home" CHATTY_NO_KEYRING=1 CHATTY_TOR="$here/../common/fake-tor.sh"
export CHATTY_TEST_TOR="$work/tor" CHATTY_TEST_SOCKS=9
mkdir -p "$HOME" "$CHATTY_TEST_TOR"
PASSPHRASE='a tall green lamp sings'

get() { # version sha256
    archive="$work/chatty-$1.tar.gz"
    [ -f "$archive" ] || curl -fsSL -o "$archive" \
        "https://github.com/Symantas/chatty/releases/download/v$1/chatty-x86_64-unknown-linux-musl.tar.gz"
    echo "$2  $archive" | sha256sum -c - >&2
    mkdir -p "$work/$1"
    tar -xzf "$archive" -C "$work/$1" --strip-components=1
}

as() { # home command... : run this version's program, with the passphrase typed in
    home=$1
    shift
    printf '%s\n%s\n' "$PASSPHRASE" y | "$work/$version/chatty" --home "$out/$home" "$@"
}

set_up() { # name
    printf '%s\n%s\n%s\n' "$1" "$PASSPHRASE" "$PASSPHRASE" | "$work/$version/chatty" --home "$out/$1" setup
}

address() { # name : an address on Tor, the one that fake_tor::onion gives this name
    CHATTY_TEST_ONION="$(printf '%s%054d' "$1" 0 | tr 0 a | cut -c1-54)id.onion"
    export CHATTY_TEST_ONION
    as "$1" direct on
}

code() { as "$1" invite | grep -o 'chatty[0-9]\.[A-Za-z0-9_-]*'; }

befriend() { # alice knows bob and carol, and bob knows alice; both have a group
    as alice add --yes "$(code bob)"
    as alice add --yes "$(code carol)"
    as bob add --yes "$(code alice)"
    as alice group create friends bob
    cp "$out/alice/store.json" "$out/alice.older.json" # signed, and older than what follows
    as alice group add friends carol
    as bob group create duo alice
}

finish() { # what is compared later, as this version says it
    for name in alice bob; do
        { as "$name" invite; as "$name" contacts; as "$name" group; } > "$out/$name.said" 2> /dev/null
    done
    rm -rf "$out/carol"
    find "$out" -name store.lock -delete
}

begin() { # version folder
    version=$1 out="$here/$2"
    rm -rf "$out"
    mkdir -p "$out"
    for name in alice bob carol; do set_up "$name"; done
}

get 0.4.2 4e2ea9aac40f90271f2232484bc13d8a288139257b4f2320400e26d941f1cfb1
get 0.5.0 666312653903554937ce97affdfddedd6ca4f96b83230c4a89da1a93db1caf22
get 0.6.0 1b28b66e5a7ccf3c72f856ea63abcd51540af607a3117e56b31de6f2fbf2ca75

# Friends on a relay, reached through Tor.
begin 0.4.2 0.4.2-relay
for name in alice bob carol; do
    as "$name" relay relay.example.org --fingerprint "$(printf '%064d' 7)"
done
befriend
as alice tor on || true # it is saved, though no Tor answers
finish

# Friends without a relay.
for version in 0.4.2 0.5.0 0.6.0; do
    begin "$version" "$version"
    address alice
    address bob
    address carol
    befriend
    if [ "$version" != 0.4.2 ]; then
        as alice guard watch off
        as alice guard devices off
    fi
    if [ "$version" = 0.6.0 ]; then
        printf 'obfs4 192.0.2.1:443 %040d cert=%070d iat-mode=0\n' 1 1 > "$work/bridges"
        as alice bridges set "$work/bridges"
    fi
    finish
done
