#!/bin/sh
# Test which releases install.sh accepts: with releases, a signing key and a home
# folder made for the test, and without the network. Needs openssl.
#
# Usage: .github/test-installers.sh
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
export HOME="$t/home" CHATTY_RELEASE_URL=https://test.invalid/release SHELL=/bin/sh
unset XDG_DATA_HOME CHATTY_VERSION CHATTY_REPO
mkdir "$HOME" "$t/bin"
name=chatty-$(uname -m)-unknown-linux-musl
kept=$HOME/.local/share/chatty/install.sh

# In place of curl: takes the files from the folder $SERVED.
cat >"$t/bin/curl" <<'END'
#!/bin/sh
while [ $# -gt 1 ]; do
    [ "$1" != -o ] || out=$2
    shift
done
cp "$SERVED/${1##*/}" "$out" 2>/dev/null
END
chmod +x "$t/bin/curl"
export PATH="$t/bin:$PATH"

new_key() { # name
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$t/$1.key" 2>/dev/null
    openssl pkey -in "$t/$1.key" -pubout | sed '/-----/d' | tr -d '\n' >"$t/$1.pub"
}
sign() { openssl dgst -sha256 -sign "$t/$2.key" -out "$t/$1/SHA256SUMS.sig" "$t/$1/SHA256SUMS"; } # folder key

release() { # folder version [what its program says]
    mkdir -p "$t/$1/$name"
    printf '#!/bin/sh\necho "chatty %s"\n' "${3:-$2}" >"$t/$1/$name/chatty"
    chmod +x "$t/$1/$name/chatty"
    cp "$t/install.sh" "$t/$1/$name/"
    tar -czf "$t/$1/$name.tar.gz" -C "$t/$1" "$name"
    { echo "# Chatty v$2" && cd "$t/$1" && sha256sum "$name.tar.gz"; } >"$t/$1/SHA256SUMS"
    sign "$1" ours
}

tests=0
has() { "$HOME/.local/bin/chatty" --version 2>/dev/null || echo none; }
check() { # description, served folder, accepted or what it must say, version there afterwards, installer and options
    what=$1 SERVED=$t/$2 want=$3 after=$4
    shift 4
    export SERVED
    status=0
    sh "$@" >"$t/said" 2>&1 </dev/null || status=$?
    if [ "$want" = accepted ]; then ok=$([ $status = 0 ] && echo yes || echo no)
    else ok=$([ $status != 0 ] && grep -qF "$want" "$t/said" && echo yes || echo no); fi
    if [ "$ok" = no ] || [ "$(has)" != "$after" ]; then
        cat "$t/said"
        echo "FAILED: $what (status $status, installed: $(has))"
        exit 1
    fi
    tests=$((tests + 1))
    echo "ok: $what"
}

new_key ours
new_key other
sed "s|^SIGNING_KEY=.*|SIGNING_KEY=$(cat "$t/ours.pub")|" "$repo/install.sh" >"$t/install.sh"
sed "s|^SIGNING_KEY=.*|SIGNING_KEY=|" "$repo/install.sh" >"$t/no-key.sh"
release 0.9 0.9.0
release 0.10 0.10.0
release 0.11 0.11.0
for bad in archive list no-signature other-key; do cp -r "$t/0.11" "$t/$bad"; done
echo more >>"$t/archive/$name.tar.gz"
cp "$t/archive/$name.tar.gz" "$t/list/"
{ echo "# Chatty v0.11.0" && cd "$t/list" && sha256sum "$name.tar.gz"; } >"$t/list/SHA256SUMS"
rm "$t/no-signature/SHA256SUMS.sig"
sign other-key other
cp -r "$t/no-signature" "$t/claims-0.4.2"
sed -i 's/v0.11.0/v0.4.2/' "$t/claims-0.4.2/SHA256SUMS"
cp -r "$t/0.11" "$t/no-version"
sed -i 1d "$t/no-version/SHA256SUMS"
sign no-version ours
release lies 0.11.0 0.12.0

unsigned="is not signed with Chatty's key"
check "a signed release, without a key in the installer" 0.9 "no key to check" none "$t/no-key.sh"
check "a list signed with another key, on a new computer" other-key "$unsigned" none "$t/install.sh"
check "a signed release" 0.9 accepted "chatty 0.9.0" "$t/install.sh"
cmp "$t/install.sh" "$kept"
check "an upgrade, with the installer kept from last time" 0.10 accepted "chatty 0.10.0" "$kept"
check "an older release in place of the latest" 0.9 "older than the 0.10.0 you have" "chatty 0.10.0" "$kept"
check "a changed archive" archive "does not match its SHA-256" "chatty 0.10.0" "$kept"
check "a changed archive and list" list "$unsigned" "chatty 0.10.0" "$kept"
check "no signature" no-signature "signature could not be downloaded" "chatty 0.10.0" "$kept"
check "a list signed with another key" other-key "$unsigned" "chatty 0.10.0" "$kept"
check "an unsigned list that says it is 0.4.2" claims-0.4.2 "signature could not be downloaded" "chatty 0.10.0" "$kept"
check "a signed list without a version" no-version "does not say which version" "chatty 0.10.0" "$kept"
check "a program of another version than the list" lies "is another version" "chatty 0.10.0" "$kept"
check "nothing to download" nowhere "could not download" "chatty 0.10.0" "$kept"
CHATTY_VERSION=v0.11.0 && export CHATTY_VERSION
check "another version than the one asked for" 0.9 "asked for v0.11.0, but got v0.9.0" "chatty 0.10.0" "$kept"
CHATTY_VERSION=v0.9.0
check "an older version, asked for by name only" 0.9 "older than the 0.10.0 you have" "chatty 0.10.0" "$kept"
check "an older version, with --allow-older" 0.9 accepted "chatty 0.9.0" "$kept" --allow-older
unset CHATTY_VERSION
# The kept installer, with its key, is not replaced by one without.
cp -r "$t/0.9/$name" "$t/no-key"
cp "$t/no-key.sh" "$t/no-key/install.sh"
check "an unpacked archive without a key" nowhere accepted "chatty 0.9.0" "$t/no-key/install.sh"
cmp "$t/install.sh" "$kept"
check "an unpacked archive" nowhere accepted "chatty 0.11.0" "$t/0.11/$name/install.sh"
check "an unpacked older archive" nowhere "older than the 0.11.0 you have" "chatty 0.11.0" "$t/0.10/$name/install.sh"
if [ "$(id -u)" = 0 ]; then
    chown 65534 "$HOME"
    check "root, in the home folder of another user" 0.11 "without sudo" "chatty 0.11.0" "$kept"
    chown 0 "$HOME"
fi
# Piped into sh, and cut short at any of these places, it must do nothing.
rm -rf "$HOME/.local"
size=$(wc -c <"$t/install.sh")
for part in 30 50 70 90 99; do
    head -c $((size * part / 100)) "$t/install.sh" >"$t/cut.sh"
    check "$part% of the installer" 0.9 "" none -c 'sh <"$1"' sh "$t/cut.sh"
    [ ! -e "$HOME/.local" ] || { echo "FAILED: $part% of the installer left files"; exit 1; }
done
echo "all $tests tests of install.sh passed"
