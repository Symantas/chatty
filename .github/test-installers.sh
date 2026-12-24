#!/bin/sh
# Test which releases install.sh accepts: with releases and a home folder
# made for the test, and without the network.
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
installer=$repo/install.sh

# In place of curl: takes the files from the folder $SERVED.
cat >"$t/bin/curl" <<'END'
#!/bin/sh
while [ $# -gt 1 ]; do
    [ "$1" != -o ] || out=$2
    shift
done
[ "$out" = - ] && exec cat "$SERVED/${1##*/}" 2>/dev/null
cp "$SERVED/${1##*/}" "$out" 2>/dev/null
END
chmod +x "$t/bin/curl"
export PATH="$t/bin:$PATH"

release() { # folder version
    # (the last line is what an installer reads without running it)
    mkdir -p "$t/$1/$name"
    printf '#!/bin/sh\necho "chatty %s"\n# chatty-version=%s;\n' "$2" "$2" >"$t/$1/$name/chatty"
    chmod +x "$t/$1/$name/chatty"
    cp "$installer" "$t/$1/$name/"
    tar -czf "$t/$1/$name.tar.gz" -C "$t/$1" "$name"
    (cd "$t/$1" && sha256sum "$name.tar.gz" "$name/chatty" >SHA256SUMS)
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

release 0.9 0.9.0
release 0.10 0.10.0
release 0.11 0.11.0
cp -r "$t/0.11" "$t/damaged"
echo more >>"$t/damaged/$name.tar.gz"
cp -r "$t/0.11" "$t/not-listed"
sed -i 's/chatty/other/' "$t/not-listed/SHA256SUMS"
cp -r "$t/0.11" "$t/other-program"
sed -i "s|^[0-9a-f]*  $name/chatty|$(printf '%064d' 0)  $name/chatty|" "$t/other-program/SHA256SUMS"

check "a damaged archive, on a new computer" damaged "does not match its SHA-256" none "$installer"
check "a release" 0.9 accepted "chatty 0.9.0" "$installer"
check "an upgrade" 0.10 accepted "chatty 0.10.0" "$installer"
check "an older release in place of the latest" 0.9 "older than the 0.10.0 you have" "chatty 0.10.0" "$installer"
check "a damaged archive" damaged "does not match its SHA-256" "chatty 0.10.0" "$installer"
check "an archive that is not in the list" not-listed "does not match its SHA-256" "chatty 0.10.0" "$installer"
check "a program that is not the one in the list" other-program "does not match its SHA-256" "chatty 0.10.0" "$installer"
check "nothing to download" nowhere "could not download" "chatty 0.10.0" "$installer"
check "an older version, with --allow-older" 0.9 accepted "chatty 0.9.0" "$installer" --allow-older
check "an unpacked archive" nowhere accepted "chatty 0.11.0" "$t/0.11/$name/install.sh"
check "an unpacked older archive" nowhere "older than the 0.11.0 you have" "chatty 0.11.0" "$t/0.10/$name/install.sh"
if [ "$(id -u)" = 0 ]; then
    chown 65534 "$HOME"
    check "root, in the home folder of another user" 0.11 "without sudo" "chatty 0.11.0" "$installer"
    chown 0 "$HOME"
fi
# Piped into sh, and cut short at any of these places, it must do nothing.
rm -rf "$HOME/.local"
size=$(wc -c <"$installer")
for part in 30 50 70 90 99; do
    head -c $((size * part / 100)) "$installer" >"$t/cut.sh"
    check "$part% of the installer" 0.9 "" none -c 'sh <"$1"' sh "$t/cut.sh"
    [ ! -e "$HOME/.local" ] || { echo "FAILED: $part% of the installer left files"; exit 1; }
done
echo "all $tests tests of install.sh passed"
