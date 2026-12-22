#!/bin/sh
# Install Chatty for the current user, or upgrade it, in one command. (On
# Windows, see install.ps1.) From anywhere:
#
#   curl -fsSL https://raw.githubusercontent.com/Symantas/chatty/main/install.sh | sh
#
# or in a release archive or the source code: ./install.sh
#
# It gets the ready-made program for this computer: the one next to this file
# (in a release archive), else the latest release, downloaded and checked: the
# list of its SHA-256 checksums must be signed with Chatty's key, which is not
# on GitHub. If there is none, it stops and says so. With --source, it builds Chatty instead: from the source next to this
# file, or the newest, downloaded; Rust is installed for you if it is missing
# (in ~/.cargo, with rustup). Then it puts ~/.local/bin on your PATH and, the
# first time, starts Chatty's setup. Nothing outside your home directory is
# touched. It never replaces Chatty with an older version unless you ask, and
# leaves a copy of itself in ~/.local/share/chatty: upgrade with that one, as it
# already has the key to check the next release with.
#
#   --source           build from source
#   --no-modify-path   leave your shell's startup file alone
#   --no-setup         do not start Chatty afterwards
#   --allow-older      replace Chatty even with an older version
#
# Environment: CHATTY_VERSION=v0.3.0 installs that release instead of the
# latest. For a private copy of the repository, log in with GitHub's `gh`
# command first (gh auth login): downloads then go through it.
{ # Read to the end before anything runs: a download cut short does nothing.
set -eu

# The public half of the key that signs releases (RSA, 4096 bits), the same as in
# install.ps1. The private half is kept offline: see "Checks and releases" in
# docs/development.md. While this is empty, no signed release can be installed.
SIGNING_KEY=

# The last release from before they were signed, known by the SHA-256 of its SHA256SUMS
# (GitHub lets nobody change it any more). Remove it once a signed release is out.
UNSIGNED=v0.4.2
UNSIGNED_SUMS=d69427177c42db23565f458b846cf3580287d9b73286739a50a68edda14efa71

REPO=${CHATTY_REPO:-Symantas/chatty}

fail() {
    echo "error: $*" >&2
    exit 1
}
say() { echo "chatty: $*"; }

source_only='' modify_path=yes setup=yes allow_older=''
for option in "$@"; do
    case "$option" in
        --source) source_only=yes ;;
        --no-modify-path) modify_path= ;;
        --no-setup) setup= ;;
        --allow-older) allow_older=yes ;;
        *) fail "unknown option '$option' (the options are --source, --no-modify-path, --no-setup and --allow-older)" ;;
    esac
done

# Chatty is installed for one user, by that user.
[ "$(id -u)" != 0 ] || [ "$(ls -ldn "$HOME/" | awk '{ print $3 }')" = 0 ] || fail "run this as yourself, without sudo: Chatty installs for one user, and $HOME is not root's"

# Run from a file (an archive or the source), or piped into sh (then there is no folder of its own).
case "$0" in
    *install.sh) here=$(cd "$(dirname "$0")" && pwd) ;;
    *) here= ;;
esac

data=${XDG_DATA_HOME:-$HOME/.local/share}/chatty
bin=$HOME/.local/bin
mkdir -p "$data" "$bin"
work=$(mktemp -d "$data/.install.XXXXXX")
trap 'rm -rf "$work"' EXIT

version=${CHATTY_VERSION:-latest}
case "$version" in
    latest) release_url=https://github.com/$REPO/releases/latest/download ;;
    v[0-9]*) release_url=https://github.com/$REPO/releases/download/$version ;;
    *) fail "CHATTY_VERSION must be a release tag such as v0.3.0" ;;
esac
release_url=${CHATTY_RELEASE_URL:-$release_url} # for a mirror, or for testing

# gh, if it is installed and logged in: it can download from a private repository too.
# (It says that it is logged in even when GitHub no longer accepts the login. So where
# it fails, the ordinary download still gets its turn.)
use_gh() { [ -z "${CHATTY_RELEASE_URL:-}" ] && command -v gh >/dev/null 2>&1 && gh auth token >/dev/null 2>&1; }

fetch() { # url file
    if command -v curl >/dev/null 2>&1; then
        curl -fsL --proto '=https' --tlsv1.2 --retry 2 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --https-only -O "$2" "$1"
    else
        fail "neither curl nor wget is installed: install one of them, then run this again"
    fi
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        fail "cannot check the download: neither sha256sum nor shasum is installed"
    fi
}

# The release target for this computer, if releases are built for it.
target() {
    case "$(uname -s)/$(uname -m)" in
        Linux/x86_64 | Linux/amd64) echo x86_64-unknown-linux-musl ;;
        Linux/aarch64 | Linux/arm64) echo aarch64-unknown-linux-musl ;;
        *) return 1 ;;
    esac
}

# The version that the program $1 says it is, such as 0.4.2 (nothing if it does not say).
version_of() { "$1" --version 2>/dev/null </dev/null | sed -n 's/^chatty \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p'; }

older() { # whether version $1 is older than version $2
    awk -v a="$1" -v b="$2" 'BEGIN {
        split(a, x, "."); split(b, y, ".")
        for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 < y[i] + 0)
        exit 1
    }'
}

# Stops unless $work/SHA256SUMS is signed with Chatty's key. Sets $release: the version
# it is for, which is in its first line, so that an older list can't pass for the latest.
check_sums() {
    if [ "$(sha256 "$work/SHA256SUMS")" = "$UNSIGNED_SUMS" ]; then
        release=$UNSIGNED
        return
    fi
    [ -n "$SIGNING_KEY" ] || fail "this installer is too old, or unfinished: it has no key to check that release with. Nothing was installed"
    command -v openssl >/dev/null 2>&1 ||
        fail "cannot check the download's signature: install openssl (on Debian/Ubuntu: sudo apt install openssl; on Fedora: sudo dnf install openssl), then run this again"
    { echo "-----BEGIN PUBLIC KEY-----" && echo "$SIGNING_KEY" | fold -w 64 && echo "-----END PUBLIC KEY-----"; } >"$work/key.pem"
    [ -f "$work/SHA256SUMS.sig" ] || fail "the release's signature could not be downloaded: not installed. Try again later; if it stays so, the release is not genuine"
    openssl dgst -sha256 -verify "$work/key.pem" -signature "$work/SHA256SUMS.sig" "$work/SHA256SUMS" >/dev/null 2>&1 ||
        fail "the release is not signed with Chatty's key: not installed. Someone may have tampered with it. Please report it: https://github.com/$REPO/security/advisories/new"
    release=$(sed -n '1s/^# Chatty \(v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p' "$work/SHA256SUMS")
    [ -n "$release" ] || fail "the release's signed list does not say which version it is for: not installed"
}

# The release's program for this computer, into $1, checked against the release's
# signed SHA256SUMS. Fails (quietly) if it cannot be downloaded.
download() {
    name=chatty-$(target)
    tag=$version
    [ "$tag" != latest ] || tag=
    # shellcheck disable=SC2086 # no tag: the latest release
    if ! use_gh || ! gh release download $tag --repo "$REPO" --dir "$work" --pattern "$name.tar.gz" --pattern SHA256SUMS --pattern SHA256SUMS.sig 2>/dev/null; then
        rm -f "$work/SHA256SUMS.sig"
        fetch "$release_url/$name.tar.gz" "$work/$name.tar.gz" && fetch "$release_url/SHA256SUMS" "$work/SHA256SUMS" || return 1
        fetch "$release_url/SHA256SUMS.sig" "$work/SHA256SUMS.sig" || true # without it, check_sums stops
    fi
    check_sums
    [ "$version" = latest ] || [ "$version" = "$release" ] || fail "asked for $version, but got $release: not installed"
    expected=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")
    if [ -z "$expected" ] || [ "$expected" != "$(sha256 "$work/$name.tar.gz")" ]; then
        fail "the download of $name.tar.gz does not match its SHA-256 checksum: not installed. Try again later"
    fi
    # (set -e does not apply inside a function called as a condition: check each step.)
    tar -xzf "$work/$name.tar.gz" -C "$work" && cp "$work/$name/chatty" "$1" || return 1
    [ "v$(version_of "$1")" = "$release" ] || fail "the program in release $release does not run on this computer, or is another version: not installed"
    installer=$work/$name/install.sh
}

# The source code: the one next to this file, or downloaded.
source_dir() {
    if [ -n "$here" ] && [ -f "$here/Cargo.toml" ]; then
        echo "$here"
        return
    fi
    ref=refs/heads/main
    [ "$version" = latest ] || ref=refs/tags/$version
    say "downloading the source code ..." >&2
    if ! use_gh || ! gh api "repos/$REPO/tarball/$ref" >"$work/source.tar.gz" 2>/dev/null; then
        fetch "https://codeload.github.com/$REPO/tar.gz/$ref" "$work/source.tar.gz" ||
            fail "could not download the source code of $REPO (for a private repository, log in with 'gh auth login' first)"
    fi
    mkdir "$work/source"
    tar -xzf "$work/source.tar.gz" -C "$work/source" --strip-components 1 || fail "the downloaded source code is damaged"
    echo "$work/source"
}

# cargo, installing Rust (for you only, in ~/.cargo) if it is missing.
find_cargo() {
    for cargo in "${CARGO:-}" cargo "$HOME/.cargo/bin/cargo"; do
        if [ -n "$cargo" ] && command -v "$cargo" >/dev/null 2>&1; then
            echo "$cargo"
            return
        fi
    done
    say "installing Rust, which builds Chatty (for you only, into ~/.cargo; 'rustup self uninstall' removes it) ..." >&2
    fetch https://static.rust-lang.org/rustup/rustup-init.sh "$work/rustup.sh" || fail "could not download Rust's installer (rustup, from static.rust-lang.org)"
    sh "$work/rustup.sh" -y --profile minimal --no-modify-path >&2 || fail "Rust's installer failed (see above)"
    echo "$HOME/.cargo/bin/cargo"
}

build() { # into $1
    src=$(source_dir)
    cargo=$(find_cargo)
    say "building Chatty with $("$cargo" --version) (the first time takes a few minutes) ..."
    # Cargo.lock pins every dependency and its checksum: a tampered download is refused.
    CARGO_TARGET_DIR=$data/build "$cargo" build --release --locked --manifest-path "$src/Cargo.toml" ||
        fail "the build failed (see above). Chatty needs Rust 1.89 or newer ('rustup update' upgrades it) and a C compiler (on Debian/Ubuntu: sudo apt install build-essential; on Fedora: sudo dnf install gcc; on macOS: xcode-select --install)."
    cp "$data/build/release/chatty" "$1"
}

# --- get the program -------------------------------------------------------------------

# Never without being asked: a build runs newer code than any release, which no signature covers, and may install Rust.
from_source="To build Chatty from its newest source code instead (it is not signed, and this installs Rust in ~/.cargo if you do not have it), add --source:
    curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sh -s -- --source"

if [ "$(uname -s)" = Darwin ] && [ -n "$source_only" ]; then
    say "warning: macOS is deprecated. Chatty is not tested on it; this builds it as it stands, without fixes for macOS."
fi

new=$work/chatty
installer= # the one that came with the program
if [ -z "$source_only" ] && [ -n "$here" ] && [ -f "$here/chatty" ] && [ ! -f "$here/Cargo.toml" ]; then
    say "installing the ready-made Chatty from $here"
    cp "$here/chatty" "$new"
    installer=$here/install.sh
elif [ -n "$source_only" ]; then
    build "$new"
elif ! target >/dev/null; then
    fail "there is no ready-made Chatty for this computer ($(uname -s) on $(uname -m)). $from_source"
else
    say "downloading Chatty ($version) for this computer ..."
    download "$new" || fail "could not download Chatty: nothing was installed. Check your internet connection (or $release_url), then run this again."
    say "downloaded $release, and it is genuine"
fi
chmod 755 "$new"
"$new" --version >/dev/null 2>&1 || fail "the program does not run on this computer"
installed=
if [ -e "$bin/chatty" ]; then
    installed=$(version_of "$bin/chatty")
    [ -n "$installed" ] || say "the Chatty you have does not say its version, so this may be an older one: $("$new" --version)"
fi
if [ -n "$installed" ] && [ -z "$allow_older" ] && older "$(version_of "$new")" "$installed"; then
    fail "this is Chatty $(version_of "$new"), older than the $installed you have: not installed. If you do want the older one, add --allow-older"
fi

# Replace the program in one step, never writing through an old link (Chatty
# 0.1, in Python, put a link to its environment here).
locked=
[ "$(readlink "$bin/chatty" 2>/dev/null)" != /usr/local/bin/chatty ] || locked=yes
tmp=$(mktemp "$bin/.chatty.XXXXXX")
cp "$new" "$tmp"
chmod 755 "$tmp"
mv -f "$tmp" "$bin/chatty"
rm -rf "$data/venv" # Chatty 0.1's Python environment, if there is one
say "installed $("$bin/chatty" --version) as $bin/chatty"
if [ -n "$locked" ]; then # with 'chatty guard lock' or 'guard install': this version goes there too
    "$bin/chatty" guard lock --yes </dev/null ||
        say "the locked Chatty is still the old version. This one works, but is not locked: run $bin/chatty guard lock"
fi

# Keep the installer that came with it, if it can check the next release.
if [ -n "$installer" ] && grep -q '^SIGNING_KEY=.' "$installer" 2>/dev/null; then
    cp "$installer" "$work/install.sh"
    chmod 755 "$work/install.sh"
    mv -f "$work/install.sh" "$data/install.sh"
    say "to upgrade later, run: sh $data/install.sh"
fi

# --- PATH ------------------------------------------------------------------------------

restart=
case ":$PATH:" in
    *":$bin:"*) ;;
    *)
        case "${SHELL:-}" in # the file a new terminal of your shell reads
            */zsh) rc=$HOME/.zshrc ;;
            */bash) [ "$(uname -s)" = Darwin ] && rc=$HOME/.bash_profile || rc=$HOME/.bashrc ;;
            */fish) rc=$HOME/.config/fish/conf.d/chatty.fish ;;
            *) rc=$HOME/.profile ;;
        esac
        case "$rc" in
            *.fish) line='fish_add_path -g "$HOME/.local/bin"' ;;
            *) line='export PATH="$HOME/.local/bin:$PATH"' ;;
        esac
        if [ -z "$modify_path" ]; then
            say "$bin is not on your PATH. Add it with this line in $rc:"
            echo "    $line"
        elif [ -f "$rc" ] && grep -qF "$line" "$rc"; then
            restart=yes # added before: this terminal was opened before that
        else
            mkdir -p "$(dirname "$rc")"
            printf '\n# Chatty (added by its installer)\n%s\n' "$line" >>"$rc"
            say "added $bin to your PATH in $rc"
            restart=yes
        fi
        ;;
esac

# --- first start -----------------------------------------------------------------------

# A terminal to talk to: when piped into sh, the standard input is the script itself.
if [ -n "$setup" ] && [ ! -e "${CHATTY_HOME:-$HOME/.chatty}/identity.key" ] && (: </dev/tty) 2>/dev/null; then
    echo
    say "starting Chatty. From now on, start it with: chatty"
    [ -z "$restart" ] || say "(in a new terminal; in this one: $bin/chatty)"
    echo
    exec "$bin/chatty" </dev/tty
fi
if [ -n "$restart" ]; then
    say "done. Open a new terminal and type: chatty (or right now: $bin/chatty)"
else
    say "done. Start with: chatty"
fi
exit
}
