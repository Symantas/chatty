#!/bin/sh
# Install Chatty for the current user, or upgrade it, in one command. (On
# Windows, see install.ps1.) From anywhere:
#
#   curl -fsSL https://raw.githubusercontent.com/Symantas/chatty/main/install.sh | sh
#
# or in a release archive or the source code: ./install.sh
#
# It gets the ready-made program for this computer: the one next to this file
# (in a release archive), else the latest release, downloaded and checked
# against the release's SHA-256 checksums. If there is none, it stops and says
# so. With --source, it builds Chatty instead: from the source next to this
# file, or the newest, downloaded; Rust is installed for you if it is missing
# (in ~/.cargo, with rustup). Then it puts ~/.local/bin on your PATH and, the
# first time, starts Chatty's setup. Nothing outside your home directory is
# touched. It never replaces Chatty with an older version unless you ask.
#
# A locked Chatty ('chatty guard on') upgrades itself, with your password: it asks
# GitHub which SHA-256 the new program must have, and puts it in its place. The new one
# is never run from your folders, where another program could have changed it.
#
#   --source           build from source
#   --no-modify-path   leave your shell's startup file alone
#   --no-setup         do not start Chatty afterwards
#   --allow-older      replace Chatty even with an older version
#   --allow-elsewhere  replace a locked Chatty even with a program that is not one of its
#                      releases on GitHub (also: when it can't ask GitHub)
#
# Environment: CHATTY_VERSION=v0.3.0 installs that release instead of the
# latest. For a private copy of the repository, log in with GitHub's `gh`
# command first (gh auth login): downloads then go through it.
{ # Read to the end before anything runs: a download cut short does nothing.
set -eu

REPO=${CHATTY_REPO:-Symantas/chatty}

fail() {
    echo "error: $*" >&2
    exit 1
}
say() { echo "chatty: $*"; }

source_only='' modify_path=yes setup=yes allow_older='' allow_elsewhere=''
for option in "$@"; do
    case "$option" in
        --source) source_only=yes ;;
        --no-modify-path) modify_path= ;;
        --no-setup) setup= ;;
        --allow-older) allow_older=yes ;;
        --allow-elsewhere) allow_elsewhere=yes ;;
        *) fail "unknown option '$option' (the options are --source, --no-modify-path, --no-setup, --allow-older and --allow-elsewhere)" ;;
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

# The version written in the program $1, such as 0.8.0 (nothing before that): read, not run.
written_version() {
    # (grep is quick; one that knows no -a or -o leaves it to the others)
    if LC_ALL=C grep -aoE 'chatty-version=[0-9]+[.][0-9]+[.][0-9]+;' "$1" 2>/dev/null | head -n 1 | sed 's/.*=//; s/;$//' | grep .; then return; fi
    LC_ALL=C tr -c '0-9a-z.=;-' '\n' <"$1" | LC_ALL=C sed -n 's/^.*chatty-version=\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\);.*$/\1/p' | head -n 1
}

# The version of the program $1, which may be run (nothing if it does not say).
version_of() {
    written=$(written_version "$1" 2>/dev/null)
    if [ -n "$written" ]; then echo "$written"
    else "$1" --version 2>/dev/null </dev/null | sed -n 's/^chatty \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p'; fi
}

# The version of the locked program $1. Only root may read it (since 0.8), so it is asked: only root can have changed it.
locked_version() { if [ -r "$1" ]; then written_version "$1"; else version_of "$1"; fi; }

older() { # whether version $1 is older than version $2
    awk -v a="$1" -v b="$2" 'BEGIN {
        split(a, x, "."); split(b, y, ".")
        for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 < y[i] + 0)
        exit 1
    }'
}

# The release's program for this computer, into $1, checked against the release's
# SHA256SUMS, and what its SHA-256 must be into $program_sum. The list stays in this
# script, never in a file. Fails (quietly) if it cannot be downloaded.
download() {
    name=chatty-$(target)
    tag=$version
    [ "$tag" != latest ] || tag=
    # shellcheck disable=SC2086 # no tag: the latest release
    if ! use_gh || ! gh release download $tag --repo "$REPO" --dir "$work" --pattern "$name.tar.gz" 2>/dev/null ||
        ! sums=$(gh release download $tag --repo "$REPO" --pattern SHA256SUMS --output - 2>/dev/null); then
        fetch "$release_url/$name.tar.gz" "$work/$name.tar.gz" && sums=$(fetch "$release_url/SHA256SUMS" -) || return 1
    fi
    expected=$(listed "$name.tar.gz")
    program_sum=$(listed "$name/chatty")
    if [ -z "$expected" ] || [ "$expected" != "$(sha256 "$work/$name.tar.gz")" ]; then
        fail "the download of $name.tar.gz does not match its SHA-256 checksum: not installed. Try again later, or build from source: add --source"
    fi
    # (set -e does not apply inside a function called as a condition: check each step.)
    tar -xzf "$work/$name.tar.gz" -C "$work" && cp "$work/$name/chatty" "$1" || return 1
    [ -z "$program_sum" ] || [ "$program_sum" = "$(sha256 "$1")" ] || fail "the program in $name.tar.gz does not match its SHA-256 checksum: not installed"
}

# What $sums has for the file $1.
listed() { printf '%s\n' "$sums" | awk -v f="$1" '$2 == f || $2 == "*" f { print $1 }'; }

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

# Never without being asked: a build runs newer code than any release, and may install Rust.
from_source="To build Chatty from its newest source code instead (this installs Rust in ~/.cargo if you do not have it), add --source:
    curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sh -s -- --source"

if [ "$(uname -s)" = Darwin ] && [ -n "$source_only" ]; then
    say "warning: macOS is deprecated. Chatty is not tested on it; this builds it as it stands, without fixes for macOS."
fi

# Locked: there is a program that only an administrator can change, and what starts Chatty leads to it.
locked=/usr/local/bin/chatty
if [ ! -f "$locked" ]; then
    [ "$(readlink "$bin/chatty" 2>/dev/null)" != "$locked" ] ||
        say "warning: Chatty was locked here, but its locked program $locked is gone. To lock this one, run once it is installed: chatty guard on"
    locked=
elif [ "$(readlink "$bin/chatty" 2>/dev/null)" != "$locked" ]; then
    if [ -z "$(locked_version "$locked")" ]; then
        locked= # from before 0.8, or no Chatty at all: what you start is another one
    elif [ -e "$bin/chatty" ]; then
        say "warning: there is a locked Chatty, $locked, but $bin/chatty was another program. If you did not put it there, something on this computer replaced it. This makes it lead to the locked one again"
    fi
fi

# Any program of yours can set these two, and the checksums come from there too.
elsewhere=
[ -z "${CHATTY_REPO:-}" ] || elsewhere="the variable CHATTY_REPO has this install the Chatty of $CHATTY_REPO"
[ -z "${CHATTY_RELEASE_URL:-}" ] || elsewhere="the variable CHATTY_RELEASE_URL has this install the Chatty from $CHATTY_RELEASE_URL"
if [ -n "$elsewhere" ]; then
    [ -z "$locked" ] || [ -n "$allow_elsewhere" ] || fail "$elsewhere, in place of your locked one. If you did not set that, unset it. If you did, add --allow-elsewhere"
    say "warning: $elsewhere. If you did not set that, stop this and unset it"
fi

new=$work/chatty program_sum=
if [ -z "$source_only" ] && [ -n "$here" ] && [ -f "$here/chatty" ] && [ ! -f "$here/Cargo.toml" ]; then
    say "installing the ready-made Chatty from $here"
    cp "$here/chatty" "$new"
elif [ -n "$source_only" ]; then
    build "$new"
elif ! target >/dev/null; then
    fail "there is no ready-made Chatty for this computer ($(uname -s) on $(uname -m)). $from_source"
else
    say "downloading Chatty ($version) for this computer ..."
    download "$new" || fail "could not download Chatty: nothing was installed. Check your internet connection (or $release_url), then run this again. $from_source"
    say "downloaded, and its checksum matches"
fi
chmod 755 "$new"
[ -n "$program_sum" ] || [ -z "$locked" ] || program_sum=$(sha256 "$new")
if [ -n "$locked" ]; then
    version_new=$(written_version "$new") # not run: it is in your folder
    [ -n "$version_new" ] || [ -n "$allow_older" ] || fail "the new program does not say its version, so it may be older than yours: not installed. If you do want it, add --allow-older"
else
    "$new" --version >/dev/null 2>&1 || fail "the program does not run on this computer"
    version_new=$(version_of "$new")
fi
installed=
start=${locked:-$bin/chatty}
if [ -e "$start" ]; then
    installed=$(version_of "$start")
    [ -n "$installed" ] || say "the Chatty you have does not say its version, so this may be an older one: $version_new"
fi
if [ -n "$installed" ] && [ -z "$allow_older" ] && older "$version_new" "$installed"; then
    fail "this is Chatty $version_new, older than the $installed you have: not installed. If you do want the older one, add --allow-older"
fi

rm -rf "$data/venv" # Chatty 0.1's Python environment, if there is one
if [ -n "$locked" ] && "$locked" guard upgrade --help >/dev/null 2>&1 </dev/null; then
    # (what you built here is in no release)
    [ -z "$source_only" ] || allow_elsewhere=yes
    "$locked" guard upgrade ${allow_elsewhere:+--allow-elsewhere} ${allow_older:+--allow-older} "$new" "$program_sum" </dev/null ||
        fail "the locked Chatty is still the old version (see above)"
    if [ "$(readlink "$bin/chatty" 2>/dev/null)" != "$locked" ]; then
        rm -f "$bin/chatty"
        ln -s "$locked" "$bin/chatty"
    fi
    say "installed $("$locked" --version) as $locked"
else
    # Replace the program in one step, never writing through an old link (Chatty
    # 0.1, in Python, put a link to its environment here).
    tmp=$(mktemp "$bin/.chatty.XXXXXX")
    cp "$new" "$tmp"
    chmod 755 "$tmp"
    mv -f "$tmp" "$bin/chatty"
    say "installed $("$bin/chatty" --version) as $bin/chatty"
    [ -z "$locked" ] || say "your locked Chatty is from before 0.8 and can't upgrade itself. To lock this one in its place, run once: $bin/chatty guard lock"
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
