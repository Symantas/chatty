#!/bin/sh
# Install Chatty for the current user, or upgrade it: run this again.
# (On Windows, double-click install.bat instead.)
#
#   ./install.sh            the ready-made program: the one next to this file
#                           (in a release archive), else the latest release
#                           for this computer, checked against its SHA-256;
#                           if there is none, build from source
#   ./install.sh --source   always build from source (needs Rust)
#
# The program is copied into ~/.local/bin. A source build uses Rust's cargo
# with exactly the dependency versions and checksums in Cargo.lock (--locked),
# and is kept in ~/.local/share/chatty/build, so an upgrade only rebuilds what
# changed. Nothing outside your home directory is touched.
set -eu

REPO=Symantas/chatty

fail() {
    echo "error: $*" >&2
    exit 1
}

here=$(cd "$(dirname "$0")" && pwd)
source_only=
case "${1:-}" in
    "") ;;
    --source) source_only=yes ;;
    *) fail "unknown option '$1' (the only option is --source)" ;;
esac
[ $# -le 1 ] || fail "too many options"

data=${XDG_DATA_HOME:-$HOME/.local/share}/chatty
bin=$HOME/.local/bin
mkdir -p "$data" "$bin"

# The release target for this computer, if releases are built for it.
target() {
    case "$(uname -s)/$(uname -m)" in
        Linux/x86_64 | Linux/amd64) echo x86_64-unknown-linux-musl ;;
        Linux/aarch64 | Linux/arm64) echo aarch64-unknown-linux-musl ;;
        Darwin/x86_64) echo x86_64-apple-darwin ;;
        Darwin/arm64) echo aarch64-apple-darwin ;;
        *) return 1 ;;
    esac
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        return 1
    fi
}

fetch() { # url file
    if command -v curl >/dev/null 2>&1; then
        curl -fsL --proto '=https' --tlsv1.2 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --https-only -O "$2" "$1"
    else
        return 1
    fi
}

# Download the latest release for this computer into $1, checked against the
# release's SHA256SUMS. Fails quietly if there is none (or no network).
download() {
    name=chatty-$(target) || return 1
    base=https://github.com/$REPO/releases/latest/download
    work=$(mktemp -d "$data/.download.XXXXXX")
    if ! fetch "$base/$name.tar.gz" "$work/$name.tar.gz" || ! fetch "$base/SHA256SUMS" "$work/SHA256SUMS"; then
        rm -rf "$work"
        return 1
    fi
    expected=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")
    actual=$(sha256 "$work/$name.tar.gz") || { rm -rf "$work"; return 1; }
    if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
        rm -rf "$work"
        fail "the download of $name.tar.gz does not match its SHA-256 checksum: not installed. Try again later, or build from source with: ./install.sh --source"
    fi
    # (set -e does not apply inside a function called as a condition: check each step.)
    if ! tar -xzf "$work/$name.tar.gz" -C "$work" || ! cp "$work/$name/chatty" "$1"; then
        rm -rf "$work"
        return 1
    fi
    rm -rf "$work"
}

build() { # into $1
    [ -f "$here/Cargo.toml" ] ||
        fail "there is no ready-made Chatty for this computer, and no source code next to install.sh. Get the source (git clone https://github.com/$REPO), then run ./install.sh --source in it."
    cargo=${CARGO:-cargo}
    command -v "$cargo" >/dev/null 2>&1 || [ ! -x "$HOME/.cargo/bin/cargo" ] || cargo=$HOME/.cargo/bin/cargo
    command -v "$cargo" >/dev/null 2>&1 ||
        fail "there is no ready-made Chatty for this computer, so it is built with Rust, and 'cargo' was not found. Install Rust from https://rustup.rs (one command), open a new terminal, then run install.sh again."
    echo "Building Chatty with $("$cargo" --version) (the first time takes a few minutes) ..."
    # Cargo.lock pins every dependency and its checksum: a tampered download is refused.
    CARGO_TARGET_DIR=$data/build "$cargo" build --release --locked --manifest-path "$here/Cargo.toml" ||
        fail "the build failed (see above). Chatty needs Rust 1.89 or newer ('rustup update' upgrades it) and a C compiler (on Debian/Ubuntu: sudo apt install build-essential; on macOS: xcode-select --install)."
    cp "$data/build/release/chatty" "$1"
}

# A new file of our own, never one someone put there; it replaces the program in one step below.
tmp=$(mktemp "$bin/.chatty.XXXXXX")
trap 'rm -f "$tmp"' EXIT
if [ -z "$source_only" ] && [ -f "$here/chatty" ] && [ ! -f "$here/Cargo.toml" ]; then
    echo "Installing the ready-made Chatty from $here ..."
    cp "$here/chatty" "$tmp"
elif [ -z "$source_only" ] && echo "Downloading the latest Chatty ..." && download "$tmp"; then
    echo "Downloaded and checked."
else
    [ -n "$source_only" ] || echo "No ready-made Chatty to download for this computer."
    build "$tmp"
fi
chmod 755 "$tmp"
# Never writing through an old link: Chatty 0.1 (in Python) put a link to its environment here.
mv -f "$tmp" "$bin/chatty"
trap - EXIT
rm -rf "$data/venv" # Chatty 0.1's Python environment, if there is one
echo "Installed: $bin/chatty ($("$bin/chatty" --version 2>/dev/null || echo chatty))"

case ":$PATH:" in
    *":$bin:"*)
        echo "Done. Start with: chatty"
        ;;
    *)
        case "${SHELL:-}" in # the file a new terminal of your shell reads
            */zsh) rc="~/.zshrc" ;;
            */bash) rc="~/.bashrc" ;;
            *) rc="~/.profile" ;;
        esac
        echo
        echo "$bin is not on your PATH yet. Add it, then open a new terminal:"
        echo "    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> $rc"
        echo "Or start Chatty right away with: $bin/chatty"
        ;;
esac
