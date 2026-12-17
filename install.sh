#!/bin/sh
# Install Chatty for the current user, or upgrade it: run this again.
# (On Windows, double-click install.bat instead.)
#
#   ./install.sh
#
# Chatty is built from this folder with Rust's cargo, using exactly the
# dependency versions and checksums in Cargo.lock (--locked), and the `chatty`
# program is copied into ~/.local/bin. Builds are kept in
# ~/.local/share/chatty/build, so an upgrade only rebuilds what changed.
# Nothing outside your home directory is touched.
set -eu

fail() {
    echo "error: $*" >&2
    exit 1
}

here=$(cd "$(dirname "$0")" && pwd)
[ $# -eq 0 ] || fail "unknown option '$1' (install.sh has none)"

cargo=${CARGO:-cargo}
command -v "$cargo" >/dev/null 2>&1 || [ ! -x "$HOME/.cargo/bin/cargo" ] || cargo=$HOME/.cargo/bin/cargo
command -v "$cargo" >/dev/null 2>&1 ||
    fail "Chatty is built with Rust, and 'cargo' was not found. Install Rust from https://rustup.rs (one command), open a new terminal, then run install.sh again."

data=${XDG_DATA_HOME:-$HOME/.local/share}/chatty
bin=$HOME/.local/bin

echo "Building Chatty with $("$cargo" --version) (the first time takes a few minutes) ..."
mkdir -p "$data" "$bin"
# Cargo.lock pins every dependency and its checksum: a tampered download is refused.
CARGO_TARGET_DIR=$data/build "$cargo" build --release --locked --manifest-path "$here/Cargo.toml" ||
    fail "the build failed (see above). Chatty needs Rust 1.89 or newer ('rustup update' upgrades it) and a C compiler (on Debian/Ubuntu: sudo apt install build-essential; on macOS: xcode-select --install)."

# Replace the program in one step, never writing through an old link: Chatty
# 0.1 (in Python) put a link to its environment here.
tmp=$(mktemp "$bin/.chatty.XXXXXX")  # a new file of our own, never one someone put there
cp "$data/build/release/chatty" "$tmp"
chmod 755 "$tmp"
mv -f "$tmp" "$bin/chatty"
rm -rf "$data/venv"  # Chatty 0.1's Python environment, if there is one
echo "Installed: $bin/chatty"

case ":$PATH:" in
    *":$bin:"*)
        echo "Done. Start with: chatty"
        ;;
    *)
        case "${SHELL:-}" in  # the file a new terminal of your shell reads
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
