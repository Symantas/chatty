#!/bin/sh
# Install Chatty for the current user, or upgrade it: run this again.
# (On Windows, double-click install.bat instead.)
#
#   ./install.sh             Chatty and its hash-pinned dependencies,
#                            OS keyring support (rollback protection) included
#
# Everything goes into ~/.local/share/chatty/venv; the `chatty` command is
# linked into ~/.local/bin. Nothing outside your home directory is touched.
set -eu

fail() {
    echo "error: $*" >&2
    exit 1
}

here=$(cd "$(dirname "$0")" && pwd)
lock="$here/requirements.lock"
case "${1:-}" in
    "" | --keyring) ;;  # keyring support used to be optional: --keyring is still accepted
    *) fail "unknown option '$1' (install.sh has none; --keyring is no longer needed)" ;;
esac

python=${PYTHON:-python3}
command -v "$python" >/dev/null 2>&1 ||
    fail "Chatty needs Python 3.10 or newer, and '$python' was not found. Install Python 3 first."
"$python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' ||
    fail "Chatty needs Python 3.10 or newer; '$python' is $("$python" -V 2>&1)."

data=${XDG_DATA_HOME:-$HOME/.local/share}/chatty
venv=$data/venv
bin=$HOME/.local/bin

echo "Installing Chatty into $venv ..."
mkdir -p "$data"
# --clear: an upgrade starts from a fresh environment with exactly the pinned packages.
"$python" -m venv --clear "$venv" ||
    fail "could not create a Python virtual environment (on Debian/Ubuntu: sudo apt install python3-venv)"
pip() {
    "$venv/bin/python" -m pip --disable-pip-version-check --quiet "$@"
}
# Every dependency must match a hash in the lock file, so a tampered download is refused.
pip install --require-hashes -r "$lock"
# Build Chatty with the pinned setuptools just installed, not a freshly downloaded one,
# from a clean copy: nothing is written into (or reused from) this directory.
src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
cp -R "$here/chatty" "$here/pyproject.toml" "$here/README.md" "$src/"
pip install --no-deps --no-build-isolation "$src"

mkdir -p "$bin"
ln -sf "$venv/bin/chatty" "$bin/chatty"
ln -sf "$venv/bin/chatty-relay" "$bin/chatty-relay"  # this computer as the always-on relay
echo "Installed: $bin/chatty (and $bin/chatty-relay)"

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
