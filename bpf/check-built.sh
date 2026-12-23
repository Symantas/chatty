#!/bin/sh
# Check that the compiled guard in the repository (src/guard/chatty_guard.bpf.o)
# is what bpf/chatty_guard.bpf.c builds, byte for byte. Needs clang 18 and
# llvm 18, which made it: another version may build a different, equally good
# file. On Debian or Ubuntu: apt-get install clang-18 llvm-18
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
CLANG=${CLANG:-clang-18} LLVM_STRIP=${LLVM_STRIP:-llvm-strip-18} "$here/build.sh" "$out/guard.bpf.o"
if ! cmp "$here/../src/guard/chatty_guard.bpf.o" "$out/guard.bpf.o"; then
    echo "src/guard/chatty_guard.bpf.o is not what bpf/chatty_guard.bpf.c builds: run bpf/build.sh with clang 18 and commit the result" >&2
    exit 1
fi
echo "the compiled guard matches its source"
