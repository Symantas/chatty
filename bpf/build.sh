#!/bin/sh
# Rebuild the kernel guard that Chatty embeds (src/guard/chatty_guard.bpf.o), or
# build it into the file named as argument.
# Needs clang with the BPF target (clang 14 or newer). No kernel headers needed:
# the program carries its own definitions and is relocated (CO-RE) at load time.
# Commit what clang 18 builds: CI rebuilds it and compares (bpf/check-built.sh).
# CLANG and LLVM_STRIP name other versions of the tools.
set -eu
case "${1:-}" in
    '') out=$(cd "$(dirname "$0")/../src/guard" && pwd)/chatty_guard.bpf.o ;;
    /*) out=$1 ;;
    *) out=$PWD/$1 ;;
esac
# From this folder and by its bare name, with a fixed name for the folder: the
# file records both, and must come out the same wherever the repository is.
cd "$(dirname "$0")"
"${CLANG:-clang}" -O2 -g -target bpf -mcpu=v3 -Wall -Werror -ffile-compilation-dir=/chatty/bpf \
    -c chatty_guard.bpf.c -o "$out"
# Keep the BTF (needed) but drop DWARF line info, which only makes the file bigger.
"${LLVM_STRIP:-llvm-strip}" -g "$out"
echo "built $out"
