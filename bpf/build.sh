#!/bin/sh
# Rebuild the kernel guard that Chatty embeds (src/guard/chatty_guard.bpf.o).
# Needs clang with the BPF target (clang 14 or newer). No kernel headers needed:
# the program carries its own definitions and is relocated (CO-RE) at load time.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
clang -O2 -g -target bpf -mcpu=v3 -Wall -Werror "$@" \
    -c "$here/chatty_guard.bpf.c" -o "$here/../src/guard/chatty_guard.bpf.o"
# Keep the BTF (needed) but drop DWARF line info, which only makes the file bigger.
llvm-strip -g "$here/../src/guard/chatty_guard.bpf.o"
echo "built src/guard/chatty_guard.bpf.o"
