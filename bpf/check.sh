#!/bin/sh
# Test the kernel guard on this kernel with libbpf (needs root, clang, libbpf-dev):
# builds bpf/chatty_guard.bpf.c with its test-only tracepoint and runs bpf/check.c.
# For kernels where `cargo test` must skip the guard test because they refuse
# LSM programs; where they are allowed, `cargo test` tests the real thing.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
clang -O2 -g -target bpf -mcpu=v3 -Wall -Werror -DCHATTY_GUARD_CHECK \
    -c "$here/chatty_guard.bpf.c" -o "$out/guard.bpf.o"
cc -O2 -Wall -Werror "$here/check.c" -o "$out/check" -lbpf
"$out/check" "$out/guard.bpf.o"
