#!/bin/sh
# Test Chatty's kernel guard for real: in a virtual machine whose kernel has BPF
# LSM on, as most computers' kernels do not. The machine sees this computer's
# files, but cannot change them.
#
# Needs root, to read the kernel's file, and on Debian or Ubuntu:
#   apt-get install --no-install-recommends virtme-ng qemu-system-x86 linux-image-virtual zstd udev
#
# Usage: sudo .github/guard-in-vm.sh TESTS CHATTY
#   (TESTS: the unit tests, as built by cargo test --lib; CHATTY: the program itself)
set -eu

if [ "$1" = --inside ]; then # the machine runs this same script
    [ -e /sys/kernel/security/lsm ] || mount -t securityfs securityfs /sys/kernel/security
    [ "$(stat -f -c %T /sys/fs/bpf)" = bpf_fs ] || mount -t bpf bpf /sys/fs/bpf
    echo "kernel $(uname -r), security modules: $(cat /sys/kernel/security/lsm)"
    # The guard knows a program by its file: test a copy on a file system of the machine's own.
    mkdir -p /tmp/guard
    mount -t tmpfs tmpfs /tmp/guard
    cp "$2" /tmp/guard/tests
    # CHATTY_GUARD_REQUIRED: what cannot be tested there fails, instead of being skipped.
    CHATTY_GUARD_REQUIRED=1 /tmp/guard/tests --exact \
        guard::tests::linux::the_kernel_guard_stops_root_reading_chattys_memory --nocapture
    # As a user has it: Chatty in the home folder, moved by 'guard install' to where only root can change it.
    export HOME=/tmp/guard/home CHATTY_NO_KEYRING=1
    installed=$HOME/.local/bin/chatty
    mount -t tmpfs -o mode=755 tmpfs /usr/local/bin
    mkdir -p "$HOME/.local/bin"
    cp "$3" "$installed"
    chown -R 65534 "$HOME"
    "$installed" guard install --yes
    [ "$(readlink "$installed")" = /usr/local/bin/chatty ]
    [ "$(stat -c '%u %a' /usr/local/bin/chatty /usr/local/bin/chatty.sums | tr '\n' ' ')" = '0 711 0 644 ' ]
    [ "$(ls -A /usr/local/bin | tr '\n' ' ')" = 'chatty chatty.sums ' ]
    cmp "$3" /usr/local/bin/chatty
    "$installed" guard | grep 'Kernel guard (ring 0): on'
    "$installed" guard remove --yes
    "$installed" guard | grep 'Kernel guard (ring 0): off'
    echo "the guard was tested"
    exit
fi

self=$(realpath "$0")
program=$(realpath "$1")
chatty=$(realpath "$2")
kernel=$(ls /boot/vmlinuz-*-generic | sort -V | tail -n 1)
out=$(mktemp)
trap 'rm -f "$out"' EXIT
# (script: virtme-ng wants a terminal, which a CI job does not have.)
script -qec "virtme-ng --run $kernel --user root --memory 2G --append lsm=lockdown,capability,yama,bpf \
    --exec '$self --inside $program $chatty'" /dev/null </dev/null 2>&1 | tr -d '\r' | tee "$out"
# Not judged by an exit status: a machine that did not start must not pass.
grep -q '^the guard was tested' "$out" && grep -q '1 passed' "$out"
