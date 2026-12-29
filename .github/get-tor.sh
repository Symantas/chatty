#!/bin/bash
# Get the Tor that the tests on Linux run, before they start: torproject.org can take minutes for it, and another try is faster.
# Chatty checks each file of it. Without it, the tests get it themselves.
set -u
version=$(sed -n 's/^pub const VERSION: &str = "\(.*\)";/\1/p' src/tor_bundle.rs)
file=tor-expert-bundle-linux-$(uname -m)-$version.tar.gz
home="target/tmp/data with tor/chatty/tor"
work=$(mktemp -d)
for try in 1 2 3; do
    for site in https://dist.torproject.org/torbrowser https://archive.torproject.org/tor-package-archive/torbrowser; do
        if curl -sSf --max-time 30 -o "$work/$file" "$site/$version/$file" && grep -q "$(sha256sum "$work/$file" | cut -d' ' -f1)" src/tor_bundle.rs; then
            mkdir -p "$home/$version" && chmod 700 "$home" "$home/$version"
            exec tar -xzf "$work/$file" -C "$home/$version" tor
        fi
    done
done
echo "::warning::torproject.org is too slow now: the tests get Tor themselves"
