#!/bin/sh
# A stand-in for the `tor` program (CHATTY_TOR), for tests/cli.rs. Its onion
# address is $CHATTY_TEST_ONION. It notes the address's port in the folder
# $CHATTY_TEST_TOR, where the stand-in network (fake_tor.rs) finds it, and names
# that network's SOCKS port, $CHATTY_TEST_SOCKS, as its own.
[ "$1" != --version ] || { echo 'Tor version 0.4.9.18.'; exit; }
socks=0
keys=
while [ $# -gt 0 ]; do
    case "$1" in
        --SocksPort) socks=$2 ;;
        --HiddenServiceDir) keys=$2 ;;
        --HiddenServicePort) port=${2##*:} ;;
    esac
    shift
done
if [ -n "$keys" ]; then
    # Who may find the service, one to a line. Without anyone it would be public, which the real Tor allows.
    cat "$keys"/authorized_clients/*.auth 2>/dev/null | sed 's/descriptor:/\ndescriptor:/g' | grep . > "$CHATTY_TEST_TOR/$CHATTY_TEST_ONION.clients" || {
        echo '[err] nobody is authorized: this onion service would be public'
        exit 1
    }
    echo "$CHATTY_TEST_ONION" > "$keys/hostname"
    echo "$port" > "$CHATTY_TEST_TOR/$CHATTY_TEST_ONION.new"
    mv "$CHATTY_TEST_TOR/$CHATTY_TEST_ONION.new" "$CHATTY_TEST_TOR/$CHATTY_TEST_ONION"
else
    rm -f "$CHATTY_TEST_TOR/$CHATTY_TEST_ONION" # no onion service: nobody is there any more
fi
[ "$socks" = 0 ] || echo "[notice] Opened Socks listener connection (ready) on 127.0.0.1:$CHATTY_TEST_SOCKS"
echo "[notice] Bootstrapped 100% (done): Done"
exec sleep 120
