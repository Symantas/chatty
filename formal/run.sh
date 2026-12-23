#!/bin/sh
# Prove the models of the login and the handshake with ProVerif, and check that
# the weakened ones fail just where they should. See README.md here.
#
#   formal/run.sh            (PROVERIF=path/to/proverif if it is not on your PATH)
#
# As many models at once as there are processors (JOBS=2 for two).
set -eu
cd "$(dirname "$0")"
proverif=${PROVERIF:-proverif}
limit=${LIMIT:-900} # seconds for one model
command -v "$proverif" >/dev/null || { echo "ProVerif was not found: see formal/README.md" >&2; exit 2; }
command -v m4 >/dev/null || { echo "m4 was not found" >&2; exit 2; }
jobs=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)}
all=$(mktemp -d)
trap 'rm -rf "$all"' EXIT
count=0

# check MODEL "WEAKENINGS" PROPERTY=RESULT...: every property of the model, in
# its order. For can_complete, "false" is the good answer: ProVerif was asked
# to prove that nobody ever gets that far.
prove() {
    work=$1 model=$2 weak=$3
    shift 3
    flags=
    for name in $weak; do flags="$flags -D$name"; done
    # shellcheck disable=SC2086 # one flag for each word
    m4 -P $flags "$model.pv.m4" >"$work/model.pv"
    echo "$model${weak:+ with $weak}"
    if ! timeout "$limit" "$proverif" "$work/model.pv" >"$work/out" 2>&1; then
        tail -n 5 "$work/out"
        echo "  FAILED: ProVerif stopped with an error, or took more than $limit s"
        return 1
    fi
    sed -n 's/^(\*@ \([a-z_]*\) \*)$/\1/p' "$work/model.pv" >"$work/names"
    # "is true", "is false" or "cannot be proved", once for each property
    sed '1,/^Verification summary/d' "$work/out" |
        sed -n 's/.* is true\.$/true/p; s/.* is false\.$/false/p; s/.* cannot be proved\.$/unproved/p' >"$work/results"
    if [ "$(wc -l <"$work/names")" != "$(wc -l <"$work/results")" ]; then
        echo "  FAILED: there are not as many results as properties"
        return 1
    fi
    paste -d= "$work/names" "$work/results" >"$work/got"
    printf '%s\n' "$@" >"$work/expected"
    sed 's/^/  /' "$work/got"
    if ! cmp -s "$work/got" "$work/expected"; then
        echo "  FAILED: expected $*"
        return 1
    fi
}

# Prove it in the background, once there is room. A model is done when its "status" is there.
check() {
    count=$((count + 1))
    mkdir "$all/$count"
    while [ $((count - 1 - $(find "$all" -name status | wc -l))) -ge "$jobs" ]; do sleep 0.2; done
    (
        status=0
        prove "$all/$count" "$@" >"$all/$count/said" 2>&1 || status=1
        echo "$status" >"$all/$count/status"
    ) &
}

# The protocols as they are.
check login "" admitted=true welcomed=true owner_proven=true visitor_name_secret_forever=true \
    owner_key_unknown_without_invite=true can_complete=false
check login-visitor-hidden "" visitor_hidden=true
check login-owner-hidden "" owner_hidden=true
good="a_secret_forever=true b_secret_forever=true a_agrees=true b_agrees=true can_complete=false"
# shellcheck disable=SC2086
{
    check handshake "" $good
    check handshake "BROKEN_X25519" $good
    check handshake "BROKEN_KEM" $good
}

# Weakened: each must fail, or a pass above would mean little.
check login "NO_OWNER_PROOF" admitted=true welcomed=false owner_proven=false visitor_name_secret_forever=false \
    owner_key_unknown_without_invite=false can_complete=false
check login "NO_BINDING" admitted=false welcomed=false owner_proven=false visitor_name_secret_forever=false \
    owner_key_unknown_without_invite=true can_complete=false
check login "NO_KNOCK" admitted=true welcomed=true owner_proven=true visitor_name_secret_forever=true \
    owner_key_unknown_without_invite=false can_complete=false
check handshake "BROKEN_X25519 BROKEN_KEM" a_secret_forever=false b_secret_forever=false a_agrees=true b_agrees=true can_complete=false
check handshake "BROKEN_X25519 NO_KEM_IN_KEYS" a_secret_forever=false b_secret_forever=false a_agrees=true b_agrees=true can_complete=false
check handshake "BROKEN_X25519 KEM_UNSIGNED" a_secret_forever=false b_secret_forever=false a_agrees=false b_agrees=false can_complete=false
check handshake "NO_CONTEXT" a_secret_forever=true b_secret_forever=true a_agrees=false b_agrees=false can_complete=false
check handshake "NO_ANSWERS" a_secret_forever=true b_secret_forever=true a_agrees=false b_agrees=true can_complete=false
check handshake "NO_CONFIRM" a_secret_forever=true b_secret_forever=true a_agrees=true b_agrees=false can_complete=false
check handshake "SAME_DOMAIN" a_secret_forever=false b_secret_forever=true a_agrees=false b_agrees=true can_complete=false

wait
bad=0
for one in $(seq "$count"); do
    cat "$all/$one/said"
    [ "$(cat "$all/$one/status")" = 0 ] || bad=1
done
[ "$bad" = 0 ] && echo "All as expected." || echo "NOT as expected: see FAILED above."
exit "$bad"
