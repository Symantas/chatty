#!/bin/bash
# Run all tests that are built, those that don't get in each other's way at the same time.
set -u
# Without this, bash has all that it starts at the same time ignore Ctrl-C, and a test that sends that waits for ever.
[ "$(uname)" = Linux ] && set -m
out=$(mktemp -d)
alone=(--test 'attacks_*' --test chat_windows --test console_windows --test window_windows)  # they use the screen and the clipboard
limit=$(command -v timeout >/dev/null && [ "$(uname)" = Linux ] && echo timeout --kill-after=5 300)
quiet=()
for file in tests/*.rs; do
    name=$(basename "$file" .rs)
    case $name in
        attacks_* | chat_windows | console_windows | window_windows | mesh) ;;
        *) quiet+=(--test "$name") ;;
    esac
done
run() { # its name, then what to test
    local name=$1
    shift
    # (one that stands still is ended, so that what it wrote shows which test it was)
    { $limit cargo test --locked --workspace --no-fail-fast "$@" >"$out/$name" 2>&1; echo $? >"$out/$name.exit"; } &
}
run library --lib --bins
run mesh --test mesh
run others "${quiet[@]}"
wait
run alone "${alone[@]}"
run documentation --doc
wait
failed=0
for name in library mesh others alone documentation; do
    echo "::group::$name"
    cat "$out/$name"
    echo "::endgroup::"
    if [ "$(cat "$out/$name.exit")" != 0 ]; then
        echo "::error::tests failed: $name"
        grep -aE '^test .* FAILED|panicked at|running for over' "$out/$name"
        failed=1
    fi
done
exit $failed
