#!/bin/sh
# Sign a release and publish it. release.yml builds the release and leaves it as a
# draft; nothing on GitHub can sign it, so this runs on the maintainer's computer,
# with the key that is kept there (on Windows: in Git Bash). It needs openssl, and gh
# logged in as someone who may publish releases here.
#
#   .github/sign-release.sh new-key FILE      make the key, once
#   .github/sign-release.sh v0.5.0 FILE       check, sign and publish that release
#
# FILE is the private key, locked with a passphrase. Keep it out of this repository, and
# a copy of it somewhere safe: without it, no installer accepts another release.
set -eu

repo=Symantas/chatty

# Git Bash brings two: the other one cannot ask for a passphrase in its window.
case "$(uname -s)" in MINGW* | MSYS*) PATH=/usr/bin:$PATH ;; esac

fail() {
    echo "error: $*" >&2
    exit 1
}

[ $# = 2 ] || fail "usage: $0 new-key FILE, or $0 v0.5.0 FILE"
key=$2

if [ "$1" = new-key ]; then
    [ ! -e "$key" ] || fail "$key exists already"
    umask 077
    echo "Choose a long passphrase for the key: 6 random words or more."
    # The key itself never touches the disk without its passphrase.
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 | openssl pkcs8 -topk8 -scrypt -out "$key"
    echo "Once more, to read the public half of it:"
    public=$(openssl pkey -in "$key" -pubout | sed '/-----/d' | tr -d '\r\n')
    [ -n "$public" ] || fail "that did not work: delete $key and try again"
    echo
    echo "The private key is in $key: never share it."
    echo "The public half, for SIGNING_KEY in install.sh and \$SigningKey in install.ps1:"
    echo
    echo "$public"
    exit
fi

tag=$1
echo "$tag" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+' || fail "$tag is not a release such as v0.5.0"
[ -f "$key" ] || fail "there is no key in $key"
key=$(cd "$(dirname "$key")" && pwd)/$(basename "$key") # (this changes folders below)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

found=$(gh release view "$tag" --repo "$repo" --json databaseId,isDraft,targetCommitish --jq '"\(.databaseId) \(.isDraft) \(.targetCommitish)"')
read -r id draft commit <<END
$found
END
[ "$draft" = true ] || fail "$tag is published already"
echo "$commit" | grep -Eqx '[0-9a-f]{40}' || fail "$tag is not at a commit, but at '$commit'"
where=$(gh api "repos/$repo/compare/main...$commit" --jq .status)
[ "$where" = identical ] || [ "$where" = behind ] || fail "commit $commit is not on main"

mkdir "$work/files"
gh release download "$tag" --repo "$repo" --dir "$work/files"
rm -f "$work/files/SHA256SUMS.sig" # of an earlier try
cd "$work/files"
expected="SHA256SUMS chatty-aarch64-unknown-linux-musl.tar.gz chatty-x86_64-pc-windows-msvc.zip chatty-x86_64-unknown-linux-musl.tar.gz install.ps1 install.sh"
[ "$(printf '%s\n' * | LC_ALL=C sort | paste -sd ' ' -)" = "$expected" ] || fail "the release does not hold exactly: $expected"
[ "$(head -n 1 SHA256SUMS)" = "# Chatty $tag" ] || fail "SHA256SUMS is not that of $tag"
[ "$(sed 1d SHA256SUMS | awk '{ print $2 }' | paste -sd ' ' -)" = "${expected#SHA256SUMS }" ] || fail "SHA256SUMS does not list exactly those files"
sed 1d SHA256SUMS | sha256sum -c - || fail "the files do not match SHA256SUMS"
for file in *; do
    gh attestation verify "$file" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" \
        --source-digest "$commit" --deny-self-hosted-runners >/dev/null || fail "$file was not built by release.yml from commit $commit"
done
echo "All files of $tag were built by release.yml from this commit:"
echo "    https://github.com/$repo/commit/$commit"
echo "Everything that changed since the last release:"
echo "    https://github.com/$repo/compare/$(gh api "repos/$repo/releases/latest" --jq .tag_name)...$commit"
printf 'Is that the code you want everyone to run? Type %s to sign and publish it: ' "$tag"
read -r answer
[ "$answer" = "$tag" ] || fail "nothing was signed"

openssl dgst -sha256 -sign "$key" -out SHA256SUMS.sig SHA256SUMS
# As the installers will check it, with the key in the installer of this release.
public=$(sed -n 's/^SIGNING_KEY=//p' install.sh)
{ echo "-----BEGIN PUBLIC KEY-----" && echo "$public" | fold -w 64 && echo "-----END PUBLIC KEY-----"; } >"$work/public.pem"
openssl dgst -sha256 -verify "$work/public.pem" -signature SHA256SUMS.sig SHA256SUMS >/dev/null || fail "this is not the key that the installers check with"
gh release upload "$tag" SHA256SUMS.sig --repo "$repo" --clobber
# By its number: had release.yml replaced the draft meanwhile, this one would be gone.
gh api -X PATCH "repos/$repo/releases/$id" -F draft=false -f make_latest=true --jq '"Published: \(.html_url)"'
