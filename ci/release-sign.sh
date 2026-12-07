#!/usr/bin/env bash
# ci/release-sign.sh
#
# Sign the artifacts of a published GitHub release locally and upload the
# signatures to the same release. Run this on the release officer's machine:
# the release PGP key and its passphrase never leave it and never reach CI.
#
# Usage:
#   ci/release-sign.sh <tag>            e.g. ci/release-sign.sh v0.19.0-rc.1
#
# How it works:
#   1. download every asset of the release,
#   2. verify each asset against the per-file .sha256 companion the CI
#      published next to it,
#   3. optionally verify the signing binary against a recorded checksum,
#   4. import the release PGP key into a throwaway keyring (wiped afterwards),
#   5. sign every asset twice with ci/lib/sign.sh: <file>.asc carries the
#      classical signatures and <file>.pq.asc the post-quantum ones, and
#   6. upload all signature files to the release.
#
# Environment:
#   RNP_CLI                      rnp binary used for signing (default: rnp on
#                                the PATH). Point it at a pinned, known-good
#                                build rather than the tree being released.
#   RNP_CLI_SHA256               expected SHA-256 of "$RNP_CLI"; the script
#                                refuses to sign when the binary mismatches.
#   RNPKEYS_CLI                  rnpkeys binary used for the keyring import
#                                (default: rnpkeys on the PATH)
#   RNPKEYS_CLI_SHA256           expected SHA-256 of "$RNPKEYS_CLI"
#   RNP_RELEASE_KEY_FILE         armored secret key of the release PGP key
#                                (default:
#                                ~/Documents/rnp-release-key-2026-v2/rnp-release-key-2026-v2-secret.asc)
#   RNP_RELEASE_PASSPHRASE_FILE  passphrase file (default: passphrase.txt next
#                                to the key file)
#   RNP_RELEASE_PGP_KEY          armored secret key(s), as in ci/lib/sign.sh;
#                                when set it takes precedence over
#                                RNP_RELEASE_KEY_FILE
#   RNP_RELEASE_PGP_KEY_2        second part of the armored secret key, as in
#                                ci/lib/sign.sh
#   RNP_RELEASE_PGP_PASSPHRASE   passphrase, as in ci/lib/sign.sh; when set it
#                                takes precedence over
#                                RNP_RELEASE_PASSPHRASE_FILE
#   RNP_RELEASE_REPO             repository slug (default: rnpgp/rnp)

set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <tag>" >&2
    exit 2
fi
TAG="$1"
REPO="${RNP_RELEASE_REPO:-rnpgp/rnp}"

# 1. The signing binaries must be the pinned, known-good ones.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}
for pair in "RNP_CLI:rnp:RNP_CLI_SHA256" "RNPKEYS_CLI:rnpkeys:RNPKEYS_CLI_SHA256"; do
    IFS=: read -r var def hashvar <<<"$pair"
    bin="${!var:-$def}"
    if ! command -v "$bin" >/dev/null 2>&1; then
        echo "ERROR: signing binary not found: $bin" >&2
        exit 1
    fi
    export "$var=$bin"
    expected="${!hashvar:-}"
    if [ -n "$expected" ]; then
        got="$(sha256_of "$bin")"
        if [ "$got" != "$expected" ]; then
            echo "ERROR: signing binary $bin does not match $hashvar (got $got)" >&2
            exit 1
        fi
    fi
done

# 2. The signing key comes from the local key directory unless it is already
#    in the environment (which keeps parity with ci/lib/sign.sh in tests).
KEY_FILE=""
if [ -z "${RNP_RELEASE_PGP_KEY:-}${RNP_RELEASE_PGP_KEY_2:-}" ]; then
    KEY_FILE="${RNP_RELEASE_KEY_FILE:-$HOME/Documents/rnp-release-key-2026-v2/rnp-release-key-2026-v2-secret.asc}"
    if [ ! -r "$KEY_FILE" ]; then
        echo "ERROR: release key not readable: $KEY_FILE" >&2
        exit 1
    fi
    RNP_RELEASE_PGP_KEY="$(cat "$KEY_FILE")"
    export RNP_RELEASE_PGP_KEY
fi
if [ -z "${RNP_RELEASE_PGP_PASSPHRASE:-}" ] && [ -n "$KEY_FILE" ]; then
    PASS_FILE="${RNP_RELEASE_PASSPHRASE_FILE:-$(dirname "$KEY_FILE")/passphrase.txt}"
    if [ -r "$PASS_FILE" ]; then
        RNP_RELEASE_PGP_PASSPHRASE="$(cat "$PASS_FILE")"
        export RNP_RELEASE_PGP_PASSPHRASE
    fi
fi

# 3. Download the release assets.
work="$(mktemp -d "${TMPDIR:-/tmp}/release-sign.XXXXXX")"
trap 'rm -rf "$work"' EXIT
if ! gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
    echo "ERROR: release $TAG not found in $REPO" >&2
    exit 1
fi
gh release download "$TAG" --repo "$REPO" --dir "$work/assets" --clobber

# 4. Verify every asset against its per-file .sha256 companion before
#    signing anything. The CI attaches one to every tarball.
cd "$work/assets"
if command -v sha256sum >/dev/null 2>&1; then
    verify_cmd=(sha256sum -c)
else
    verify_cmd=(shasum -a 256 -c)
fi
checked=0
for sidecar in ./*.sha256; do
    [ -f "$sidecar" ] || continue
    "${verify_cmd[@]}" "$sidecar"
    checked=$((checked + 1))
done
if [ "$checked" -eq 0 ]; then
    echo "ERROR: the release carries no per-file .sha256 checksums to verify against" >&2
    exit 1
fi

# 5. Sign every asset (twice: classical and post-quantum) and the manifest.
script_dir="$(cd "$(dirname "$0")" && pwd)"
export RNP_PGP_REQUIRED=1
export RNP_PGP_MIN_DAYS=90
# shellcheck source=lib/sign.sh
source "$script_dir/lib/sign.sh"

shopt -s nullglob
signed=0
for f in *; do
    case "$f" in
    *.asc | *.sha256) continue ;;
    esac
    sign_file "$f"
    signed=$((signed + 1))
done
if [ "$signed" -eq 0 ]; then
    echo "ERROR: no artifacts to sign on release $TAG" >&2
    exit 1
fi
pgp_sign_done

# 6. Upload the signatures to the same release.
files=(*.asc)
gh release upload "$TAG" --repo "$REPO" --clobber "${files[@]}"
echo "Uploaded ${#files[@]} signature files to release $TAG:"
printf '  %s\n' "${files[@]}"
