#!/usr/bin/env bash
# ci/check_signing_key_expiry.sh
#
# Checks the release PGP key through its public half: fails when a signing
# key is expired, when one expires within the given number of days, or when a
# signer class (classical or post-quantum) is missing. A revoked signing key
# was retired on purpose and is skipped, as in ci/lib/sign.sh. The monthly
# key-lifecycle workflow runs it with 45 days; the release build applies the
# same rule through RNP_PGP_MIN_DAYS in ci/lib/sign.sh.
#
# Usage: ci/check_signing_key_expiry.sh <public-key-file> [min-days]
#   RNP_CLI, RNPKEYS_CLI   rnp and rnpkeys built with post-quantum support
#                           (default: the programs of these names on PATH)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/sign.sh"

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "usage: $0 <public-key-file> [min-days]" >&2
    exit 2
fi
keyfile="$1"
min_days="${2:-45}"

homedir="$(mktemp -d)"
chmod 700 "$homedir"
# shellcheck disable=SC2064
trap "rm -rf '$homedir'" EXIT

"$RNPKEYS_CLI" --homedir "$homedir" --import "$keyfile" --notty > /dev/null

# rnp reports a key as [EXPIRED date] when it is viewed from a date after
# its expiration, so the check is a listing at today + min-days.
as_of="$(python3 -c 'import datetime, sys; print((datetime.date.today() + datetime.timedelta(days=int(sys.argv[1]))).isoformat())' \
    "$min_days")"
echo "Checking the release PGP signing keys as of $as_of ($min_days days from now)."

rc=0
classical=0
pq=0
signers="$(pgp_list_signers "$homedir" "$as_of")"
while read -r class fp status alg; do
    [[ -z "$class" ]] && continue
    if [[ "$status" != "valid" ]]; then
        echo "::error::The $class signing key $fp ($alg) is $status by $as_of; rotate the signing key."
        rc=1
    else
        echo "The $class signing key $fp ($alg) is valid at $as_of."
    fi
    if [[ "$class" == "pq" ]]; then
        pq=$((pq + 1))
    else
        classical=$((classical + 1))
    fi
done <<< "$signers"

if [[ $classical -eq 0 ]]; then
    echo "::error::The release PGP key has no classical signing key."
    rc=1
fi
if [[ $pq -eq 0 ]]; then
    echo "::error::The release PGP key has no post-quantum signing key."
    rc=1
fi
if [[ $rc -eq 0 ]]; then
    echo "Every signing key of the release PGP key is valid at $as_of."
fi
exit "$rc"
