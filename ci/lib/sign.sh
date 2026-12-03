#!/usr/bin/env bash
# ci/lib/sign.sh
#
# OpenPGP detached-signature helper for release artifacts. Sources
# nothing; call sign_file() after sourcing this file.
#
# Usage:
#   source ci/lib/sign.sh
#   sign_file <path-to-file>            # produces <path>.asc
#
# Signing uses the key RNP_PGP_KEY_ID in the keyring. The workflow imports
# the release PGP key before the build script runs. When RNP_PGP_REQUIRED=1
# (a release/tag build) a missing key or a failed signing is a hard error;
# otherwise the function is a no-op that prints a notice.

sign_file() {
    local file="$1"
    if [[ -z "${RNP_PGP_KEY_ID:-}" ]]; then
        if [[ "${RNP_PGP_REQUIRED:-0}" == "1" ]]; then
            echo "::error::RNP_PGP_KEY_ID is not set; release artifacts must be signed." >&2
            return 1
        fi
        echo "RNP_PGP_KEY_ID not set; skipping PGP signature for $(basename "$file")."
        return 0
    fi
    if ! gpg --list-secret-keys "$RNP_PGP_KEY_ID" >/dev/null 2>&1; then
        echo "::error::RNP_PGP_KEY_ID='$RNP_PGP_KEY_ID' is not in the keyring; cannot sign $(basename "$file")." >&2
        return 1
    fi
    echo "Signing $(basename "$file") with PGP key $RNP_PGP_KEY_ID"
    if ! gpg --batch --yes --detach-sign --armor \
        --local-user "$RNP_PGP_KEY_ID" \
        --output "${file}.asc" \
        "$file"; then
        echo "::error::PGP signing failed for $(basename "$file")." >&2
        return 1
    fi
}
