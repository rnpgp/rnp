#!/usr/bin/env bash
# ci/lib/sign.sh
#
# Detached OpenPGP signatures for the release artifacts, made with the rnp
# built from the same source tree. Point RNP_CLI and RNPKEYS_CLI at the rnp
# and rnpkeys binaries, source this file, call sign_file() for each artifact
# (produces <path>.asc and <path>.pq.asc), then pgp_sign_done().
#
# Environment:
#   RNP_RELEASE_PGP_KEY         armored secret key(s) of the release PGP key
#   RNP_RELEASE_PGP_KEY_2       second part of the armored secret key, for a
#                               key that exceeds the 48 KB repository secret
#                               limit and is split at a line boundary
#   RNP_RELEASE_PGP_PASSPHRASE  passphrase of the secret key, may be empty
#   RNP_PGP_REQUIRED=1          release build: a missing key, a missing signer
#                               class or a failed signature is a hard error
#   RNP_PGP_MIN_DAYS=N          reject a signing key that expires within N days
#                               (0, the default, disables the check)
#
# Every artifact is signed twice: <path>.asc carries the signatures of the
# classical signing (sub)keys and <path>.pq.asc the signatures of the
# post-quantum ones (the ML-DSA and SLH-DSA composites), so a verifier checks
# the file its implementation supports. Each file is verified with rnp before
# sign_file() returns.

: "${RNP_CLI:=rnp}" "${RNPKEYS_CLI:=rnpkeys}"

pgp_pass_args=()
if [[ -n "${RNP_RELEASE_PGP_PASSPHRASE:-}" ]]; then
    pgp_pass_args=(--password "$RNP_RELEASE_PGP_PASSPHRASE")
fi

pgp_homedir=""
pgp_state="uninit"
pgp_classical=()
pgp_pq=()

pgp_error() {
    echo "::error::$*" >&2
    return 1
}

# pgp_fail: reports a fatal signing problem and removes the throwaway keyring,
# so a failed build does not leave the secret key on disk.
pgp_fail() {
    pgp_sign_done
    pgp_error "$@"
}

# pgp_list_signers <homedir> [as-of-date] [secret]
# Prints "class fingerprint status algorithm" for every signing key, as rnp
# sees the keyring at the optional date (YYYY-MM-DD). A key that is expired at
# that date is reported with that status instead of "valid"; a key that is
# revoked was retired on purpose and is skipped entirely.
pgp_list_signers() {
    local -a args=(--homedir "$1" --list-keys=gpg --notty)
    if [[ "${3:-}" == "secret" ]]; then
        args+=(--secret)
    fi
    if [[ -n "${2:-}" ]]; then
        args+=(--current-time "$2")
    fi
    "$RNPKEYS_CLI" "${args[@]}" | awk '
        /^(sec|ssb|pub|sub)[[:space:]]/ {
            line = $0
            alg = $2
            sub(/.*\//, "", alg)
            flags = ""
            if (match(line, /\[[A-Z]+\]/)) {
                flags = substr(line, RSTART + 1, RLENGTH - 2)
            }
            if (flags !~ /S/) {
                next
            }
            status = "valid"
            if (line ~ /\[EXPIRED /) {
                status = "expired"
            }
            if (line ~ /\[REVOKED\]/) {
                status = "revoked"
            }
            if ((getline fp) <= 0) {
                next
            }
            gsub(/[[:space:]]/, "", fp)
            if (fp !~ /^[0-9A-Fa-f]+$/) {
                next
            }
            if (status == "revoked") {
                print "Skipping the revoked signing key " fp " (" alg ")" > "/dev/stderr"
                next
            }
            class = (alg ~ /ML-DSA|SLH-DSA/) ? "pq" : "classical"
            print class, tolower(fp), status, alg
        }'
}

# pgp_sign_init: imports the release key into a throwaway keyring and records
# the usable signing keys. Returns 1 when no signature can be made; the
# caller decides whether that is fatal (RNP_PGP_REQUIRED).
pgp_sign_init() {
    local release_key="${RNP_RELEASE_PGP_KEY:-}"
    if [[ -n "${RNP_RELEASE_PGP_KEY_2:-}" ]]; then
        if [[ -n "$release_key" ]]; then
            release_key+=$'\n'
        fi
        release_key+="$RNP_RELEASE_PGP_KEY_2"
    fi
    if [[ -z "$release_key" ]]; then
        if [[ "${RNP_PGP_REQUIRED:-0}" == "1" ]]; then
            pgp_error "RNP_RELEASE_PGP_KEY is not configured; release artifacts must be signed."
        else
            echo "RNP_RELEASE_PGP_KEY is not configured; skipping PGP signing."
        fi
        return 1
    fi
    if ! command -v "$RNP_CLI" >/dev/null 2>&1 || ! command -v "$RNPKEYS_CLI" >/dev/null 2>&1; then
        pgp_error "rnp ($RNP_CLI) or rnpkeys ($RNPKEYS_CLI) is not available; artifacts cannot be signed."
        return 1
    fi

    pgp_homedir="$(mktemp -d)"
    chmod 700 "$pgp_homedir"
    local keyfile="$pgp_homedir/release-key.asc"
    printf '%s\n' "$release_key" > "$keyfile"
    local -a import_args=(--homedir "$pgp_homedir" --import "$keyfile" --notty)
    if ! "$RNPKEYS_CLI" "${import_args[@]}" ${pgp_pass_args[@]+"${pgp_pass_args[@]}"} \
        > "$pgp_homedir/import.log" 2>&1; then
        cat "$pgp_homedir/import.log" >&2
        rm -f "$keyfile"
        pgp_fail "Importing the release PGP key failed."
        return 1
    fi
    rm -f "$keyfile"

    local as_of=""
    if [[ "${RNP_PGP_MIN_DAYS:-0}" -gt 0 ]]; then
        as_of="$(python3 -c 'import datetime, sys; print((datetime.date.today() + datetime.timedelta(days=int(sys.argv[1]))).isoformat())' \
            "$RNP_PGP_MIN_DAYS")" || {
            pgp_fail "Failed to compute the expiry check date."
            return 1
        }
    fi
    local signers
    if ! signers="$(pgp_list_signers "$pgp_homedir" "$as_of" secret)"; then
        pgp_fail "Listing the release PGP key failed."
        return 1
    fi
    if [[ -z "$signers" ]]; then
        pgp_fail "The release PGP key has no signing key."
        return 1
    fi

    local class fp status alg
    while read -r class fp status alg; do
        [[ -z "$class" ]] && continue
        if [[ "$status" != "valid" ]]; then
            pgp_fail "The $class signing key $fp ($alg) is $status${as_of:+ at $as_of}."
            return 1
        fi
        echo "Release PGP signer ($class): $alg $fp"
        if [[ "$class" == "pq" ]]; then
            pgp_pq+=("$fp")
        else
            pgp_classical+=("$fp")
        fi
    done <<< "$signers"

    if [[ "${RNP_PGP_REQUIRED:-0}" == "1" ]]; then
        if ((${#pgp_classical[@]} == 0)); then
            pgp_fail "The release PGP key has no classical signing key; release artifacts must carry a classical signature."
            return 1
        fi
        if ((${#pgp_pq[@]} == 0)); then
            pgp_fail "The release PGP key has no post-quantum signing key; release artifacts must carry a post-quantum signature."
            return 1
        fi
    fi
    return 0
}

# pgp_sign_with <class> <output> <file>: detached signature of <file> made
# by every signer of the class, verified right away.
pgp_sign_with() {
    local class="$1" out="$2" file="$3"
    local -a signers=()
    if [[ "$class" == "pq" ]]; then
        signers=("${pgp_pq[@]+"${pgp_pq[@]}"}")
    else
        signers=("${pgp_classical[@]+"${pgp_classical[@]}"}")
    fi
    if ((${#signers[@]} == 0)); then
        if [[ "${RNP_PGP_REQUIRED:-0}" == "1" ]]; then
            pgp_fail "No $class signing key is available; cannot write $(basename "$out")."
            return 1
        fi
        echo "No $class signing key; skipping $(basename "$out")."
        return 0
    fi
    local -a args=(--homedir "$pgp_homedir" --sign --detach --armor --notty --overwrite)
    if [[ "$class" == "classical" ]]; then
        # The interim classical class uses SHA-512, the CNSA 1.0 base for
        # software signing with RSA or P-384.
        args+=(--hash SHA512)
    fi
    args+=(${pgp_pass_args[@]+"${pgp_pass_args[@]}"})
    local fp
    for fp in "${signers[@]}"; do
        args+=(--userid "$fp")
    done
    args+=(--output "$out" "$file")
    echo "Signing $(basename "$file") with the $class key(s) ${signers[*]}"
    if ! "$RNP_CLI" "${args[@]}"; then
        pgp_fail "Signing $(basename "$file") with the $class key failed."
        return 1
    fi
    if ! "$RNP_CLI" --homedir "$pgp_homedir" --verify "$out" --source "$file" --notty; then
        pgp_fail "The $class signature of $(basename "$file") does not verify."
        return 1
    fi
}

# sign_file <path>: writes <path>.asc (classical) and <path>.pq.asc
# (post-quantum). A release build (RNP_PGP_REQUIRED=1) fails when either
# cannot be produced; other builds skip the signature instead.
sign_file() {
    local file="$1"
    if [[ "$pgp_state" == "uninit" ]]; then
        if pgp_sign_init; then
            pgp_state="ready"
        else
            pgp_state="unavailable"
        fi
    fi
    if [[ "$pgp_state" != "ready" ]]; then
        if [[ "${RNP_PGP_REQUIRED:-0}" == "1" ]]; then
            pgp_fail "$(basename "$file") cannot be signed; see the errors above."
            return 1
        fi
        echo "Skipping the PGP signatures for $(basename "$file")."
        return 0
    fi
    pgp_sign_with classical "${file}.asc" "$file" || return 1
    pgp_sign_with pq "${file}.pq.asc" "$file" || return 1
    return 0
}

# pgp_sign_done: removes the throwaway keyring with the secret key.
pgp_sign_done() {
    if [[ -n "$pgp_homedir" ]]; then
        rm -rf "$pgp_homedir"
        pgp_homedir=""
    fi
    pgp_classical=()
    pgp_pq=()
    pgp_state="uninit"
}
