#!/usr/bin/env bash
# ci/smartcard_provision.sh
#
# Provisions the dedicated OpenPGP card for the opt-in live smartcard tests
# and prints the environment assignments the test runner needs:
#
#   RNP_TEST_SMARTCARD_SERIAL=<card serial>
#   RNP_TEST_SMARTCARD_FPR=<primary key fingerprint>
#
# The card is factory-reset (destroying all keys and PINs on it; use only a
# dedicated test card), then a throwaway GnuPG home generates an Ed25519
# primary key with certify and sign usage and a Curve25519 encryption subkey
# and moves both into the card's signature and decryption slots, which sets
# the card algorithm attributes. The resulting smartcard stub key is
# exported to the path given as the first argument (use
# src/tests/smartcard-stub.pgp for the test suite) and the GnuPG scdaemon is
# stopped so rnp can claim the card over PC/SC.
#
# Usage: ci/smartcard_provision.sh <stub-output-path>
#   RNP_TEST_SMARTCARD_ADMIN_PIN    admin PIN of the factory-reset card
#                                   (default: 12345678)
#   RNP_SMARTCARD_EXPECTED_SERIAL   when set, the card serial must match
#
# The workflow .github/workflows/smartcard-hitl.yml appends the standard
# output to $GITHUB_ENV. Progress and GnuPG output go to stderr.
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <stub-output-path>" >&2
    exit 2
fi
stub_out="$1"
admin_pin="${RNP_TEST_SMARTCARD_ADMIN_PIN:-12345678}"
uid="RNP Smartcard Live <smartcard-live@rnp>"

# Keep the caller's stdout as fd 3 for the final assignments; log lines and
# GnuPG chatter go to stderr.
exec 3>&1
exec 1>&2

workdir="$(mktemp -d "${TMPDIR:-/tmp}/rnp-smartcard.XXXXXX")"
GNUPGHOME="$workdir/gnupg"
export GNUPGHOME
mkdir -m 700 "$GNUPGHOME"
cleanup() {
    gpgconf --homedir "$GNUPGHOME" --kill all > /dev/null 2>&1 || true
    rm -rf "$workdir"
}
trap cleanup EXIT

# A GnuPG scdaemon running in the default home keeps an exclusive claim on
# the card; release it before opening our own temporary home.
gpgconf --kill scdaemon > /dev/null 2>&1 || true

# Read the OpenPGP Application ID: the serial used by the rnp token API is
# the AID with the application version bytes (6 and 7) zeroed.
if ! card_status="$(LC_ALL=C gpg --no-tty --card-status 2>/dev/null)"; then
    echo "error: no accessible OpenPGP card found through GnuPG and PC/SC" >&2
    exit 1
fi
aid="$(printf '%s\n' "$card_status" |
    sed -n 's/^Application ID[^:]*:[[:space:]]*\([0-9A-Fa-f]\{32\}\).*/\1/p')"
if [[ ${#aid} -ne 32 ]]; then
    echo "error: could not read the OpenPGP card Application ID" >&2
    exit 1
fi
serial="${aid:0:12}0000${aid:16}"
if [[ -n "${RNP_SMARTCARD_EXPECTED_SERIAL:-}" ]]; then
    expected="$(printf '%s' "$RNP_SMARTCARD_EXPECTED_SERIAL" | tr '[:lower:]' '[:upper:]')"
    actual="$(printf '%s' "$serial" | tr '[:lower:]' '[:upper:]')"
    if [[ "$actual" != "$expected" ]]; then
        echo "error: card serial $actual does not match" \
            "RNP_SMARTCARD_EXPECTED_SERIAL=$expected" >&2
        exit 1
    fi
fi
echo "Provisioning card $serial" >&2

# Factory reset: block PW1 and PW3 with wrong attempts, then TERMINATE DF
# and ACTIVATE FILE; restores the default PINs and disables the card PIN KDF.
# GnuPG asks "Continue? (y/N)" and then requires the literal answer "yes".
printf '%s\n' admin factory-reset y yes quit |
    gpg --no-tty --command-fd 0 --card-edit >&2

# Generate an Ed25519 primary key and a Curve25519 encryption subkey in the
# throwaway GnuPG home (unprotected, so moving them to the card only asks
# for the admin PIN).
gpg --no-tty --batch --yes --pinentry-mode loopback --passphrase '' \
    --quick-generate-key "$uid" ed25519 cert,sign 0 >&2
fpr="$(gpg --no-tty --batch --with-colons --list-keys "$uid" |
    awk -F: '$1 == "fpr" { print $10; exit }')"
if [[ ${#fpr} -ne 40 ]]; then
    echo "error: failed to read the generated key fingerprint" >&2
    exit 1
fi
gpg --no-tty --batch --yes --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" cv25519 encr 0 >&2

# Move the primary key to the signature slot (slot 1) and the subkey to the
# encryption slot (slot 2). keytocard prompts for the admin PIN, answered by
# the loopback passphrase.
printf '%s\n' keytocard y 1 'key 1' keytocard 2 save |
    gpg --no-tty --batch --yes --pinentry-mode loopback \
        --passphrase "$admin_pin" --command-fd 0 --edit-key "$fpr" >&2

# The keyring now holds GnuPG smartcard stubs; exporting the secret key
# yields the stub key the live test imports.
mkdir -p "$(dirname "$stub_out")"
gpg --no-tty --batch --yes --pinentry-mode loopback --passphrase '' \
    --export-secret-keys "$fpr" > "$stub_out"
if [[ ! -s "$stub_out" ]]; then
    echo "error: the stub key export is empty" >&2
    exit 1
fi

# Stop the GnuPG components so the scdaemon releases its claim on the card
# before rnp opens it over PC/SC.
gpgconf --homedir "$GNUPGHOME" --kill all > /dev/null 2>&1 || true

printf 'RNP_TEST_SMARTCARD_SERIAL=%s\n' "$serial" >&3
printf 'RNP_TEST_SMARTCARD_FPR=%s\n' "$fpr" >&3
