## Changelog

### Unreleased

#### Added

* Implement draft-17 `rnpsop encrypt` recipient handling: repeatable
  `--with-key=KEYS` encrypts to a secret key from each KEYS object (including
  Persistent Symmetric Keys unlocked with `--with-key-password`), each CERTS
  input now warns and continues past certificates that cannot be encrypted to
  when another certificate in the input is usable, and Identity Equivalence
  Sets encrypt to a single preferred certificate. (#2931, #2932, #2933)
* Add PKCS#11 HSM key support: bind keys to token objects with
  `rnp_key_set_pkcs11()`, delegate RSA, ECDSA and EdDSA signing and
  RSA/ECDH PKESK decryption to the token through the runtime-loaded module
  (`rnp_ffi_set_pkcs11_module()`), and query bindings with
  `rnp_key_is_on_pkcs11()` and `rnp_key_get_pkcs11_info()`. (#2802)
* Add OpenPGP smartcard (PC/SC) support: card-backed signing, certification,
  expiration updates, revocation and decryption with smartcard stub keys, the
  `rnp_token_*` management API (card status, PINs, KDF, reset and erase,
  on-card key generation and import), raw card algorithm attributes, and an
  extensible algorithm-handler registry for future card algorithms.
  (#2801, #2804)
* Extend `rnpsop` with the remaining Stateless OpenPGP subcommands (`armor`,
  `dearmor`, `inline-detach`, `sign`, `inline-sign`, `encrypt`, `decrypt`,
  `generate-key`, `revoke-key`, `certify-userid`, `merge-certs`,
  `change-key-password`, `extract-cert` and `validate-userid`).
  (#2743, #2746, #2734)
* Redesign `rnpkeys --list-keys` with an aligned human-readable default
  format (`--list-keys=pretty`, `-l`), a legacy-compatible `--list-keys=gpg`
  output, and `--list-keys=json` (also selected by `--json`) emitting a
  documented schema version 1 JSON document; see `docs/key-listing.adoc`.
  (#284)
* Preserve the raw OpenPGP packet bytes of keys, user IDs and signatures read
  from keyrings and reuse them when the keyring is cached, saved or exported,
  so original headers and non-canonical lengths round-trip unchanged;
  malformed signatures are kept as raw-only entries, mutations discard the
  captured raw bytes, secret raw data stays in secure memory, and loading a
  keyring that contains preserved malformed packets requires `--permissive`
  (strict loading remains the default). (#1148, #2204)
* Cache key signature validation results (validation errors and security
  findings) in the keyring cache (format version 3), invalidated when the
  keyring content or size, librnp version, backend, build features, security
  profile digest, evaluation time or computed validity horizon change;
  external-signer results and malformed or raw-only keys are never cached,
  and caches in older formats are rebuilt. (#806)
* Add a generated keyring performance test suite covering large synthetic
  keyrings. (#1360)
* Support OpenPGP timestamp signatures (signature type 0x40): add
  `rnp_op_sign_timestamp_create()` / `rnp_op_verify_timestamp_create()` and the
  CLI `rnp --sign --timestamp`, with `rnp --verify` accepting timestamp
  signatures without a source file. Following the timestamp-signature construction used by the existing test vector
  convention, the timestamped signature is embedded in a critical hashed
  Embedded Signature subpacket and the timestamp signature is hashed like a
  standalone signature (no document data). (#1363)
* Add `rnp --unwrap` and the `RNP_VERIFY_UNWRAP` flag to process only the
  outermost OpenPGP stream layer, allowing encrypted, compressed and signed
  layers of a message to be unwrapped one at a time. (#1644)
* Handle "for your eyes only" messages: add `rnp --for-your-eyes-only` (equivalent
  to `--set-filename _CONSOLE`) to mark output as sensitive, and refuse to write a
  message whose literal filename is `_CONSOLE` to a file when decrypting or
  verifying unless `--force` is given or output goes to standard output. (#220)
* Load the secret keyring on demand in the CLI through the FFI key provider
  instead of requiring it to be preloaded based only on the command line, so
  `rnp -v` on an encrypted signed message can decrypt the outer layer and
  verify the signature. (#1299)
* Fix the v6 literal packet decision during encryption to be made before the
  encrypting destination consumes and clears the password list, preserving the
  literal filename and mtime for version 4 encrypted messages (including
  `_CONSOLE`). (#2470)
* Parse, store and display the second key-flag octet (RFC 9580 section 5.2.3.29):
  key flags are handled as 32-bit values throughout the key, signature,
  generation and JSON APIs, `rnp_key_signature_set_key_flags()` accepts and
  returns the reserved `adsk` and `timestamping` flags (`RNP_KEY_USAGE_ADSK`,
  `RNP_KEY_USAGE_TIMESTAMPING`), and packet dumps print two-byte flag values
  along with those names. (#783)
* Support designated revokers end to end. `rnp_key_revoke()` and the CLI
  `--revoke-key` command can now revoke a key with a designated revoker key
  present in the secret keyring, key listings and `rnp_key_to_json()` show the
  designated revokers, and `rnpkeys --edit-key --set-revoker KEY` /
  `--clear-revoker` add or remove revoker signatures. (#1131)
* Deploy runtime DLL dependencies next to the built executables, libraries and
  installed binaries on Windows with CMake 3.21 or newer, including dependencies
  found through vcpkg, so the tools run from `cmd` without manually adjusting
  `PATH`. (#996, #1402)
* Add the off-by-default `ENABLE_TEST_STACKTRACE` CMake option, which installs
  POSIX signal handlers in `rnp_tests` to print a native backtrace before
  re-raising fatal signals. (#1063)
* Add `RNP_KEY_EXPORT_PUBLIC_PRIMARY` for `rnp_key_export()`: combined with
  `RNP_KEY_EXPORT_SECRET` (and optionally `RNP_KEY_EXPORT_SUBKEYS`), the
  primary key is exported as a public key packet while secret subkeys are
  exported normally, allowing an offline-primary export without the primary
  secret key material. (#1471)
* `rnp --list-packets` now dumps the secret key fields of unprotected secret
  keys, in text and JSON output. For protected secret keys, `--decrypt` with a
  password source decrypts the secret key packet and includes the fields in
  the dump. (#1643)
* `rnpkeys --sub-numbits` selects a separate bit length for the generated
  subkey (for example DSA primary with a 4096-bit ElGamal subkey), and the
  expert DSA + ElGamal / DSA + RSA prompts ask for the subkey size separately.
  (#1164)
* Add `rnp_get_fips_provider_status()` to report the runtime OpenSSL FIPS
  provider boundary: whether the OpenSSL 3.x `fips` provider module is
  available and whether the default library context enforces `fips=yes`.
  `rnp --capabilities` reports the compile-time FIPS-mode switch as
  `fipsMode` and the runtime provider state as `fipsProvider.available` and
  `fipsProvider.active`. rnp does not load or activate the FIPS provider
  itself. (#2920)
* Add the `draft-dkg-openpgp-compat-2026-02` key generation profile to
  `rnpsop generate-key` and `rnp_op_generate_set_profile()`. It generates a
  version 4 certificate with a NIST P-384 ECDSA primary key (certify, sign),
  a NIST P-384 ECDH encryption subkey, SHA-384 internal signatures, AES-256
  SEIPDv1 and AES-256+OCB SEIPDv2 preferences and features, and a two-year
  expiration capped at the end of 2029; `rnpsop` also adds the
  ML-KEM-768+X25519 encryption subkey. (#2898)
* Add `--profile` to `rnpsop update-key`; the `default` profile is listed by
  `rnpsop list-profiles update-key` and selects the existing update behavior.
  (#2926)
* Add repeatable `--confirm-key-password=PASSWORD` to `rnpsop extract-cert`.
  When supplied, every secret key component must be password-protected and
  unlock with one of the supplied passwords, and the unlocked key material is
  validated against the public key; unlocked key material returns
  `KEY_IS_NOT_PROTECTED` (68) and a wrong password returns `KEY_IS_PROTECTED`
  (67). Without the option, locked keys still produce a certificate with a
  warning. Add `rnp_key_validate_material()` and extend Botan key validation to
  check that secret key parameters correspond to the public key. (#2927)
* Implement the draft 17 certificate management requirements in `rnpsop`:
  `merge-certs` includes certificates linked by an Identity Equivalence Set
  (closed transitively over all observed input and command-line certificates),
  `certify-userid` adds missing User IDs for the keyholder's own certificate
  without `--no-require-self-sig` and for any certificate with
  `--no-require-self-sig`, and `extract-cert` skips Persistent Symmetric Keys,
  rejects all-PSK or empty KEYS input with `BAD_DATA`, and applies
  `--confirm-key-password` checks to PSK packets. Add
  `rnp_key_add_uid_packet()` to attach a User ID packet without a
  self-certification. (#2934, #2935, #2936)
* Make `rnpsop` draft-dkg-openpgp-stateless-cli-17 compliant: fail with
  `BAD_DATA` for non-CIPHERTEXT `decrypt` input including unencrypted
  inline-signed messages, enforce the section 13.2 strong-algorithm
  verification policy (reject MD5, SHA1, RIPEMD160 and RSA/DSA/ElGamal keys
  below 2048 bits) in `verify`, `inline-verify` and `decrypt --verify-with`,
  remove weak and deprecated capability advertisements from `update-key`
  output self-signatures, validate the expected SOP packet stream shapes in
  `armor`/`dearmor` and choose the armor label from the whole packet stream,
  support zero USERIDs in `generate-key`, reject mixed public/secret material
  in KEYS, validate `encrypt --with-key-password` as a human-readable UTF-8
  password, accept the universal `--debug` option before or after the
  subcommand, and report `draft-dkg-openpgp-stateless-cli-17` from
  `version --sop-spec`. (#2937, #2938, #2939, #2940, #2941, #2942)
* Allow RSA key transport under the default `rnpsop encrypt` profile so the
  default `generate-key` output is usable with default `encrypt` as required
  by draft section 5.2.1, and fold the LibrePGP profile aliases into
  `rfc4880` so `list-profiles encrypt` lists four profiles as required by
  draft section 7.12. (#2940)
* Add an optional hardware-in-the-loop CI lane for the OpenPGP card live
  tests (`.github/workflows/smartcard-hitl.yml`): it runs on a self-hosted
  runner with a PC/SC reader and a dedicated OpenPGP card, is opt-in via
  `workflow_dispatch`, provisions the card with GnuPG (Ed25519 primary key
  and Curve25519 encryption subkey) through `ci/smartcard_provision.sh`,
  exports the smartcard stub key and reprovisions the card between runs.
  The destructive erase and keys tests stay behind the `destructive`
  dispatch input and their `RNP_TEST_SMARTCARD_ERASE=1` /
  `RNP_TEST_SMARTCARD_WRITE=1` acknowledgements, and a skipped live test
  fails the lane. Hosted CI remains hardware-free. (#2816)
* Redesign the security policy as one attribute-aware decision engine
  (issue #2878): the subject descriptor now carries key/digest size, curve,
  key/packet version, derived NIST SP 800-57 security strength, PQC
  class/category, hash use/purpose, key usage, integrity mode (MDC/AEAD/none),
  SEIPD version, S2K type and iteration count, and signature creation time.
  Rules become partial patterns over these facets with deterministic
  specificity-based precedence, `from`/`until` windows and
  `created_before`/`created_after` predicates; verdicts distinguish `allow`
  (silent), `warn` (accepted with a finding) and `deny` (refused). Creation
  actions refuse warn/deny unless overridden; consumption actions accept warn
  findings. Verification/decryption results carry per-operation and
  per-signature findings through the new `rnp_op_verify_get_findings_count()`,
  `rnp_op_verify_get_finding_at()`,
  `rnp_op_verify_signature_get_findings_count()` and
  `rnp_op_verify_signature_get_finding_at()` accessors. The strength model
  derives hash collision/preimage strength per use, symmetric strength with
  the 3TDEA/2TDEA overrides, RSA E(L), FFC min(E(L), N/2), ECC order-length
  strengths, PQC categories and composite minimums, and encodes the final NIST
  transition dates (SP 800-131A Rev. 2, SP 800-57 Table 4, NIST IR 8547).
  Policy files accept schema version 2 with attribute predicates, `verdict`,
  `until`, `default_verdict`, `evaluation_time` and a forward-compatible
  `ignore` list while version 1 stays valid. Add layering for a system-wide
  and per-user policy file (new `system` rule origin),
  `rnp_security_evaluate_subject()`, `rnp_explain_security_policy_subject()`
  and `rnp --explain-policy` descriptor options, `rnp_load_security_policy_json()`,
  `rnp_ffi_apply_security_profile()` with composable named policies such as
  `default+no-pq`, `rnp_ffi_set_security_default_verdict()`,
  `rnp_ffi_set_security_evaluation_time()`, rule/decision verdict accessors,
  revocation leniency and `rnpkeys --audit` threshold rules evaluated by the
  same engine. Also encode `--allow-unprotected` as an override rule, keep the
  evaluation default at the current operation time, and document the model,
  strength table and schema in `docs/security.adoc`. (#2878)
* Extend PKCS#11-backed keys to X25519, X448 and Ed448. Ed448 signs through
  `CKM_EDDSA` with `CK_EDDSA_PARAMS` (`phFlag` false), and PKESK decryption
  covers legacy ECDH over Curve25519/Curve448 and RFC 9580 X25519/X448 via
  `CKM_ECDH1_DERIVE` on `CKK_EC_MONTGOMERY` key objects with the RFC 6637 or
  RFC 9580 KDF and AES key unwrap performed in rnp. X25519 and X448 key
  validation now checks the public key and no longer requires the secret
  scalar when only the public material is present. The in-tree PKCS#11
  test module (built on non-Windows builds) covers Montgomery and Ed448 keys
  alongside the composite post-quantum objects where SoftHSM2 2.7 has no
  `CKK_EC_MONTGOMERY` objects, and an opt-in live test covers hardware
  modules. (#2814)
* Add optional TPM 2.0-backed secret keys (`ENABLE_TPM`, off by default):
  `rnp_generate_key_tpm()` creates an RSA key pair inside the TPM with the
  fixedTPM, fixedParent and sensitiveDataOrigin attributes under a persistent
  storage parent, and stores the persistent handles plus the public material
  in the OpenPGP secret key stub. `rnp_ffi_set_tpm_tcti()`,
  `rnp_key_is_tpm()` and `rnp_key_get_tpm_info()` configure and query the
  binding; signing and PKESK decryption go through the tss2 ESAPI/TCTI stack
  with the object auth value from the password provider. A missing TPM fails
  with `RNP_ERROR_KEY_ON_TOKEN`, a wrong auth value with
  `RNP_ERROR_BAD_PASSWORD`, and the public key still exports and verifies
  without the TPM. The build without `ENABLE_TPM` is unchanged. Includes
  swtpm-backed gtest coverage and a Linux CI job. (#2845)
* Add an authenticated-output-only decryption mode: with the
  `RNP_VERIFY_AUTHENTICATED_OUTPUT` flag and
  `rnp_op_verify_set_authenticated_output_limit()`, the decrypted plaintext is
  held in memory until the authentication of the encryption layer is verified
  (the SEIPD v1 MDC or the SEIPD v2 summary tag); a truncated, tampered or
  otherwise unauthenticated message produces no output and fails with
  `RNP_ERROR_AUTHENTICATION_FAILED`. The held plaintext is bounded (4 MiB by
  default; a larger message fails with `RNP_ERROR_OUTPUT_LIMIT_EXCEEDED`), and
  a message without integrity protection is refused with
  `RNP_ERROR_DECRYPT_FAILED`. Available on the CLI as
  `rnp --authenticated-output` and `rnpsop decrypt --authenticated-output`.
  (#2840)
* Add a configurable resource profile for verification and decryption:
  `rnp_resource_profile_init()` and `rnp_op_verify_set_resource_profile()`
  bound the input size, decompressed data, packet count, nesting depth,
  signature count, keys per certificate and the verification time. When a
  limit is hit, processing fails with the new `RNP_ERROR_RESOURCE_LIMIT` and
  no verification result is produced. `rnpsop` exposes the limits through the
  repeatable `--resource-limit NAME=VALUE` option and the `RNPSOP_MAX_*`
  environment variables. (#2847)
* Windows MSVC prebuilt bundles for ARM64 (`aarch64-pc-windows-msvc`) and
  for Debug (`-debug` suffix), in addition to the existing x64 Release
  bundle: `ci/build_prebuilt.ps1` runs each requested target and
  configuration in its own Visual Studio developer environment, resolves
  the vcpkg dependencies from the baseline pinned in
  `ci/prebuilt-versions.env` (`VCPKG_COMMIT`) and records the vcpkg commit
  in `MANIFEST.txt`. The static Botan link defines `BOTAN_DLL` empty, so
  the Windows + Botan prebuilt is part of the release matrix again. The
  x64 Release bundle keeps its name and location. (#2857)
* Add `rnpkeys --audit [key...]` (with `--json`) to evaluate keys against the
  active security profile and report hygiene findings with severities and
  one-line remediations: legacy self-signature hashes, missing or excessive
  expiration, weak key sizes and curves, revoked or expired keys still marked
  for new operations, unknown critical subpackets or notations, inconsistent
  key flags, profile-rejected key algorithms, and version 4 keys without a
  post-quantum path. Exit status is 0 for a clean audit, 1 for warnings, and 2
  for failures; the JSON report has a documented schema (#2843).
* Add M-of-N passphrase splitting for key protection: `rnpkeys
  --split-passphrase --shares N --threshold M` replaces a secret key's
  passphrase with a random unlock secret and splits it into N Shamir shares
  over GF(256), while keeping standard OpenPGP secret-key protection. `rnp`
  and `rnpkeys` accept `--shares` in place of `--password` (with optional
  per-share passphrases via `--share-passphrase`); share files carry a magic
  marker, version, random set identifier, threshold, share index and SHA-256
  checksum, and reconstruction runs in constant time with the combined secret
  wiped after use. Add the `rnp_passphrase_split()`,
  `rnp_passphrase_reconstruct()` and `rnp_passphrase_shares_destroy()` FFI
  entry points, tests, and documentation of the ceremony, share file format
  and limits (#2846).
* Explain security policy decisions and load declarative policy files:
  security rules now record their origin (built-in, FIPS, environment,
  admin-set or policy-file) and every rule decision records the firing rule
  and origin. Add `rnp --explain-policy --operation <op> [--algorithm <alg>]`
  to print the rules in effect or explain a specific rejection (policy
  rejection messages point to it), and `rnp --policy-file <file>` plus the
  FFI `rnp_load_security_policy_file()` to load per-action, per-algorithm
  rules from a validated JSON policy file in addition to the built-in
  profiles. New FFI calls `rnp_get_security_rule_origin_at()`,
  `rnp_explain_security_policy()`, `rnp_get_security_decision_count()`,
  `rnp_get_security_decision_at()`, `rnp_add_security_rule_with_origin()` and
  `rnp_ffi_set_security_preset_with_origin()` expose the same provenance and
  diagnostics. (#2844)
* Add `rnpkeys --migrate-pqc` to migrate keys to post-quantum version 6
  certificates: version 6 primary keys gain the missing ML-DSA-65+Ed25519
  signing and ML-KEM-768+X25519 encryption subkeys, and version 4 primary keys
  get a cross-certified version 6 successor carrying the same user IDs, with
  `--dry-run` and `--batch` modes. Add the `rnp_op_generate_set_profile()` FFI
  function to select a named key generation profile, including the RFC 9980
  post-quantum profile, on a key generation operation. (#2842)
* Emit signed operation receipts for sign, encrypt, decrypt and verify. Add
  `rnp <op> --receipt <file>` (with `--receipt-key <key>` where the operation
  has no signing key) and the `rnpsop --receipt <file>` option; add
  `rnp_op_sign_get_receipt()`, `rnp_op_encrypt_get_receipt()`,
  `rnp_op_verify_get_receipt()` and `rnp_op_verify_set_receipt_operation()` to
  the FFI. Receipts are canonical, versioned JSON documents recording the rnp
  version, operation, mode, algorithm and hash, key fingerprints, policy
  profile, timestamps, input and output SHA-256 digests, and failure reasons
  for failed verifications, signed as detached OpenPGP signatures verifiable
  with `rnp --verify`. The schema is documented in `docs/receipts.adoc`.
  (#2841)
* Cache the parsed metadata of GPG and KBX public keyrings in
  `<keyring>.cache` so repeated CLI invocations skip packet parsing and
  indexing. The cache is keyed by the keyring SHA-256 hash and size, the
  librnp version, build features and crypto backend, validated on every load,
  falls back to a full parse when stale or corrupt, never stores secret key
  material or trust status, and follows the keyring permissions. It can be
  disabled with `RNP_NO_KEYRING_CACHE=1` or `RNP_LOAD_SAVE_NO_CACHE`, and
  rebuilt with `RNP_LOAD_SAVE_REBUILD_CACHE` or `rnpkeys --rebuild-keyring-cache`.
  (#2838)
* Make the security profile action-aware: add `RNP_SECURITY_SIGN_KEY`,
  `RNP_SECURITY_SIGN_DATA`, `RNP_SECURITY_ENCRYPT`, `RNP_SECURITY_DECRYPT` and
  `RNP_SECURITY_GENERATE_KEY` flags (and matching `SecurityAction` values) so
  rules can differ between encryption and decryption and between signing and
  verification. Public-key algorithm names such as `RSA` and `ELGAMAL` now
  cover every algorithm identifier in the family. (#2770)
* Mark legacy PKCS#1 v1.5 public-key encryption (RSA and ElGamal PKESK) as
  insecure by default for encryption, rejecting it for new encryption
  following RFC 9580 (which prohibits ElGamal encryption and deprecates
  PKCS#1 v1.5), while keeping decryption of existing messages available.
  Modern encryption subkeys are selected automatically; explicit opt-in is
  available through
  `rnp --allow-legacy-encryption`, `rnp_add_security_rule()` with
  `RNP_SECURITY_ENCRYPT`, and the `rnpsop encrypt --profile=compatibility`
  profile (alias `rfc4880`). Rejection returns
  `RNP_ERROR_DEPRECATED_ALGORITHM`. (#2770)
* Scope the deprecated 64-bit block ciphers (`CAST5`, `3DES`, `IDEA`,
  `BLOWFISH`) to encryption; decryption of existing data remains permitted
  (except where the FIPS profile disables the algorithm). SHA-1 signature
  generation is likewise controlled by explicit signing rules. (#2770)
* Add the `update-key` subcommand to `rnpsop`, refreshing expiration dates on
  keys nearing expiry and upgrading weak self-signature hashes, with support for
  `--signing-only`, `--with-key-password` and `--merge-certs`. (#2755)
* Add `libsopv` (`ENABLE_SOPV`, on by default): a shared library implementing
  the verification-only Stateless OpenPGP C API (`sopv.h`, version 1.2 with
  `validate-userid`; target certificates are supplied through the
  `sop_op_validate_userid_add_certs` extension) built from the librnp objects
  without depending on `librnp.so`, installed with ELF SONAME `libsopv.so.0`;
  the library is in the `sopv` runtime install component and the CC0 `sopv.h`
  header in the `sopv_development` component (RPM packages `libsopv0` and
  `libsopv0-devel`). (#2765)
* Add `rnp_log_set_fd()` and `rnp_log_set_callback()` to direct the library's diagnostic
  log output to a file descriptor or a callback with user context instead of `stderr`.
  Installing a sink enables logging; passing `-1`/`NULL` restores the default. (#1158)
* Add `encrypt` and `decrypt` subcommands to `rnpsop`, with certificate and password
  recipients, encrypt-and-sign, `--session-key-out` and `--with-session-key` session key
  stashing, `--profile` and `--for` selection, and decryption-time signature verification
  via `--verifications-out` and `--verify-with`. Add the supporting FFI calls
  `rnp_op_encrypt_set_text()`, `rnp_op_encrypt_get_session_key()`,
  `rnp_op_verify_add_session_key()`, `rnp_op_verify_get_session_key()` and
  `rnp_key_get_key_flags()`. (#2749)
* Add the `--text` option to `rnp --sign` to create canonical text document
  signatures (OpenPGP signature type 0x01). (#1365)
* Add the `rfc9580` (alias `performance`) and `rfc9980` (alias `security`) profiles to
  `rnpsop generate-key`: v6 certificates with ED448/X448 and
  ML-DSA-65+Ed25519/ML-KEM-768+X25519 respectively, with the user ID optional as
  permitted for v6 certificates. The RSA 4096 profile is named `rfc4880` (aliases
  `default`, `compatibility`); `performance` and `security` previously selected the
  default profile and now select the new profiles. (#2760, #2766)
* Add the `ENABLE_G10` CMake option (on by default). Building with `ENABLE_G10=Off`
  excludes the G10 key store (the GnuPG-style s-expression key format used for the
  `private-keys-v1.d` directory of a GnuPG home) together with its `sexpp` library
  dependency, so the `libsexpp` submodule is not needed for such builds. The G10
  key store FFI entry points keep their symbols, and loading from or saving to
  a G10 key store returns `RNP_ERROR_NOT_SUPPORTED`. (#2252)
* Add `rnp --capabilities`, printing a machine-readable JSON report of the algorithms known
  to rnp and their status in the running build: OpenPGP algorithm identifiers with the
  specification assigning them, backend availability, build gates, policy status and NIST
  quantum security level. The report is generated from the new single-source algorithm
  registry (`src/lib/crypto/alg_registry.cpp`), which a consistency test keeps in sync
  with the compiled-in capabilities of both crypto backends. (#2644)
* Add `--alg` and `--sub-alg` options to `rnpkeys --generate-key` for non-interactive
  selection of primary and subkey algorithms (including RFC 9980 post-quantum algorithms
  such as `ML-DSA-65+ED25519` and `ML-KEM-768+X25519`). (#2616)
* Include the Intended Recipient Fingerprint subpacket (RFC 9580, section 5.2.3.36) in signatures
  created for signed-and-encrypted messages, one per recipient, as recommended by the RFC.
  Subpackets are marked critical in version 6 signatures. Visible in packet dumps and via
  `rnp_signature_subpacket_*()` FFI functions. (#2567)
* Pad version 2 SEIPD messages with a random-length Padding packet, as recommended by
  RFC 9580 sections 5.14 and 10.3.1. The plaintext is padded to the next length bucket
  (512 bytes and up) to obscure its exact size, defending against traffic analysis.
  (#2575)

* SM2, SM3 and SM4 for the OpenSSL backend (`ENABLE_SM2` is on by default there now,
  as it already was for Botan): SM2 key generation, signatures and encryption work on
  OpenSSL 3.x, with the ciphertext and signature formats staying compatible with the
  Botan backend. LibreSSL ships none of the three algorithms, and OpenSSL 1.1.1 cannot
  combine RSA with SM3, so the feature still turns itself off on both. (#1877)

* GCM (AEAD algorithm ID 3, RFC 9580 section 9.6) for message encryption and
  decryption on the Botan and OpenSSL backends, verified against the RFC 9580
  appendix A.11 sample message. OCB remains the default AEAD algorithm. GCM
  support is detected in the crypto backend at configure time and turned off
  automatically when it is not available; it can also be controlled explicitly
  with the `ENABLE_AEAD_GCM` CMake option. (#1771)
* Add `rnp_key_add_photo()` FFI function to add a photo ID (User Attribute packet
  with an Image Attribute subpacket, JPEG or PNG) to a secret primary key, and
  `rnp_uid_get_photo()` to extract the image and detected format from a photo
  User Attribute. Add `rnpkeys --edit-key --add-photo FILE` to add a photo ID and
  `rnpkeys --showphoto KEY` to extract the photo ID to stdout or `--output`. (#1947)
* Support OpenPGP composite post-quantum keys on PKCS#11 tokens: ML-DSA
  composites sign on `CKK_ML_DSA` objects with `CKM_ML_DSA` and ML-KEM
  composites decapsulate on `CKK_ML_KEM` objects with `C_DecapsulateKey` and
  `CKM_ML_KEM`, alongside the classical half (or with one half kept in local
  software secret material). Composite keys use a documented two-component
  `rnp_key_set_pkcs11()` binding (classical URI or `software`, then
  post-quantum URI or `software`); the token object's `CKA_KEY_TYPE` and
  `CKA_PARAMETER_SET` are validated, PIN and mechanism errors are mapped to rnp
  errors, and `rnp_key_get_pkcs11_info()` describes the composite binding.
  Covered by an in-tree PKCS#11 3.2 test module and
  `test_ffi_pkcs11_pqc_composite` in CI. (#2813)

* Build Windows installers in CI (`.github/workflows/windows-installer.yml`):
  CPack produces an NSIS `.exe` and a WiX `.msi` from the static x64 MSVC
  build, installing the `rnp`, `rnpkeys` and `rnpsop` command-line tools and
  the librnp libraries and headers into `C:\Program Files\rnp`. (#1405)

#### General

* Write and parse KBX version 2 PGP blobs for v5/v6 keys with 32-byte
  fingerprints, restoring GnuPG interoperability and making keyrings saved by
  earlier versions readable so the affected keys can be recovered. (#2812)
* Print a note when verifying a `*.sig` file that contains an embedded
  signed message, so it is not mistaken for a detached signature
  verification. (#2891)
* Check the public point length instead of the curve generator length when
  computing an Ed25519/Curve25519 keygrip, so a malformed G10 secret key with
  an empty public point fails with `RNP_ERROR_BAD_PARAMETERS` instead of
  throwing `std::length_error`. (#2874)
* Add a standalone installed-library API test project in `src/tests/installed/`
  and `ci/tests/installed-cli-tests.sh`, so the public FFI and CLI test suite can
  be run against packaged installations, and exercise the installed API project
  in the downstream-consumer CI check. (#1435)
* Expand the installed-library API test project in `src/tests/installed/` with
  armored and binary public and secret key import and export, detached and
  cleartext signatures, password-protected keys, multiple recipients,
  invalid-input error paths and return codes, and deterministic version and
  capability checks, run as separate CTest cases against shared and static
  installations by `ci/tests/downstream-consumer.sh`. (#2919)
* Expand the GnuPG interoperability matrix in `ci/interop_matrix.py` with
  RFC 9580 version 6 cross-implementation cases (explicit skips record the
  missing key version or algorithm), multiple signatures, compressed and
  armored combinations, interleaved encrypted and signed layers, unknown
  non-critical packets, and malformed-input fixtures kept separate from the
  valid-message results in the Markdown and JSON outputs. (#2918)
* Add a `cppcheck` GitHub Actions workflow that reports warning,
  performance and portability findings in the job log and step summary. (#1493)
* Turn the `cppcheck` and `clang-tidy` workflows into baseline-gated checks:
  record per-tool/configuration baselines under `ci/static-analysis/`, fail on
  new high-severity findings and on high-severity findings on changed lines,
  and report the remaining legacy inventory for burn-down. Resolve the initial
  high-severity clang-tidy findings (explicit string-comparison results,
  checked integer parsing, widening casts, copy-constructor base
  initialization, and static initialization of constant tables). (#2917)
* Return an `errors` array from `rnp_import_keys()` describing keys or key
  components that failed to parse or were skipped, with input offset, packet
  tag/type, error description and the owning key fingerprint when known. (#1167)
* Bound non-indefinite packet data sources to their declared lengths and hash
  signatures wrapping non-literal OpenPGP messages at their layer, so
  interleaved encrypted and signed messages decrypt and verify correctly and
  signatures from all signed layers are reported through the FFI. (#1242)
* Avoid spurious GCC `-Wnonnull-compare` warnings when logging a key by moving
  the null check into `rnp::log_key()` rather than the `RNP_LOG_KEY` macro. (#2924)
* Preserve the v5/v6 public key material length and secret key length fields
  when a key packet is copied or assigned, so v6 keys keep those fields across
  copies. (#2838)
* Initialize the curve and the ECDH key-derivation and key-wrap parameters of
  the elliptic-curve key material, so that copying an ECDSA key does not read
  the uninitialized ECDH fields. UndefinedBehaviorSanitizer reported the load
  of an invalid `pgp_symm_alg_t` value in the ECDSA P-256 known-answer test. (#2858)
* Canonical text signatures (type 0x01) now convert only LF and CRLF line
  endings to CRLF for hashing. Extra CRs before LF, lone CRs and a trailing CR
  at end of file are hashed as content, so texts differing only in CR runs are
  no longer treated as the same signed document. This matches other OpenPGP
  implementations using the `\r?\n` -> `\r\n` canonicalization. Signatures
  over such text created by older implementations that collapsed repeated CRs
  are no longer verified; no compatibility fallback is provided because it
  would restore the document ambiguity. (#2771)
* Compute the AEAD chunk size with an unsigned `size_t` shift in the writer, as the
  reader already does, so the computation is well-defined on 32-bit platforms (#1627).
* Do not print the notice about the empty keyring directory when `rnpkeys` runs
  the key generation command, since the keyrings are about to be filled by the
  generation itself. The notice is still displayed for the other commands. (#2214)
* Write UTF-8 output correctly to the Windows console: the console output code page is
  switched to UTF-8 for the duration of `rnp` and `rnpkeys` and restored afterwards, so
  non-ASCII output such as userids is no longer displayed as mojibake. Output redirected
  to a file or a pipe is left untouched. (#1370)
* Check that the home directory is actually writable on Windows by creating and
  removing a test file, since `_waccess()` reports success for write access on
  directories regardless of the ACLs and the read-only attribute, so a
  non-writable home directory passed the check and failed later with a
  confusing error while setting up the keystore. (#1515)
* Fix shifted curve names for RFC 9980 post-quantum composite algorithms in `rnp --list-packets` output. (#2616)
* Enforce OpenSSL 3.5+ at both CMake configure time and compile time when building with `ENABLE_PQC=ON`. (#2616)
* Enable PQC in the OpenSSL prebuilt libraries (including Windows MSVC) and verify PQC support in `ci/test_prebuilt.sh`. (#2616)
* Report an error when a write to the output file cannot be completed in full
  (for example on a full filesystem or when a file size limit is hit), instead
  of silently dropping the remaining data and reporting success while the
  output is truncated. (#2590)
* Do not mark cryptographically valid v3/v4/v5 signatures as invalid only because of mismatching left 16 bits of the hash (v6 signatures are still rejected, as required by RFC 9580). Fixes import of some real-world keys (#2191).
* Write the `-----END-----` trailer of armored data also when the CRC24 footer is
  omitted for version 6 keys, version 6 signature sequences and version 2 SEIPD
  messages. Such armored output, including rnp's own version 6 detached signatures,
  could not be read back without the trailer. (#2607)
* Omit the CRC24 footer, as RFC 9580 requires, also from armored version 6 keys and
  signature sequences which contain a packet of 8384 octets or more, such as the
  signature packets of a SLH-DSA key. The footer was kept for them because the
  four-octet packet length was read incorrectly. (#2607)
* Generate version 6 keys automatically when using version-6-only PQC algorithms
  (all PQ(/T) algorithms other than `ML-KEM-768+X25519` per RFC 9980), promote
  and inherit the primary key version when generating primary and subkey pairs
  via `rnp_generate_key_json` and `rnp_generate_key_ex`, and reject version
  mismatches between primary keys and subkeys. Fixes reload of exported keys
  carrying composite PQC subkeys (#2613).
* Allow primary keys restricted to the certification usage to add subkeys, so
  that PQC signing and encryption subkeys can be generated through
  `rnp_op_generate_subkey_create()` on certify-only primary keys (#2614).
* Fix the OpenSSL backend when it is built against LibreSSL: ECDH key wrap and
  Ed25519 keys did not work, exported X25519 secret keys were not clamped,
  RSA secret key and DSA key validation were skipped, and AEAD was disabled
  even though LibreSSL provides GCM. AEAD-GCM now works on LibreSSL, and the
  backend is covered by a continuous integration job. (#2620)
* Dump the salt of a version 6 One-Pass Signature packet as hex. The JSON packet dump
  (`rnp --list-packets --json`) failed with an "invalid UTF-8 byte" error for practically
  every message with a version 6 One-Pass Signature packet, because the random salt was
  added as a string. The text dump printed the salt without its value and omitted the
  fingerprint of the signing key. (#2622)
* Recognize the provisional public key algorithm identifiers 105 to 119 that rnp 0.18.x
  used for the post-quantum algorithms while their specification was still a draft. A key
  with one of them is skipped with a message that names the identifier and its replacement
  in rnp 0.19.0, both in the `rnp --list-packets` output and in the log. The key cannot be
  read and must be generated again, see "Post-quantum keys made with rnp 0.18.x" in
  `docs/crypto-backends.adoc`. (#2623)
* Expand a leading tilde in the `--homedir` path (`~`, `~/...`, and `~user/...`),
  as GnuPG does, instead of looking for a directory literally named `~`. (#110)
* Write CLI output through a temporary file in the target directory and rename it
  when the operation succeeds, so a failed verification, decryption, signing or
  encryption no longer leaves a truncated output file behind. (#573)
* CLI validation fixes made while sharing the option definitions:
  `--pass-fd` now requires a numeric descriptor, `--numtries unlimited` works,
  empty `--recipient` values and invalid compression levels fail instead of being
  ignored, `rnp --results` writes to the results stream, `--help` no longer
  conflicts with a command, and `rnpkeys --help` reports the correct default RSA
  key size (3072). (#2774)
* Keep the dynamic-loader library in `librnp`'s link interface on glibc older
  than 2.34 (Debian 11, RHEL 8), where `dlopen`/`dlsym` are not yet part of
  libc. Static builds there failed to link with `undefined reference to
  'dlsym'` because the library was dropped from the exported metadata for the
  prebuilt tarballs; it is now omitted only when the probe finds `dlsym` in
  libc. (#2824)

* Bring the Python CLI test scripts (`src/tests/cli_*.py`, `gnupg.py`, `rnp.py`)
  into PEP8 compliance: fix comparisons to `None`/`False`, split multiple
  statements per line, convert lambda assignments to nested functions, and
  normalize spacing, blank lines and continuation indentation, with no change
  to test behavior. (#640)

#### Changed

* Speed up CFB decryption by processing up to 32 full ciphertext blocks per
  backend bulk block-encryption call, handling partial blocks, chunk
  boundaries and in-place operation; CFB encryption and existing semantics
  are unchanged. (#765)
* Make FFI password handling consistent (issue #930): the password provider callback is
  used only to retrieve existing credentials (unlocking, unprotecting, signing,
  decrypting and re-protecting existing secret keys, decrypting symmetrically encrypted
  messages, and hardware token PIN/auth values). New passwords are always explicit:
  `rnp_op_encrypt_add_password()` rejects a NULL password with
  `RNP_ERROR_NULL_POINTER` instead of consulting the provider,
  `rnp_generate_key_json()` requires a `"password"` member in the `"protection"` object,
  and the deprecated `rnp_op_generate_set_request_password()` returns
  `RNP_ERROR_NOT_SUPPORTED` for `request == true` (and execution fails with the same
  error instead of generating an unprotected key). Re-protecting an encrypted key with
  `rnp_key_protect()`/`rnp_key_protect_ex()` asks the provider for the existing key
  password with the `"unlock"` context instead of `"protect"`, and
  `rnp_op_generate_execute()` keeps the explicit protection password for re-execution.
  The CLI asks the provider explicitly through `rnp_request_password()` when it needs a
  new symmetric encryption password.
* Add `rnp_key_certification_revocation_create()` to create an editable
  certification revocation signature for a user ID, which can be customized and
  signed with `rnp_key_signature_sign()` like other key signatures. (#1215)
* Honor `--numtries` in the CLI and add `rnp_ffi_set_password_tries()` to set the
  password provider attempt limit. Wrong key passwords are retried up to the
  limit, symmetric decryption attempts follow it, and `unlimited` keeps asking
  until the provider stops supplying passwords; password confirmation prompt
  loops are bounded by the same option. Unless `--numtries` is given, the
  historical key-unlock single attempt remains unchanged while symmetric
  decryption still defaults to three attempts. (#913)
* Clarify the `rnp_key_valid_till()` / `rnp_key_valid_till64()` documentation:
  the returned timestamp is the end of the single validity window for normal
  key usage as of the current time, including expiration and revocation, and
  is not a general "valid at an arbitrary past time" query. (#1483)
* Botan 4 readiness while keeping the existing Botan 2/3 support: the
  version floors are unchanged (Botan 2.14, Botan 3.0, Botan 3.6 for the
  crypto refresh, Botan 3.7 for PQC). A scheduled `botan-master` workflow
  builds rnp and runs the test suite against Botan's `master` branch weekly
  and on demand, so changes headed for Botan 4 surface early;
  `cmake/Modules/FindBotan.cmake` also searches the `botan-4` layout; the
  Botan 4 code path loads EC public keys through
  `botan_pubkey_load_ecdsa()`/`botan_pubkey_load_ecdh()` instead of
  referencing the removed `*_sec1` loaders, and the configure probe selects
  the loader for the detected Botan major version; and the Botan backend
  uses the non-deprecated Botan 3 spellings (`PKCS1v15(Raw,...)` for RSA
  PKCS#1 v1.5 signatures and `SM2` instead of `SM2_Sig`) that Botan 2 and 3
  also accept. (#2562)
* Verifying a composite post-quantum signature (ML-DSA with EdDSA or ECDSA)
  checks the ML-DSA component on a worker thread while the EdDSA/ECDSA
  component is checked on the calling thread, so the verification costs the
  slower component instead of the sum of both. Every component must still
  verify; where threads are unavailable the components are checked serially as
  before. (#2836)
* RSA key generation with the Botan backend searches the two prime candidates
  concurrently on worker threads for RSA-2048 and larger non-FIPS builds,
  using the backend RNG and primality test with a small-prime sieve and the
  same key construction and validation as the serial path. FIPS builds and
  builds where threads are unavailable keep the serial backend key generation
  path. (#2837)
* Vectorise ASCII armour encoding/decoding and CRC-24 for x86_64 (AVX2 with
  runtime CPUID selection) and AArch64 (NEON), keeping the scalar path as the
  fallback for other CPUs. Armour output and malformed-input rejection are
  unchanged, and CRC-24 now uses the shared implementation for all crypto
  backends. (#2835)
* Overlap input prefetch and output writes with the crypto stage on worker
  threads when decrypting, verifying, encrypting or signing an input file with
  a known size of at least 4 MiB to a file or stdout. Each stage uses a bounded
  ring of four 32 KiB buffers (128 KiB per stage), so the format is unchanged
  and the extra memory stays bounded by the ring. Small inputs, memory and
  callback streams, and builds where a worker thread cannot be started keep
  the single-threaded path. (#2839)
* Encrypting to four or more recipients prepares the public-key encrypted
  session key packets of the recipients concurrently on worker threads, keeping
  the recipient order in the output, so a message to a large group no longer
  costs the sum of all recipient key wraps. The thread library is now part of
  librnp's link interface (`find_dependency(Threads)` in the CMake package
  config); where threads are unavailable the packets are prepared serially as
  before. (#2834)
* Decrypting a message with a hidden recipient (an all-zero key ID or an
  anonymous v6 PKESK) tries the candidate secret keys concurrently on worker
  threads, committing the results in key ring order and stopping at the first
  success; candidate keys that are external, on a smartcard or on a PKCS#11
  token keep the serial path, and key unlocking and the password provider stay
  on the calling thread. The thread pool size is configurable with the new
  `rnp_ffi_set_max_threads()` and `rnp_ffi_get_max_threads()` FFI calls or the
  `RNP_THREADS` environment variable: the default is one thread per available
  hardware core, capped at `RNP_MAX_THREADS_LIMIT` (16), values of 0 and 1 run
  serially, and invalid environment values are ignored. The setting also
  bounds the multi-recipient encryption path. (#2834)
* Size the AES key-wrap algorithm name buffers so that GCC
  `-Wformat-truncation` does not warn on the `AES-%zu` formatting in the Botan
  backend code. (#2764)
* `rnp`, `rnpkeys` and `rnpsop` now share one command/option definition table and
  option parser instead of three independent parsers. Options are parsed into
  typed option structures, `--help` and the man page option summaries are
  generated from the shared definitions, and a drift test keeps the checked-in
  man fragments in sync. The exit-code mapping is centralised and documented in
  the man pages. Existing option spellings, aliases and argument syntax remain
  compatible. (#2774)
* Rename the feature-indicator macros defined in `<rnp/rnp_export.h>` from
  `RNP_EXPERIMENTAL_CRYPTO_REFRESH` and `RNP_EXPERIMENTAL_PQC` to
  `RNP_CRYPTO_REFRESH` and `RNP_PQC`, as crypto-refresh (RFC 9580) and
  post-quantum support are no longer experimental. Callers gating on the old
  names must update their preprocessor checks. (#2761)
* The crypto-refresh (RFC 9580) support is now enabled by default, producing
  version 6 keys and signatures, AEAD-protected version 2 SEIPD messages and
  Argon2 key protection where the backend and the recipients allow it. Configure
  with `-DENABLE_CRYPTO_REFRESH=OFF` for the legacy behavior; note that the
  crypto-refresh requires Botan 3.6+ or OpenSSL 3.x. (#2565)
* The post-quantum cryptography support (ML-KEM, ML-DSA and SLH-DSA composites
  for version 6 keys) is now enabled by default (`ENABLE_PQC=Auto`): configure
  turns it on when the crypto backend provides the algorithms (Botan 3.10+ with
  the required modules, or OpenSSL 3.5+) and off with a notice otherwise, so
  builds against older libraries are unaffected. Use `-DENABLE_PQC=ON` to make
  the backend checks fatal or `-DENABLE_PQC=OFF` to leave the algorithms out. (#2606)
* The prebuilt static-library tarballs are built against Botan 3.14.1 and
  OpenSSL 3.6.5. CI publishes release artifacts unsigned and the release
  officer signs them locally with `ci/release-sign.sh` using rnp itself
  instead of GnuPG, which allows a version 6 release key with post-quantum
  subkeys that GnuPG cannot read. Every asset carries two detached
  signatures, `.asc` made by the classical signing subkeys and `.pq.asc` by
  the post-quantum signing key; signing fails when a signer class is absent
  or a signing key expires within 90 days. A monthly `key-lifecycle` workflow
  checks the published key 45 days ahead. (#2606, #2636)
* OpenSSL backend: validate an RSA secret key by the relations between its
  secret and public fields (n = p * q, e * d = 1 mod lcm(p - 1, q - 1), and
  u * p = 1 mod q with OpenSSL 3) without testing p and q for primality. With
  OpenSSL 3 those tests took about 270 ms for a 4096-bit key each time a protected
  key was used. In `ENABLE_FIPS_MODE` builds, and when OpenSSL takes RSA keys from a
  FIPS provider, the provider still validates the key pair. OpenSSL 1.1.1 and
  LibreSSL get the same relations, without u. (#2624)

#### Security

* Enforce FIPS-approved S2K mechanisms in `ENABLE_FIPS_MODE=On` builds: the
  FIPS security profile disables the non-approved Argon2, simple, salted and
  experimental S2K specifiers at all times, and evaluates the S2K KDF hash,
  for both secret key protection and decryption (unlock, unprotect and
  re-protection) and for password-based SKESK encryption and decryption.
  Iterated-and-salted S2K with an approved hash remains available; an
  explicit override rule (for example
  `{"kind":"s2k","type":"argon2","verdict":"allow","override":true}`)
  re-enables a mechanism according to policy. The policy engine now also
  accepts `experimental` as an `s2k_type`. (#2920)
* Ignore unknown non-critical packets (type IDs 40-63) and padding packets wherever they are
  encountered in key sequences and messages, as required by RFC 9580 sections 4.3 and 5.14.
  Unknown critical packets still invalidate the whole sequence. (#2561)
* Harden the `libsopv` parsers and verification policy: reject malformed packet
  streams and cleartext armor, enforce the weak-hash policy, and fix an
  off-by-one read in cleartext armor validation. (#2768, #2795)
* Omit the CRC24 footer where its generation is prohibited by RFC 9580 section 6.1:
  armored version 6 keys, version 6 signature sequences, and messages ending with
  a version 2 SEIPD packet no longer carry it. (#2564)

* Refuse to decrypt obsolete Symmetrically Encrypted Data packets (tag 9, no integrity protection) by default,
  as recommended by RFC 9580 section 5.7. Use `RNP_VERIFY_ALLOW_UNPROTECTED` flag for `rnp_op_verify_set_flags()`
  or `--allow-unprotected` CLI option to override. (#2136)
* Wipe the buffers that hold cleartext secret key material before they are released: the raw
  packet of a key, the memory buffers used to write a secret key packet in the OpenPGP and
  G10 formats, the encoded post-quantum composite private keys, and the G10 secret key
  s-expressions together with the output of a failed G10 decryption. Reported as
  GHSA-vxmv-743j-cx55 by Ana Bobillo.
* Check accesses to C++ standard library containers at run time in all build types: an
  out-of-range access to a `std::vector` or a `std::string` stops the program instead of
  reading or writing other memory. The new `ENABLE_BOUNDS_CHECKS` CMake option turns the
  checks off. (#2944)
* Harden armored and signed stream handling, OpenSSL key and cipher allocation
  checks, and packet-grip dumping: read headerless base64 armor through the
  CRC-aware path without touching an absent CRC context, avoid a double skip
  when the base64 source is exhausted, stop a signed-stream update after
  handling a wrapped buffer, release AEAD contexts when setting additional
  data fails, return failure from password-based key wrapping when AEAD is
  disabled, check the `BN_CTX_get()` results in the OpenSSL RSA and ElGamal
  key paths, avoid zero-length MPI comparisons and copies, preserve an empty
  embedded-signature copy, and report a grip calculation failure in the
  packet dumper instead of aborting.

#### FFI

* Define the RFC 9980 `RNP_ALGNAME_*` post-quantum algorithm name macros unconditionally in `<rnp/rnp.h>` so callers do not need `RNP_PQC` defined just to reference algorithm names; use `rnp_supports_feature()` to query runtime availability. (#2616)
* When a Symmetrically Encrypted Data packet is refused, `rnp_op_verify_get_protection_info()`
  reports mode `cfb`, cipher `unknown`, and valid false. Decryption still fails with
  `RNP_ERROR_DECRYPT_FAILED` and no payload is written. `rnp_decrypt()` success does not
  by itself mean that an encryption layer was present; use the verify operation to read
  protection info. This does not change decryption of literal, compressed, signed, MDC,
  or AEAD data. (#1826)
* Declare `rnp_entropy_encode_human_readable()`, `rnp_entropy_decode_human_readable()`,
  `rnp_entropy_encoding_validate()`, `rnp_backup_archive_create()` and
  `rnp_backup_archive_load()` inside the `extern "C"` block of `rnp/rnp.h`. They were
  declared after its closing brace, so a C++ consumer such as Thunderbird resolved them to
  mangled names and failed to link. (#2617)

### 0.18.1 [2025-11-21]

#### Security

* Fixed a vulnerability in session key generation for PKESK (Public Key Encrypted Session Key) packets.
Session keys were generated without cryptographically random values.

* CVE: [CVE-2025-13470](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-13470)
* Ribose CNA Advisory: https://cve.ribose.com/advisories/ra-2025-11-20/
* Red Hat CVE: https://access.redhat.com/security/cve/cve-2025-13402  

### 0.18.0 [2025-05-24] -- RETRACTED, DON'T USE

**SECURITY WARNING:** This version contains a vulnerability in session key generation for
PKESK (Public Key Encrypted Session Key) packets. Session keys are generated
without cryptographically random values. All users must upgrade
to 0.18.1 or later immediately.

#### General

* Discourage use of EAX AEAD mode
* Generate RSA 3072-bit keys by default
* Support dearmoring of GnuPG-armored files (with ARMORED FILE header)
* Generate rnp_ver.h header
* Support DSA 4096 bit keys as some entities use them
* Mark signatures, produced by encrypt-only key or subkey, as invalid
* Allow extra spaces during armored key import
* Better support of Botan 3.5.0+
* Compatibility fixes for different systems
* Update hash function from the weak one on change of the key expiration
* Do not allow 64-bit ciphers for encryption without explicit option
* Internal refactoring and performance updates

#### FFI

* Added functions rnp_signature_error_count()/rnp_signature_error_at() to check why signature validation failed.
* Added functions to create and customize key certifications: rnp_key_certification_create(), rnp_key_signature_set_*/rnp_key_signature_get_*

### 0.17.1 [2024-04-08]

#### General

* Added support for Botan 3.
* Updated support for OpenSSL 3.
* Added support for mimemode in literal data packet.
* Relaxed Base64 decoding to allow spaces after the checksum.

#### FFI

* Added function `rnp_signature_get_features()`.

### 0.17.0 [2023-05-01]

#### General

* Added support for hidden recipient during decryption.
* Added support for AEAD-OCB for OpenSSL backend.
* Improve support for offline secret keys during default key selection.
* Support for GnuPG 2.3+ secret key store format.
* SExp parsing code is moved to separate library, https://github.com/rnpgp/sexp.
* Mark subkeys as expired instead of invalid if primary key is expired.
* AEAD: use OCB by default instead of EAX.
* Do not attempt to validate signatures of unexpected types.
* Use thread-safe time and date handling functions.
* Added ENABLE_BLOWFISH, ENABLE_CAST5 and ENABLE_RIPEMD160 build time options.
* Do not use `EVP_PKEY_CTX_set_dsa_paramgen_q_bits()` if OpenSSL backend version is < 1.1.1e.
* Corrected usage of CEK/KEK algorithms if those differs.

#### FFI

* Added function `rnp_signature_export()`.
* Added flag `RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT` to `rnp_op_verify_set_flags()`.

#### CLI

* Added default armor message type for `--enarmor` command.
* Added command `--set-filename` to specify which file name should be stored in message.
* Added `--add-subkey` subcommand to the `--edit-key`.
* Added `set-expire` subcommand to the `--edit-key`.
* Added `--s2k-iterations` and `--s2k-msec` options to the `rnp`.
* Added `--allow-weak-hash` command to allow usage of weak hash algorithms.
* Report number of new/updated keys during the key import.

### 0.16.3 [2023-04-11]

#### Security

* Fixed issue with possible hang on malformed inputs (CVE-2023-29479).
* Fixed issue where in some cases, secret keys remain unlocked after use (CVE-2023-29480).

### 0.16.2 [2022-09-20]

#### General

* Fixed CMake issues with ENABLE_IDEA and ENABLE_BRAINPOOL.

### 0.16.1 [2022-09-06]

#### General

* Ensure support for RHEL9/CentOS Stream 9/Fedora 36, updating OpenSSL backend support for v3.0.
* Optional import and export of base64-encoded keys.
* Optional raw encryption of the data.
* Optional overriding of the current timestamp.
* Do not fail completely on unknown signature versions.
* Do not fail completely on unknown PKESK/SKESK packet versions.
* Support armored messages without empty line after the headers.
* Added automatic feature detection based on backend.

#### Security

* Separate security rules for the data and key signatures, extending SHA1 key signature support till the Jan, 19 2024.
* Set default key expiration time to 2 years.
* Limit maximum AEAD chunk bits to 16.

#### FFI

* Changed behaviour of `rnp_op_verify_execute()`: now it requires single valid signature to succeed.
* Added function `rnp_op_verify_set_flags()` to override default behaviour of verification.
* Added function `rnp_key_is_expired()`.
* Added function `rnp_op_encrypt_set_flags()` and flag `RNP_ENCRYPT_NOWRAP` to allow raw encryption.
* Added flag `RNP_LOAD_SAVE_BASE64` to the function `rnp_import_keys()`.
* Added flag `RNP_KEY_EXPORT_BASE64` to the function `rnp_key_export_autocrypt()`.
* Added function `rnp_set_timestamp()` to allow to override current time.
* Update security rules functions with flags `RNP_SECURITY_VERIFY_KEY` and `RNP_SECURITY_VERIFY_DATA`.

#### CLI

* Make password request more verbose.
* Print `RSA` instead of `RSA (Encrypt and Sign)` in the key listing to avoid confusion.
* Added option `--source` to specify detached signature's source file.
* Added option `--no-wrap` to allow raw data encryption.
* Added option `--current-time` to allow to override current timestamp.
* Strip known extensions (like `.pgp`, `.asc`, etc.) when decrypting or verifying data.
* Display key and signature validity status in the key listing.
* Do not attempt to use GnuPG's config to set default key.

### 0.16.0 [2022-01-20]

#### General

* Added support for OpenSSL cryptography backend so RNP may be built and used on systems without the Botan installed.
* Added compile-time switches to disable certain features (AEAD, Brainpool curves, SM2/SM3/SM4 algorithms, Twofish)
* Fixed possible incompatibility with GnuPG on x25519 secret key export from RNP to GnuPG.
* Fixed building if Git is not available.
* Fixed export of non-FFI symbols from the rnp.so/rnp.dylib.
* Fixed support for Gnu/Hurd (absence of PATH_MAX).
* Added support for `None` compression algorithm.
* Added support for the dumping of notation data signature subpackets.
* Fixed key expiration time calculation in the case with newer non-primary self-certification.
* Improved performance of key import (no key material checks)

#### Security

* Added initial support for customizable security profiles.
* Mark SHA1 signatures produced later than 2019-01-19, as invalid.
* Mark MD5 signatures produced later than 2012-01-01, as invalid.
* Remove SHA1 and 3DES from the default key preferences.
* Use SHA1 collision detection code when using SHA1.
* Mark signatures with unknown critical notation as invalid.
* Do not prematurely mark secret keys as valid.
* Validate secret key material before the first operation.
* Limit the number of possible message recipients/signatures to a reasonable value (16k).
* Limit the number of signature subpackets during parsing.

#### FFI

* Added functions `rnp_backend_string()` and `rnp_backend_version()`.
* Added functions `rnp_key_25519_bits_tweaked()` and `rnp_key_25519_bits_tweak()` to check and fix x25519 secret key bits.
* Added security profile manipulation functions: `rnp_add_security_rule()`, `rnp_get_security_rule()`, `rnp_remove_security_rule()`.
* Added function `rnp_signature_get_expiration()`.
* Deprecate functions `rnp_enable_debug()`/`rnp_disable_debug()`.

#### CLI

* Write new detailed help messages for `rnp` and `rnpkeys`.
* Added `-` (stdin) and `env:VAR_NAME` input specifiers, as well as `-` (stdout) output specifier.
* Do not fail with empty keyrings if those are not needed for the operation.
* Added algorithm aliases for better usability (i.e. `SHA-256`, `SHA256`, etc.).
* Added option `--notty` to print everything to stdout instead of TTY.
* Added command `--edit-key` with subcommands `--check-cv25519-bits` and `--fix-cv25519-bits`.
* Remove support for `-o someoption=somevalue`, which is unused.
* Remove no longer used support for additional debug dumping via `--debug source.c`.

### 0.15.2 [2021-07-20]

#### General

* Be less strict in userid validation: allow to use userids with self-signature, which has key expiration in the past.
* Do not mark signature as invalid if key which produced it is expired now, but was valid during signing.
* Fix incorrect key expiration calculation in some cases.
* Fix incorrect version number in the `version.txt`.

#### FFI

* Add function `rnp_key_get_default_key()` to pick the default key/subkey for the specific operation.
* Allow to pass NULL hash parameter to `rnp_key_add_uid()` to pick the default one.
* Use the same approach as in `rnp_op_encrypt_add_recipient()` for encryption subkey selection in `rnp_key_export_autocrypt()`.

#### CLI

* `rnp`: Show error message if encryption failed.
* `rnpkeys` : Add `--expiration` option to specify expiration time during key generation.

### 0.15.1 [2021-05-28]

#### General

* Make man pages building optional.
* Fixed updating of expiration time for a key with multiple user ids.
* Fixed key expiry check for keys valid after the year 2038.
* Pick up key expiration time from direct-key signature or primary userid certification if available.

#### FFI

* Added function `rnp_key_valid_till64()` to correctly handle keys which expire after the year 2038.
* Added `RNP_FEATURE_*` defines to be used instead of raw strings.

#### Security

* Fixed issue with cleartext key data after the `rnp_key_unprotect()`/`rnp_key_protect()` calls (CVE-2021-33589).

### 0.15.0 [2021-04-04]

#### General

* Added CMake options to allow offline builds, i.e. without Googletest/ruby-rnp downloads.
* Removed major library version from the library name (librnp-0.so/dll -> librnp.so/dll).
* Improved handling of cleartext signatures, when empty line between headers and contents contains some whitespace characters.
* Relaxed requirements for the armored messages CRC (allow absence of the CRC, and issue warning instead of complete failure).
* Updated build instructions for MSVC.
* Improved support of 32-bit platforms (year 2038 problem).

#### CLI

* Added up-to-date manual pages for `rnp` and `rnpkeys`.
* rnpkeys: added `--remove-key` command.

#### FFI

* Added up-to-date manual page for `librnp`.
* Added function `rnp_signature_remove`
* Added function `rnp_uid_remove`
* Added function `rnp_key_remove_signatures` for batch signature removal and filtering.

### 0.14.0 [2021-01-15]

#### General

* Improved key validation: require to have at least one valid, non-expiring self signature.
* Added support for 'stripped' keys without userids and certifications but with valid subkey binding signature.
* Added support for Windows via MinGW/MSYS2.
* Added support for Windows via MSVC.
* Fixed secret key locking when it is updated with new signatures/subkeys.
* Fixed key expiry/flags calculation (take in account only the latest valid self-signature/subkey binding).
* Fixed MDC reading if it appears on 8k boundary.
* Disabled logging by default in release builds and added support for environment variable `RNP_LOG_CONSOLE` to enable it back.
* Fixed leading zeroes for secp521r1 b & n field constants.
* Allowed keys and signatures with invalid MPI bit count.
* Added support for private/experimental signature subpackets, used by GnuPG and other implementations.
* Added support for reserved/placeholder signatures.
* Added support for zero-size userid/attr packet.
* Relaxed packet dumping, ignoring invalid packets and allowing to find wrong packet easier.
* Improved logging of errored keys/subkeys information for easier debugging.
* Fixed support for old RSA sign-only/encrypt-only and ElGamal encrypt-and-sign keys.
* Fixed support for ElGamal keys larger then 3072 bits.
* Fixed symbol visibility so only FFI functions are exposed outside of the library.
* Added support for unwrapping of raw literal packets.
* Fixed crash with non-detached signature input, fed into the `rnp_op_verify_detached_create()`.
* Significantly reduced memory usage for the keys large number of signatures.
* Fixed long armor header lines processing.
* Added basic support for GnuPG's offline primary keys (`gnupg --export-secret-subkeys`) and secret keys, stored on card.
* Fixed primary key binding signature validation when hash algorithm differs from the one used in the subkey binding signature.
* Fixed multiple memory leaks related to invalid algorithms/versions/etc.
* Fixed possible crashes during processing of malformed armored input.
* Limited allowed nesting levels for OpenPGP packets.
* Fixed support for text-mode signatures.
* Replaced strcpy calls with std::string and memcpy where applicable.
* Removed usage of mktemp, replacing it with mkstemp.
* Replaced usage of deprecated `botan_pbkdf()` with `botan_pwdhash()`.
* Added support for the marker packet, issued by some implementations.
* Added support for unknown experimental s2ks.
* Fixed armored message contents detection (so armored revocation signature is not more reported as the public key).
* Changed behaviour to use latest encryption subkey by default.
* Fixed support for widechar parameters/file names on Windows.
* Implemented userid validity checks so only certified/non-expired/non-revoked userid may be searched.
* Fixed GnuPG compatibility issues with CR (`\r`) characters in text-mode and cleartext-signed documents.
* Improved performance of the key/uid signatures access.
* Migrated tests to the Python 3.
* Migrated most of the internal code to C++.

#### CLI

* Do not load keyring when it is not required, avoiding extra `keyring not found` output.
* Input/output data via the tty, if available, instead of stdin/stdout.
* Fixed possible crash when HOME variable is not set.
* rnpkeys: Added `--import-sigs` and changed behavior of `--import` to check whether input is key or signature.
* rnpkeys: Added `--export-rev` command to export key's revocation, parameters `--rev-type`, `--rev-reason`.
* rnpkeys: Added `--revoke-key` command.
* rnpkeys: Added `--permissive` parameter to `--import-keys` command.
* rnpkeys: Added `--password` options, allowing to specify password and/or generate unprotected key.

#### FFI

* Added keystore type constants `RNP_KEYSTORE_*`.
* Added `rnp_import_signatures`.
* Added `rnp_key_export_revocation`.
* Added `rnp_key_revoke`.
* Added `rnp_request_password`.
* Added `rnp_key_set_expiration` to update key's/subkey's expiration time.
* Added flag `RNP_LOAD_SAVE_PERMISSIVE` to `rnp_import_keys`, allowing to skip erroneous packets.
* Added flag `RNP_LOAD_SAVE_SINGLE`, allowing to import keys one-by-one.
* Added `rnp_op_verify_get_protection_info` to check mode and cipher used to encrypt message.
* Added functions to retrieve recipients information (`rnp_op_verify_get_recipient_count`, `rnp_op_verify_get_symenc_count`, etc.).
* Added flag `RNP_KEY_REMOVE_SUBKEYS` to `rnp_key_remove` function.
* Added function `rnp_output_pipe` allowing to write data from input to the output.
* Added function `rnp_output_armor_set_line_length` allowing to change base64 encoding line length.
* Added function `rnp_key_export_autocrypt` to export public key in autocrypt-compatible format.
* Added functions to retrieve information about the secret key's protection (`rnp_key_get_protection_type`, etc.).
* Added functions `rnp_uid_get_type`, `rnp_uid_get_data`, `rnp_uid_is_primary`.
* Added function `rnp_uid_is_valid`.
* Added functions `rnp_key_get_revocation_signature` and `rnp_uid_get_revocation_signature`.
* Added function `rnp_signature_get_type`.
* Added function `rnp_signature_is_valid`.
* Added functions `rnp_key_is_valid` and `rnp_key_valid_till`.
* Added exception guard to FFI boundary.
* Fixed documentation for the `rnp_unload_keys` function.

#### Security

* Removed version header from armored messages (see https://mailarchive.ietf.org/arch/msg/openpgp/KikdJaxvdulxIRX_yxU2_i3lQ7A/ ).
* Enabled fuzzing via oss-fuzz and fixed reported issues.
* Fixed a bunch of issues reported by static analyzer.
* Require at least Botan 2.14.0.

### 0.13.1 [2020-01-15]
#### Security

* rnpkeys: Fix issue #1030 where rnpkeys would generate unprotected secret keys.

### 0.13.0 [2019-12-31]
#### General

* Fixed a double-free on invalid armor headers.
* Fixed broken versioning when used as a git submodule.
* Fixed an infinite loop on parsing truncated armored keys.
* Fixed armored stream parsing to be more flexible and allow blank lines before trailer.
* Fixed the armor header for detached signatures (previously MESSAGE, now SIGNATURE).
* Improved setting of default qbits for DSA.
* Fixed a crash when retrieving signature revocation reason.
* Stop using expensive tests for key material validation.

#### CLI

* rnpkeys: Removed a few redundant commands (--get-key, --print-sigs, --trusted-keys, ...).
* rnpkeys: Added --secret option.
* rnpkeys: Display 'ssb' for secret subkeys.
* rnp: Added `--list-packets` parameters (`--json`, etc.).
* rnp: Removed `--show-keys`.

#### FFI

* Added `rnp_version_commit_timestamp` to retrieve the commit timestamp
  (for non-release builds).
* Added a new (non-JSON) key generation API (`rnp_op_generate_create` etc.).
* Added `rnp_unload_keys` function to unload all keys.
* Added `rnp_key_remove` to unload a single key.
* Expanded bit length support for JSON key generation.
* Added `rnp_key_get_subkey_count`/`rnp_key_get_subkey_at`.
* Added various key property accessors (`rnp_key_get_bits`, `rnp_key_get_curve`).
* Added `rnp_op_generate_set_protection_password`.
* Added `rnp_key_packets_to_json`/`rnp_dump_packets_to_json`.
* Added `rnp_key_get_creation`, `rnp_key_get_expiration`.
* Added `rnp_key_get_uid_handle_at`, `rnp_uid_is_revoked`, etc.
* Added `rnp_key_is_revoked` and related functions to check for revocation.
* Added `rnp_output_to_path` and `rnp_output_finish`.
* Added `rnp_import_keys`.
* Added `rnp_calculate_iterations`.
* Added `rnp_supports_feature`/`rnp_supported_features`.
* Added `rnp_enable_debug`/`rnp_disable_debug`.
* Added `rnp_key_get_primary_grip`.
* Added `rnp_output_to_armor`.
* Added `rnp_op_generate_set_request_password`.
* Added `rnp_dump_packets_to_output`.
* Added `rnp_output_write`.
* Added `rnp_guess_contents`.
* Implemented `rnp_op_set_file_name`/`rnp_op_set_file_mtime`.
* Added `rnp_op_encrypt_set_aead_bits`.
* Added `rnp_op_verify_signature_get_handle`.
* Added `rnp_signature_packet_to_json`.

#### Packaging

* RPM: Split packages into librnp0, librnp0-devel, and rnp0.

### 0.12.0 [2019-01-13]
#### General

* We now require Botan 2.8+.
* Fixed key grip calculations for various key types.
* Fixed SM2 signatures hashing the hash of the message. See comment in issue #436.
* Added support for G10 ECC keys.
* Fixed dumping of partial-length packets.
* Added support for extra ECC curves:
  * Brainpool p256, p384, p512 ECDSA/ECDH
  * secp256k1 ECDSA/ECDH
  * x25519
* Fixed AEAD with newer versions of Botan.
* Removed a lot of legacy code.

#### CLI

* rnp: Added -f/--keyfile option to load keys directly from a file.
* rnp: Fixed issue with selecting G10 secret keys via userid.
* rnpkeys: Added support for SM2 with arbitrary hashes.
* redumper: Added -g option to dump fingerprints and grips.
* redumper: Display key id/fingerprint/grip in packet listings.

#### FFI

* Added FFI examples.
* Fixed a regression with loading subkeys directly.
* Implemented support for per-signature hash and creation/expiration time.
* Added AEAD support.

### 0.11.0 [2018-09-16]
#### General

* Remove some old SSH key support.
* Add support for dynamically calculating the S2K iterations.
* Add support for extracting the public key from the secret key.
* Add support for merging information between keys.

#### CLI

* Add options for custom S2K iterations/times (dynamic by default).

### 0.10.0 [2018-08-20]
#### General

* Fixed some compiler warnings.
* Switched armoring to use PRIVATE KEY instead of SECRET KEY.

#### ECDSA

* Use the matching hash to be used for the deterministic nonce generation.
* Check that the input is of the expected length.
* Removed the code to truncate the ECDSA input since this is now handled by Botan.

#### FFI

* Added enarmor and dearmor support.
* Added library version retrieval.
* Removed rnp_export_public_key, added rnp_key_export.


### 0.9.2 [2018-08-13]
#### General

* Support for generation and verification of embedded signature subpacket for signing subkeys
* Verification of public key signatures and key material
* Improved performance of asymmetric operations (key material is now validated on load)

#### FFI

* Fixed `rnp_op_add_signature` for G10 keys


### 0.9.1 [2018-07-12]
#### General

* Added issuer fingerprint to certifications and subkey bindings.

#### CLI

* Added support for keyid/fpr usage with (some) spaces and 0x prefix in
  operations (`--sign`, etc).

#### FFI

* Fixed key search by fingerprint.


### 0.9.0 [2018-06-27]
* First official release.
