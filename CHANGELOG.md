## Changelog

### 0.19.0-rc.2 [2026-12-24]

#### Added

* Add PKCS#11 HSM key support: bind keys to token objects with `rnp_key_set_pkcs11()`, delegate RSA, ECDSA and EdDSA signing and RSA/ECDH PKESK decryption to the token through the runtime-loaded module (`rnp_ffi_set_pkcs11_module()`), and query bindings with `rnp_key_is_on_pkcs11()` and `rnp_key_get_pkcs11_info()`.
* Add OpenPGP smartcard (PC/SC) support: card-backed signing, certification, expiration updates, revocation and decryption with smartcard stub keys, the `rnp_token_*` management API (card status, PINs, KDF, reset and erase, on-card key generation and import), raw card algorithm attributes, and an extensible algorithm-handler registry for future card algorithms.
* Extend `rnpsop` with the remaining Stateless OpenPGP subcommands (`armor`, `dearmor`, `inline-detach`, `sign`, `inline-sign`, `encrypt`, `decrypt`, `generate-key`, `revoke-key`, `certify-userid`, `merge-certs`, `change-key-password`, `extract-cert` and `validate-userid`).
* Make the security profile action-aware: add `RNP_SECURITY_SIGN_KEY`,
  `RNP_SECURITY_SIGN_DATA`, `RNP_SECURITY_ENCRYPT`, `RNP_SECURITY_DECRYPT` and
  `RNP_SECURITY_GENERATE_KEY` flags (and matching `SecurityAction` values) so
  rules can differ between encryption and decryption and between signing and
  verification. Public-key algorithm names such as `RSA` and `ELGAMAL` now
  cover every algorithm identifier in the family.
* Mark legacy PKCS#1 v1.5 public-key encryption (RSA and ElGamal PKESK) as
  insecure by default for encryption, rejecting it for new encryption
  following RFC 9580 (which prohibits ElGamal encryption and deprecates
  PKCS#1 v1.5), while keeping decryption of existing messages available.
  Modern encryption subkeys are selected automatically; explicit opt-in is
  available through
  `rnp --allow-legacy-encryption`, `rnp_add_security_rule()` with
  `RNP_SECURITY_ENCRYPT`, and the `rnpsop encrypt --profile=compatibility`
  profile (alias `rfc4880`). Rejection returns
  `RNP_ERROR_DEPRECATED_ALGORITHM`.
* Scope the deprecated 64-bit block ciphers (`CAST5`, `3DES`, `IDEA`,
  `BLOWFISH`) to encryption; decryption of existing data remains permitted
  (except where the FIPS profile disables the algorithm). SHA-1 signature
  generation is likewise controlled by explicit signing rules.
* Add the `update-key` subcommand to `rnpsop`, refreshing expiration dates on
  keys nearing expiry and upgrading weak self-signature hashes, with support for
  `--signing-only`, `--with-key-password` and `--merge-certs`.
* Add `libsopv` (`ENABLE_SOPV`, on by default): a shared library implementing
  the verification-only Stateless OpenPGP C API (`sopv.h`, version 1.2 with
  `validate-userid`; target certificates are supplied through the
  `sop_op_validate_userid_add_certs` extension) built from the librnp objects
  without depending on `librnp.so`, installed with ELF SONAME `libsopv.so.0`;
  the library is in the `sopv` runtime install component and the CC0 `sopv.h`
  header in the `sopv_development` component (RPM packages `libsopv0` and
  `libsopv0-devel`).
* Add `rnp_log_set_fd()` and `rnp_log_set_callback()` to direct the library's diagnostic
  log output to a file descriptor or a callback with user context instead of `stderr`.
  Installing a sink enables logging; passing `-1`/`NULL` restores the default.
* Add `encrypt` and `decrypt` subcommands to `rnpsop`, with certificate and password
  recipients, encrypt-and-sign, `--session-key-out` and `--with-session-key` session key
  stashing, `--profile` and `--for` selection, and decryption-time signature verification
  via `--verifications-out` and `--verify-with`. Add the supporting FFI calls
  `rnp_op_encrypt_set_text()`, `rnp_op_encrypt_get_session_key()`,
  `rnp_op_verify_add_session_key()`, `rnp_op_verify_get_session_key()` and
  `rnp_key_get_key_flags()`.
* Add the `--text` option to `rnp --sign` to create canonical text document
  signatures (OpenPGP signature type 0x01).
* Add the `rfc9580` (alias `performance`) and `rfc9980` (alias `security`) profiles to
  `rnpsop generate-key`: v6 certificates with ED448/X448 and
  ML-DSA-65+Ed25519/ML-KEM-768+X25519 respectively, with the user ID optional as
  permitted for v6 certificates. The RSA 4096 profile is named `rfc4880` (aliases
  `default`, `compatibility`); `performance` and `security` previously selected the
  default profile and now select the new profiles.
* Add the `ENABLE_G10` CMake option (on by default). Building with `ENABLE_G10=Off`
  excludes the G10 key store (the GnuPG-style s-expression key format used for the
  `private-keys-v1.d` directory of a GnuPG home) together with its `sexpp` library
  dependency, so the `libsexpp` submodule is not needed for such builds. The G10
  key store FFI entry points keep their symbols, and loading from or saving to
  a G10 key store returns `RNP_ERROR_NOT_SUPPORTED`.
* Add `rnp --capabilities`, printing a machine-readable JSON report of the algorithms known
  to rnp and their status in the running build: OpenPGP algorithm identifiers with the
  specification assigning them, backend availability, build gates, policy status and NIST
  quantum security level. The report is generated from the new single-source algorithm
  registry (`src/lib/crypto/alg_registry.cpp`), which a consistency test keeps in sync
  with the compiled-in capabilities of both crypto backends.
* SM2, SM3 and SM4 for the OpenSSL backend (`ENABLE_SM2` is on by default there now,
  as it already was for Botan): SM2 key generation, signatures and encryption work on
  OpenSSL 3.x, with the ciphertext and signature formats staying compatible with the
  Botan backend. LibreSSL ships none of the three algorithms, and OpenSSL 1.1.1 cannot
  combine RSA with SM3, so the feature still turns itself off on both. (#1877)
* Add `rnp_key_add_photo()` FFI function to add a photo ID (User Attribute packet
  with an Image Attribute subpacket, JPEG or PNG) to a secret primary key, and
  `rnp_uid_get_photo()` to extract the image and detected format from a photo
  User Attribute. Add `rnpkeys --edit-key --add-photo FILE` to add a photo ID and
  `rnpkeys --showphoto KEY` to extract the photo ID to stdout or `--output`.

#### General

* Write and parse KBX version 2 PGP blobs for v5/v6 keys with 32-byte fingerprints, restoring GnuPG interoperability and making keyrings saved by earlier versions readable so the affected keys can be recovered.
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

#### Changed

* Size the AES key-wrap algorithm name buffers so that GCC
  `-Wformat-truncation` does not warn on the `AES-%zu` formatting in the Botan
  backend code.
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
  names must update their preprocessor checks.

#### Security

* Harden the `libsopv` parsers and verification policy: reject malformed packet streams and cleartext armor, enforce the weak-hash policy, and fix an off-by-one read in cleartext armor validation.

#### FFI

* Define the RFC 9980 `RNP_ALGNAME_*` post-quantum algorithm name macros unconditionally in `<rnp/rnp.h>` so callers do not need `RNP_PQC` defined just to reference algorithm names; use `rnp_supports_feature()` to query runtime availability.

### 0.19.0-rc.1 [2026-12-08]

#### Added

* Support the standalone Ed448 and X448 algorithms for signing and encryption (#2355).
* Add the `--export-autocrypt-key` command to `rnpkeys`, producing an Autocrypt-compatible
  public key through `rnp_key_export_autocrypt()` (#2386).
* Protect secret keys with Argon2 and AEAD: key protection and password-based encryption
  (SKESK packets) can use the Argon2 S2K of the crypto-refresh, and secret key material can
  be encrypted with an AEAD algorithm, as the crypto-refresh specifies (#2296).
* Support the composite post-quantum algorithms with algorithm identifiers 37 to 44,
  specified in draft-ietf-openpgp-nist-bp-comp, which pair ML-KEM and ML-DSA with NIST and
  Brainpool elliptic curves (#2500).
* Add `--alg` and `--sub-alg` options to `rnpkeys --generate-key` for non-interactive
  selection of primary and subkey algorithms (including RFC 9980 post-quantum algorithms
  such as `ML-DSA-65+ED25519` and `ML-KEM-768+X25519`).
* Include the Intended Recipient Fingerprint subpacket (RFC 9580, section 5.2.3.36) in signatures
  created for signed-and-encrypted messages, one per recipient, as recommended by the RFC.
  Subpackets are marked critical in version 6 signatures. Visible in packet dumps and via
  `rnp_signature_subpacket_*()` FFI functions.
* Pad version 2 SEIPD messages with a random-length Padding packet, as recommended by
  RFC 9580 sections 5.14 and 10.3.1. The plaintext is padded to the next length bucket
  (512 bytes and up) to obscure its exact size, defending against traffic analysis.

* GCM (AEAD algorithm ID 3, RFC 9580 section 9.6) for message encryption and
  decryption on the Botan and OpenSSL backends, verified against the RFC 9580
  appendix A.11 sample message. OCB remains the default AEAD algorithm. GCM
  support is detected in the crypto backend at configure time and turned off
  automatically when it is not available; it can also be controlled explicitly
  with the `ENABLE_AEAD_GCM` CMake option.

#### General

* Fix signing failure after importing a public key whose expiration was updated: the
  updated key is now synchronized into the secret keyring when a matching secret key
  exists, so signing with that key succeeds again (#2383).
* Speed up key validation and packet handling: the key validity check uses variable-time
  division, removing a performance regression that made operations with large keys slow
  (#2389), and packet input and output buffers use contiguous storage (#2299).
* Skip keys with unknown or unsupported algorithms when loading a keyring instead of
  failing the whole load; the rest of the key packet is consumed, so the keys after it
  still load (#2370).
* Import signatures that carry an unknown critical subpacket: the signature parses and is
  marked invalid instead of failing the import, as RFC 9580 requires such a signature to
  be treated as invalid rather than unparseable (#2223).
* The packet dumper walks all armored messages in the input instead of stopping after the
  first one, so `rnp --list-packets` shows the packets of every armored block (#2036).
* Decrypt messages that use version 6 PKESK packets to version 4 ECDH Curve25519Legacy
  keys, including anonymous recipients, as produced by rpgp-based clients such as
  Delta Chat (#1770).
* Ask for the password again, up to three attempts, when a wrong password is given during
  decryption, instead of failing after the first attempt (#2415).
* Windows: the `HOME` environment variable is honoured when locating the home directory
  and a missing automatically detected home directory no longer aborts the program
  (#2451); the command line tools receive arguments as Unicode and convert them once at
  startup, so non-ASCII arguments and file names work (#2494, #2493); and MinGW
  cross-compilation finds the `shlobj.h` header regardless of case (#2521).
* Correct the algorithm name shown in the interactive key generation prompt
  (`ML-KEM-768`) (#2475).
* `rnp_output_memory_get_buf()` succeeds with an empty buffer when a memory output holds
  no data, instead of failing, so callers can drain empty outputs uniformly (#2469).
* The JSON output includes the key and signature material of version 6 and post-quantum
  algorithms, which was previously left empty in `rnp_key_to_json()` and the packet dumps,
  and non-UTF-8 strings from legacy keyrings are emitted as U+FFFD instead of failing the
  dump (#2574, #2635).
* Two version 6 signatures that differ only in their salt are no longer treated as the
  same signature: the salt participates in signature equality and in the signature
  identifier, so importing a second signature cannot silently replace the first (#2573).
* Keep secret subkeys when a keyring holds a public-only primary key (for example an
  offline primary assembled with `gpgsplit`): the secret subkey was reported as imported
  but disappeared when the secret keyring was saved (#1469).
* Adding a subkey to an existing key inherits the primary key's version, so a version 6
  primary no longer receives a version 4 subkey, which RFC 9580 forbids (#2540).
* Close small RFC 9980 compliance gaps: post-quantum keys advertise their preferred AEAD
  ciphersuites also on version 4 keys, subkey binding signatures over post-quantum subkeys
  made with MD5, SHA-1 or RIPEMD-160 are treated as invalid, and key generation uses the
  canonical RFC 9980 algorithm names (#2433).
* Improve Botan compatibility: the crypto-refresh and post-quantum code paths of the
  Botan backend use Botan's stable C FFI instead of its C++ API (#2448), the last
  deprecated API calls were replaced (#2530), builds work against Botan 4, PQC-only
  configurations and minimized Botan module sets (#2568, #2456), RSA inputs are padded to
  the modulus length that Botan 3.13 and newer require (#2466), source compatibility with
  Botan 3.12 is restored (#2419), and keys that Botan 3.14 restricts to FIPS DSA sizes are
  reported with an informative message (#2534).
* Build and packaging fixes for consumers and packagers: an installed librnp is consumable
  through `find_package(rnp)` and pkg-config with its transitive dependencies resolved
  automatically (#2405, #2408), caller-provided CMake module paths are preserved (#2587),
  man pages install to a relative destination so staged installs work and can be built
  with asciidoctor, asciidoc-py or the pre-generated cache (#2522, #2479, #2418),
  FetchContent and add_subdirectory consumers configure (#2551), BZip2 is optional (#2398),
  pre-release version tags such as 0.19.0-rc.1 configure cleanly (#2612), the G10 key
  store no longer needs MAXPATHLEN, so GNU/Hurd builds again (#2525), and logged source
  paths survive the prefix mapping of reproducible builds (#2527).
* The default PQC and crypto-refresh build compiles without warnings, and stricter
  include hygiene fixes builds with hardened libc++ and MSVC configurations
  (#2543, #2364, #2453, #2596).
* Cross-compilation works for OpenHarmony, Android and other targets: the OpenSSL feature
  detection probe runs through the configured cross-compiling emulator and links
  statically where needed (#2396, #2438, #2473).
* Documentation: add SUPPORT.md with the supported release streams and their support-until
  dates (EU Cyber Resilience Act Article 14) and SECURITY.md with the private
  vulnerability reporting channels, both listing the live CSAF 2.0 and OpenVEX feeds
  published at https://cve.ribose.com/feeds/csaf/rnp.json and
  https://cve.ribose.com/feeds/vex/rnp.json (#2592, #2593, #2595); document the
  `--verify-cat` command (#2413), common OpenPGP workflow patterns (#2434), the Ribose
  CLA (#2584), and align docs/crypto-backends.adoc with the CMake feature checks (#2572).
* The published 2026 release signing key carries exactly the ML-DSA-87+Ed448 primary, the
  RSA-4096 and P-384 signing subkeys and the ML-KEM-1024+X448 encryption subkey; the
  unused Ed25519 signing subkey and its revocation were removed (#2637).
* Continuous integration now covers far more platforms and configurations: ARM Linux,
  Alpine, Windows 2025 and Windows ARM64, macOS 26, Android and OpenHarmony
  cross-compiles, the secondary Linux architectures (riscv64, ppc64le, s390x, armv7,
  i686), coverage uploads for Windows and 32-bit Debian, unit tests under a 256 KiB
  stack, and a MemorySanitizer leg (Botan 3.14.1) that fails on any report; retiring
  GitHub runner images were migrated off before their deprecation dates
  (#2416, #2474, #2571, #2495, #2496, #2549, #2619, #2547).
* Fuzzing coverage grows: the fuzz targets build under the OpenSSL backend, and new
  targets exercise FFI operation sequences, message encryption, and the key management
  and key update and merge paths; the Botan fuzzers are built and run in-repo instead of
  delegating to a broken oss-fuzz pin (#2426, #2514, #2548, #2570, #2633).
* Continuous integration efficiency and hygiene: the long matrix is skipped when only
  public headers change, container workflows use ccache, gpg-based tests retry transient
  GnuPG agent failures, lint gained linelint and the OpenSSF Scorecard, and the Codecov
  token moved from the workflow into a repository secret (#2627, #2454, #2476, #2480,
  #2483, #2490, #2491, #2513).
* Release provenance and supply chain: releases are produced by an automated
  tag-triggered workflow (#2407), all release artifacts are staged for SLSA provenance
  attestation, and SBOM manifests are written for every component of the prebuilt
  tarballs (#2589).
* Fix shifted curve names for RFC 9980 post-quantum composite algorithms in `rnp --list-packets` output.
* Enforce OpenSSL 3.5+ at both CMake configure time and compile time when building with `ENABLE_PQC=ON`.
* Enable PQC in the OpenSSL prebuilt libraries (including Windows MSVC) and verify PQC support in `ci/test_prebuilt.sh`.
* Report an error when a write to the output file cannot be completed in full
  (for example on a full filesystem or when a file size limit is hit), instead
  of silently dropping the remaining data and reporting success while the
  output is truncated. (#2590)
* Do not mark cryptographically valid v3/v4/v5 signatures as invalid only because of mismatching left 16 bits of the hash (v6 signatures are still rejected, as required by RFC 9580). Fixes import of some real-world keys (#2191).
* Write the `-----END-----` trailer of armored data also when the CRC24 footer is
  omitted for version 6 keys, version 6 signature sequences and version 2 SEIPD
  messages. Such armored output, including rnp's own version 6 detached signatures,
  could not be read back without the trailer.
* Omit the CRC24 footer, as RFC 9580 requires, also from armored version 6 keys and
  signature sequences which contain a packet of 8384 octets or more, such as the
  signature packets of a SLH-DSA key. The footer was kept for them because the
  four-octet packet length was read incorrectly.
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
  backend is covered by a continuous integration job.
* Dump the salt of a version 6 One-Pass Signature packet as hex. The JSON packet dump
  (`rnp --list-packets --json`) failed with an "invalid UTF-8 byte" error for practically
  every message with a version 6 One-Pass Signature packet, because the random salt was
  added as a string. The text dump printed the salt without its value and omitted the
  fingerprint of the signing key.
* Recognize the provisional public key algorithm identifiers 105 to 119 that rnp 0.18.x
  used for the post-quantum algorithms while their specification was still a draft. A key
  with one of them is skipped with a message that names the identifier and its replacement
  in rnp 0.19.0, both in the `rnp --list-packets` output and in the log. The key cannot be
  read and must be generated again, see "Post-quantum keys made with rnp 0.18.x" in
  `docs/crypto-backends.adoc`.

#### Changed

* The OpenSSL backend implements the crypto-refresh and the post-quantum algorithms
  (version 6 keys and signatures, version 2 SEIPD, Argon2, and the ML-KEM, ML-DSA and
  SLH-DSA composites, which require OpenSSL 3.5+), so these features are no longer
  limited to the Botan backend (#2392).
* librnp no longer depends on json-c: JSON handling uses a vendored nlohmann/json header,
  removing the external dependency for packagers and consumers (#2366, #2439, #2484).
* `rnp_key_export_autocrypt()` selects up to two encryption subkeys when no subkey is
  specified: one traditional and one post-quantum (ML-KEM-768+X25519), following the
  Autocrypt post-quantum proposal (#2482).
* In crypto-refresh builds, `rnp_op_sign_set_file_name()`, `rnp_op_sign_set_file_mtime()`
  and the `rnp_op_encrypt_*` equivalents reject non-default values with
  `RNP_ERROR_NOT_SUPPORTED`, because RFC 9580 literal packets inside version 2 SEIPD
  messages carry neither a file name nor a modification time; the default values remain
  accepted (#2470).
* Release artifacts are published unsigned, each next to its SHA256 checksum file, and are
  signed locally after publication: the signing script verifies the rnp binaries against
  recorded checksums, imports the release key into a throwaway keyring that is wiped
  afterwards, and attaches the detached signatures to every asset, so the signing key
  never reaches the continuous integration environment (#2636).
* The crypto-refresh (RFC 9580) support is now enabled by default, producing
  version 6 keys and signatures, AEAD-protected version 2 SEIPD messages and
  Argon2 key protection where the backend and the recipients allow it. Configure
  with `-DENABLE_CRYPTO_REFRESH=OFF` for the legacy behavior; note that the
  crypto-refresh requires Botan 3.6+ or OpenSSL 3.x.
* The post-quantum cryptography support (ML-KEM, ML-DSA and SLH-DSA composites
  for version 6 keys) is now enabled by default (`ENABLE_PQC=Auto`): configure
  turns it on when the crypto backend provides the algorithms (Botan 3.10+ with
  the required modules, or OpenSSL 3.5+) and off with a notice otherwise, so
  builds against older libraries are unaffected. Use `-DENABLE_PQC=ON` to make
  the backend checks fatal or `-DENABLE_PQC=OFF` to leave the algorithms out.
* The prebuilt static-library tarballs are built against Botan 3.14.1 and
  OpenSSL 3.6.5. Every tarball carries two detached signatures made with rnp
  (a version 6 release key with post-quantum subkeys that GnuPG cannot read):
  `.asc` by the classical signing subkeys and `.pq.asc` by the post-quantum
  signing key. The release workflow publishes the artifacts unsigned and a
  release officer signs them on a controlled machine with
  `ci/release-sign.sh`, which verifies the per-file checksums, checks the
  signing binaries against recorded checksums, refuses a missing signer class
  or a signing key that expires within 90 days, and uploads the signatures,
  so the release key never reaches CI. A monthly `key-lifecycle` workflow
  checks the published key 45 days ahead.
* OpenSSL backend: validate an RSA secret key by the relations between its
  secret and public fields (n = p * q, e * d = 1 mod lcm(p - 1, q - 1), and
  u * p = 1 mod q with OpenSSL 3) without testing p and q for primality. With
  OpenSSL 3 those tests took about 270 ms for a 4096-bit key each time a protected
  key was used. In `ENABLE_FIPS_MODE` builds, and when OpenSSL takes RSA keys from a
  FIPS provider, the provider still validates the key pair. OpenSSL 1.1.1 and
  LibreSSL get the same relations, without u.

#### Security

* Release the plaintext of an AEAD-protected message only after the authentication tag of
  its chunk is verified. Previously the decrypted data of intermediate reads within a
  chunk was handed to the caller before authentication, so a corrupted or manipulated
  message could be processed as unauthenticated data (#807).
* Harden AEAD resource and header handling: the plaintext buffer of a chunk grows with the
  decrypted data instead of being allocated up front from the unauthenticated chunk size
  octet, which could request an excessively large allocation from a small message (#2507);
  a version 2 SEIPD chunk size octet above 16 is rejected on import, as RFC 9580 requires,
  while the legacy AEAD path keeps its legal range (#2630); and the chunk index is written
  into the associated data only on the AEAD version 1 path, where the packet format has an
  index field (#2635).
* Skip the legacy CFB quick-check prefix comparison for public-key session keys on
  MDC-protected data and report the failure at the MDC check instead, removing the
  decryption oracle that the distinct quick-check error provided on the legacy CFB path
  (RFC 4880, section 13.9) (#2634).
* Validate public-key session keys during decryption: an empty decrypted session key is
  rejected instead of being used (#2515), the PKCS#7 padding length of an ECDH session key
  is rejected when it is out of range instead of computing an underflowed buffer size
  (#2626), encryption to an ElGamal key whose prime is too small for the PKCS#1 v1.5
  padding fails instead of computing an underflowed padding length (#2632), the ECDH
  public point of a Botan-backend key is bounds-checked before its coordinates are read
  (#2390), and zero-length X448 session keys are rejected at parse time (#2635).
* Bound the resources needed to parse signatures: the nesting depth of EmbeddedSignature
  subpackets is limited (#2512), the r and s of a DSA signature are bounded by q in the
  OpenSSL backend verification instead of overflowing a heap buffer (#2506), the key
  version octet of a hashed issuer fingerprint subpacket must match the signature version
  for version 4 and 6 signatures (#2559), and packet tag 0, which RFC 4880 reserves, is
  rejected (#2397).
* Keep using the mitigated digest when the SHA-1 collision detection flags a colliding
  prefix: verification now fails cleanly instead of checking the signature against a
  zero digest, which made verification independent of the signer's private key and could
  let a forged signature verify with the public key alone (#2586).
* Honour only revocations and subkey bindings made by authorised signers (the key itself
  or its designated revokers), select the latest valid binding, and prioritise a
  compromised revocation over softer revocation reasons when computing a key's status.
  Previously revocations and bindings made by unrelated keys were honoured, and the wrong
  signature among a key's own could win (#2528).
* Require the primary key binding signature (back-signature) of a signing subkey also when
  its binding signature carries no key flags, so the signing subkey of someone else's key
  cannot be attached to another certificate and its signatures accepted from the copier's
  key (#2516).
* Keep tampered copies of a key from misleading validation: the critical bit of a signature
  subpacket is honoured only in the hashed area, so adding an unknown critical subpacket or
  a critical notation to the unhashed area of a relayed signature, for example a key
  revocation, can no longer invalidate it (#2585), and a certification copied under another
  userid is dropped instead of being reported valid under the userid it was not made for
  (#2523).
* Only re-sign verified self-signatures when updating a key's expiration, so an invalid
  signature planted in a relayed copy of a key can never be turned into a valid
  self-signature of the owner's key (#2605).
* Bound the work and memory needed to parse untrusted input: decompressed data is limited
  during message processing (16 GiB by default, adjustable per operation with the new
  `rnp_op_verify_set_output_limit()`) (#2555) and decompressed data and packet counts are
  capped during dumping, so decompression bombs no longer exhaust memory in
  `rnp --list-packets` (#2477); 32-bit length wraparounds in the photo attribute parser
  (#2557), the version 6 hashed subpacket length check (#2577) and the raw packet dump
  (#2582) are fixed; the base64 padding table is indexed as unsigned, so a byte with the
  high bit set cannot index before the table (#2581, #2635); malformed dash-escaped lines
  in cleartext messages are rejected (#2635); and the hex dump of a packet field no longer
  drops its last byte or crashes on an empty field (#2538).
* Replace release-only assertions with explicit checks and validate key material
  strictly: a version 4 key packet too large for its fingerprint format and a composite
  ciphertext of the wrong length are rejected (#2541), public key packets with trailing
  bytes are rejected and DSA keys are validated with the strong check (#2542), OpenSSL raw
  key size queries are checked (#2544), the key id of a fingerprint is always initialized
  (#2553), notation data flag octets are zero-initialized so signing the same data stays
  deterministic (#2556), and the FFI signature getters and the ML-KEM and ML-DSA entry
  points guard against missing inner objects (#2630).
* Keep cleartext secret key material in secure memory and scrub it through the backend's
  secure allocator on every release: the raw key packet, the OpenPGP and G10 secret key
  write buffers, the encoded post-quantum private keys and the G10 secret key
  s-expressions, together with the OpenSSL backend's private scalars, KEM shared secrets
  and derived values (#2629).
* On Windows, the command line tools verify the signatures of the DLLs loaded from their
  own directory at startup and refuse to run when one is not validly signed, as defense in
  depth against DLL side-loading (#2411).
* Ignore unknown non-critical packets (type IDs 40-63) and padding packets wherever they are
  encountered in key sequences and messages, as required by RFC 9580 sections 4.3 and 5.14.
  Unknown critical packets still invalidate the whole sequence. (#2561)
* Omit the CRC24 footer where its generation is prohibited by RFC 9580 section 6.1:
  armored version 6 keys, version 6 signature sequences, and messages ending with
  a version 2 SEIPD packet no longer carry it.

* Refuse to decrypt obsolete Symmetrically Encrypted Data packets (tag 9, no integrity protection) by default,
  as recommended by RFC 9580 section 5.7. Use `RNP_VERIFY_ALLOW_UNPROTECTED` flag for `rnp_op_verify_set_flags()`
  or `--allow-unprotected` CLI option to override. (#2136)
* Wipe the buffers that hold cleartext secret key material before they are released: the raw
  packet of a key, the memory buffers used to write a secret key packet in the OpenPGP and
  G10 formats, the encoded post-quantum composite private keys, and the G10 secret key
  s-expressions together with the output of a failed G10 decryption. The issue was reported
  through a coordinated vulnerability disclosure process.

#### FFI

* Add the missing strings for the `RNP_ERROR_SIG_*` result codes to `rnp_result_to_string()`,
  so signature validation failures reported through `rnp_signature_error_at()` and
  `rnp_op_verify_signature_get_status()` can be turned into meaningful messages (#2403).
* `rnp_op_verify_get_used_recipient()` reports the used recipient also when it is hidden (#1275).
* `rnp_signature_get_revoker()` returns NULL instead of an empty string when the signature
  has no revocation-key subpacket (#2468).
* `rnp_key_is_compromised()`, `rnp_key_is_retired()` and `rnp_key_is_superseded()` succeed
  with false for a key that is not revoked, instead of reporting `RNP_ERROR_BAD_PARAMETERS`,
  matching the sibling predicates (#2467).
* Add `rnp_uid_get_photo()` to read the image of a User Attribute (Photo ID) packet,
  returning the image bytes and the detected format (JPEG or PNG) (#13).
* Add `rnp_get_security_rule_count()` and `rnp_get_security_rule_at()` to enumerate the
  rules of the active security profile, and the `ENABLE_FIPS_MODE` build option with
  `rnp_is_fips_mode_enabled()`, which tightens the default security profile to
  FIPS-approved algorithms on the OpenSSL backend (#2424).
* Add the entropy encoding building blocks `rnp_entropy_encode_human_readable()`,
  `rnp_entropy_decode_human_readable()` and `rnp_entropy_encoding_validate()` for
  human-transcribable random material with optional group identifiers and checksums, and
  the backup archive building blocks `rnp_backup_archive_create()` and
  `rnp_backup_archive_load()` (#2435).
* Add `rnp_key_protect_ex()` with the `rnp_protection_params_t` structure to protect a
  secret key with explicit S2K parameters, including Argon2 and AEAD encryption
  (#2431, #2432).
* Report a failed session-key decryption as `RNP_ERROR_DECRYPT_FAILED` instead of
  `RNP_ERROR_NO_SUITABLE_KEY` when a matching secret key was found and used (#2503).
* `rnp_generate_key_json()` applies the `expiration` field of the key generation
  specification; previously it silently used the default expiration, and values that do
  not fit in 32 bits are rejected instead of ignored (#2583).
* Define the RFC 9980 `RNP_ALGNAME_*` post-quantum algorithm name macros unconditionally in `<rnp/rnp.h>` so callers do not need `RNP_EXPERIMENTAL_PQC` defined just to reference algorithm names; use `rnp_supports_feature()` to query runtime availability.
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
