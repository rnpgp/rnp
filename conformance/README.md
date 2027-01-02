# Cross-binding conformance corpus

This directory hosts the versioned cross-binding OpenPGP conformance corpus
for librnp and its language bindings (Rust, TypeScript/WASM, Ruby, Python,
PHP and Swift).

The corpus contains **test-only** OpenPGP keys and messages. They are not
secret, must never be used outside tests, and are checked in so every binding
tests the same wire format, identifiers and expected results.

## Layout

`v1/` is the current corpus version:

- `manifest.json` — machine-readable case list, operations, required feature
  tags and expected results.
- `keys/` — version 4 RSA and version 6 ED448/X448 and post-quantum
  (ML-DSA-65+ED25519 / ML-KEM-768+X25519) certificates and unprotected
  test-only transferable secret keys.
- `data/plaintext.txt` — input data used by sign/verify and encrypt/decrypt
  cases.
- `sigs/` — detached signatures, including a tampered signature and a SHA-1
  signature used by the security-policy cases.
- `ciphertexts/` — SEIPD v1 CFB+MDC, SEIPD v2 AEAD and post-quantum AEAD
  ciphertexts, including a tampered ciphertext.
- `receipts/` — a canonical operation receipt and its detached signature.

`bindings/` contains a snapshot of each binding's declared conformance
capabilities, used to generate the published coverage matrix.

## Manifest

Every case has an `id`, an `operation`, optional `capabilities` (feature tags
such as `crypto-refresh`, `pqc`, `aead` or `security-rules`), input paths
relative to the corpus version directory, and an `expect` object or
`expect_error: true`.

A runner must:

1. load `v1/manifest.json` and verify `version == 1`;
2. execute every case whose operation and required capability tags it
   supports;
3. skip (not silently pass) cases requiring unsupported features, reporting
   the case ID and reason;
4. fail if any expected value does not match, including expected errors,
   fingerprints, algorithms, versions, user IDs and decrypted plaintext.

The in-tree CTest validator (`src/tests/conformance_corpus.py`) probes the
built `rnp --capabilities` report and applies the same rule: cases whose
feature tags are unavailable in that build (for example `crypto-refresh` or
`pqc` in a `-DENABLE_CRYPTO_REFRESH=OFF` build) are skipped with their IDs
printed.

Operations:

- `parse_certificate` — import a certificate and check primary fingerprint,
  version, algorithm, user ID and subkey algorithms;
- `verify_detached` — verify a detached signature over data and check the
  signer fingerprint;
- `sign_detached_roundtrip` — import a secret key, sign data detached, verify
  with the matching certificate;
- `encrypt_decrypt_roundtrip` — encrypt data to a certificate and decrypt it
  with the matching secret key;
- `decrypt` — decrypt a fixture ciphertext and compare plaintext bytes (or
  expect an error for tampered input);
- `verify_receipt` — verify a receipt's detached signature and check the
  required JSON fields;
- `policy_override` — add an override security rule for SHA-1 signing data,
  then verify the fixture signature succeeds.

## Adding a binding runner

Each binding repository vendors an exact copy of `v1/` under
`conformance/v1/` and adds:

- `conformance/capabilities.json` following the schema of
  `bindings/*.json`:
  ```json
  {
    "binding": "example",
    "corpus_version": 1,
    "runner": "tests/conformance.example",
    "features": ["crypto-refresh", "pqc", "aead", "security-rules"],
    "operations": {
      "parse_certificate": true,
      "verify_detached": true,
      "sign_detached_roundtrip": true,
      "encrypt_decrypt_roundtrip": true,
      "decrypt": true,
      "verify_receipt": true,
      "policy_override": false
    },
    "notes": "Optional per-binding notes."
  }
  ```
- a test in the binding's native test framework that reads
  `conformance/v1/manifest.json` and executes the supported cases. The test
  is part of the normal test suite so CI runs it on every change.

Copy updated corpus files with:

```sh
tools/sync_conformance_corpus.sh /path/to/binding-repo
```

The script replaces only `conformance/v1/` and leaves the binding's runner
and `capabilities.json` in place.

## Coverage matrix

Generate the operation x binding matrix and refresh the binding capability
snapshot from local checkouts:

```sh
tools/generate_conformance_matrix.py --bindings-root /path/to/rnpgp/checkouts
```

The script reads each binding's `conformance/capabilities.json`, writes the
snapshots to `conformance/bindings/`, and updates the matrix section in
`docs/cross-binding-conformance.adoc`. Regenerate the matrix before tagging a release.
