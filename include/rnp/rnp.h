/*-
 * Copyright (c) 2017-2021 Ribose Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
 * CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <rnp/rnp_export.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * Function return type. 0 == SUCCESS, all other values indicate an error.
 */
typedef uint32_t rnp_result_t;

#define RNP_KEY_EXPORT_ARMORED (1U << 0)
#define RNP_KEY_EXPORT_PUBLIC (1U << 1)
#define RNP_KEY_EXPORT_SECRET (1U << 2)
#define RNP_KEY_EXPORT_SUBKEYS (1U << 3)
/**
 * With RNP_KEY_EXPORT_SECRET: export the primary key as a public key packet while
 * exporting the secret subkey packets, producing an offline-primary export. The
 * primary key material is omitted (and the primary key packet carries no secret
 * fields) while the selected secret subkeys are included.
 */
#define RNP_KEY_EXPORT_PUBLIC_PRIMARY (1U << 4)

/* Export base64-encoded autocrypt key instead of binary */
#define RNP_KEY_EXPORT_BASE64 (1U << 9)

#define RNP_KEY_REMOVE_PUBLIC (1U << 0)
#define RNP_KEY_REMOVE_SECRET (1U << 1)
#define RNP_KEY_REMOVE_SUBKEYS (1U << 2)

#define RNP_KEY_UNLOAD_PUBLIC (1U << 0)
#define RNP_KEY_UNLOAD_SECRET (1U << 1)

/**
 * Flags for optional details to include in JSON.
 */
#define RNP_JSON_PUBLIC_MPIS (1U << 0)
#define RNP_JSON_SECRET_MPIS (1U << 1)
#define RNP_JSON_SIGNATURES (1U << 2)
#define RNP_JSON_SIGNATURE_MPIS (1U << 3)

/**
 * Flags to include additional data in packet dumping
 */
#define RNP_JSON_DUMP_MPI (1U << 0)
#define RNP_JSON_DUMP_RAW (1U << 1)
#define RNP_JSON_DUMP_GRIP (1U << 2)
/** try to decrypt the encrypted packets, dumping their decrypted contents */
#define RNP_JSON_DUMP_DECRYPT (1U << 3)
/** Mask confidential values: user IDs and user attributes are replaced with "hidden",
 *  and key IDs, fingerprints and key grips are replaced with consistent placeholder
 *  strings (hidden-keyid-N, hidden-fingerprint-N, hidden-grip-N, hidden-imprint-N)
 *  rather than hex. Unknown or unparsed signature subpackets are masked as "hidden";
 *  user attribute lengths are omitted. Cannot be combined with RNP_JSON_DUMP_RAW.
 *  Note that RNP_JSON_DUMP_MPI prints key material, which is not masked. */
#define RNP_JSON_DUMP_STRIP_CONFIDENTIAL (1U << 4)

#define RNP_DUMP_MPI (1U << 0)
#define RNP_DUMP_RAW (1U << 1)
#define RNP_DUMP_GRIP (1U << 2)
/** try to decrypt the encrypted packets, dumping their decrypted contents */
#define RNP_DUMP_DECRYPT (1U << 3)
/** Mask confidential values: user IDs and user attributes are replaced with "hidden",
 *  and key IDs, fingerprints and key grips are replaced with consistent placeholder
 *  strings (hidden-keyid-N, hidden-fingerprint-N, hidden-grip-N, hidden-imprint-N).
 *  Unknown or unparsed signature subpackets are masked as "hidden". Cannot be
 *  combined with RNP_DUMP_RAW. Note that RNP_DUMP_MPI prints key material, which is
 *  not masked. */
#define RNP_DUMP_STRIP_CONFIDENTIAL (1U << 4)

/**
 * Flags for the key loading/saving functions.
 */
#define RNP_LOAD_SAVE_PUBLIC_KEYS (1U << 0)
#define RNP_LOAD_SAVE_SECRET_KEYS (1U << 1)
#define RNP_LOAD_SAVE_PERMISSIVE (1U << 8)
#define RNP_LOAD_SAVE_SINGLE (1U << 9)
#define RNP_LOAD_SAVE_BASE64 (1U << 10)
/** Do not use or create the keyring cache (parsed keys and validation results) for this
 *  load. */
#define RNP_LOAD_SAVE_NO_CACHE (1U << 11)
/** Ignore an existing keyring cache, parse and validate the keyring and rewrite the cache. */
#define RNP_LOAD_SAVE_REBUILD_CACHE (1U << 12)

/**
 * Flags for the rnp_key_remove_signatures
 */

#define RNP_KEY_SIGNATURE_INVALID (1U << 0)
#define RNP_KEY_SIGNATURE_UNKNOWN_KEY (1U << 1)
#define RNP_KEY_SIGNATURE_NON_SELF_SIG (1U << 2)

#define RNP_KEY_SIGNATURE_KEEP (0U)
#define RNP_KEY_SIGNATURE_REMOVE (1U)

/**
 * Flags for output structure creation.
 */
#define RNP_OUTPUT_FILE_OVERWRITE (1U << 0)
#define RNP_OUTPUT_FILE_RANDOM (1U << 1)

/**
 * Flags for default key selection.
 */
#define RNP_KEY_SUBKEYS_ONLY (1U << 0)
#if defined(RNP_PQC)
#define RNP_KEY_PREFER_PQC_ENC_SUBKEY (1U << 1)
#endif

/**
 * User id type
 */
#define RNP_USER_ID (1U)
#define RNP_USER_ATTR (2U)

/**
 * Photo ID format, returned by rnp_uid_get_photo().
 */
#define RNP_PHOTO_FORMAT_UNKNOWN (0U)
#define RNP_PHOTO_FORMAT_JPEG (1U)
#define RNP_PHOTO_FORMAT_PNG (2U)

/**
 * Predefined feature security levels
 */
#define RNP_SECURITY_PROHIBITED (0U)
#define RNP_SECURITY_INSECURE (1U)
#define RNP_SECURITY_DEFAULT (2U)

/**
 * Flags for feature security rules.
 */
#define RNP_SECURITY_OVERRIDE (1U << 0)
#define RNP_SECURITY_VERIFY_KEY (1U << 1)
#define RNP_SECURITY_VERIFY_DATA (1U << 2)
#define RNP_SECURITY_SIGN_KEY (1U << 3)
#define RNP_SECURITY_SIGN_DATA (1U << 4)
#define RNP_SECURITY_ENCRYPT (1U << 5)
#define RNP_SECURITY_DECRYPT (1U << 6)
#define RNP_SECURITY_GENERATE_KEY (1U << 7)
#define RNP_SECURITY_REMOVE_ALL (1U << 16)

/**
 * Security presets for rnp_ffi_set_security_preset().
 *
 *  - RNP_SECURITY_PRESET_CLASSICAL: post-quantum public-key algorithms are
 *    disabled; classical algorithms remain governed by the other rules.
 *  - RNP_SECURITY_PRESET_HYBRID: classical and post-quantum public-key
 *    algorithms are both allowed (the default policy).
 *  - RNP_SECURITY_PRESET_PQ_ONLY: classical public-key algorithms are
 *    disabled; only post-quantum algorithms are allowed.
 *
 * Symmetric algorithms and hashes are not affected by the presets.
 */
#define RNP_SECURITY_PRESET_CLASSICAL (0U)
#define RNP_SECURITY_PRESET_HYBRID (1U)
#define RNP_SECURITY_PRESET_PQ_ONLY (2U)

/**
 * Rule origins recorded alongside security rules and decisions.
 *
 *  - RNP_SECURITY_ORIGIN_BUILTIN: compiled-in default profile rows.
 *  - RNP_SECURITY_ORIGIN_FIPS: compiled-in FIPS profile rows.
 *  - RNP_SECURITY_ORIGIN_ENVIRONMENT: process environment rules, including
 *    RNP_SECURITY_POLICY_FILE / RNP_SECURITY_POLICY and CLI compatibility
 *    flags such as --allow-weak-hash.
 *  - RNP_SECURITY_ORIGIN_ADMIN_SET: rules added at runtime through the FFI.
 *  - RNP_SECURITY_ORIGIN_POLICY_FILE: rules loaded from a declarative
 *    policy file.
 *  - RNP_SECURITY_ORIGIN_SYSTEM: rules loaded from the system-wide or
 *    per-user policy file layer.
 */
#define RNP_SECURITY_ORIGIN_BUILTIN (0U)
#define RNP_SECURITY_ORIGIN_FIPS (1U)
#define RNP_SECURITY_ORIGIN_ENVIRONMENT (2U)
#define RNP_SECURITY_ORIGIN_ADMIN_SET (3U)
#define RNP_SECURITY_ORIGIN_POLICY_FILE (4U)
#define RNP_SECURITY_ORIGIN_SYSTEM (5U)

/**
 * Security rule verdicts.
 *
 *  - RNP_SECURITY_VERDICT_ALLOW: the subject is acceptable and silent.
 *  - RNP_SECURITY_VERDICT_WARN: the subject is accepted and recorded as a
 *    finding ("valid but weak"). Creation actions (sign, encrypt, generate)
 *    refuse a warn verdict unless an override rule allows the subject.
 *  - RNP_SECURITY_VERDICT_DENY: the subject is refused.
 *
 * The legacy security levels (RNP_SECURITY_PROHIBITED, RNP_SECURITY_INSECURE,
 * RNP_SECURITY_DEFAULT) continue to work: Default maps to allow, Insecure and
 * Prohibited map to deny. A rule can carry an explicit warn verdict in a
 * version 2 policy file or inline policy JSON.
 */
#define RNP_SECURITY_VERDICT_ALLOW (0U)
#define RNP_SECURITY_VERDICT_WARN (1U)
#define RNP_SECURITY_VERDICT_DENY (2U)

/**
 * Evaluation time modes for `from`/`until` rule windows.
 *
 *  - RNP_SECURITY_EVAL_TIME_OPERATION (default): rule windows are evaluated at
 *    the current operation time. The claimed signature creation time is
 *    attacker-controlled and does not select the rule; historical exceptions
 *    use the created_before/created_after subject attribute predicates.
 *  - RNP_SECURITY_EVAL_TIME_CREATION: the caller vouches for the signature
 *    creation time and rule windows are evaluated at that time.
 */
#define RNP_SECURITY_EVAL_TIME_OPERATION (0U)
#define RNP_SECURITY_EVAL_TIME_CREATION (1U)

/**
 * Subject descriptor flags.
 */
#define RNP_SECURITY_SUBJECT_REVOCATION (1U << 0)

/**
 * A security policy subject descriptor.
 *
 * The policy decision is a pure function of the descriptor, the operation
 * action and the evaluation time. Facets that matter for rules may be
 * selected independently: the operation/action, the algorithm, key size or
 * digest size, curve, key/packet version, derived security strength, PQC
 * class/category, integrity mode, SEIPD version, S2K type and iteration
 * count, hash use/purpose, key usage and the subject's creation time.
 *
 * All string fields are optional (NULL selects the wildcard/unspecified
 * value). `strength` of 0 asks the library to derive the strength from the
 * algorithm, bits and curve; a non-zero value uses the caller-supplied
 * strength.
 */
#ifndef RNP_SECURITY_SUBJECT_T_DEFINED
#define RNP_SECURITY_SUBJECT_T_DEFINED
typedef struct rnp_security_subject_st {
    const char *type;           /* "hash", "symmetric"/"cipher", "public-key",
                                   "s2k", "integrity", "aead", "any" or NULL */
    const char *algorithm;      /* algorithm name, or NULL */
    const char *operation;      /* "sign", "verify", "encrypt", "decrypt",
                                   "generate-key", specific actions, or NULL */
    const char *curve;          /* curve name, or NULL */
    const char *usage;          /* hash use/purpose: "signature-data",
                                   "signature-key", "signature-v6", "fingerprint",
                                   "ecdh-kdf", "s2k-kdf", "hmac",
                                   "random-bit-generation", or NULL */
    const char *key_usage;      /* "sign", "certify", "encrypt", "authenticate" or NULL */
    const char *integrity;      /* "mdc", "aead", "none" or NULL */
    const char *s2k_type;       /* simple, salted, iterated, argon2, experimental; or NULL */
    uint32_t    bits;           /* key or digest size in bits, 0 = derive/unspecified */
    uint32_t    version;        /* key/packet version (4 or 6), 0 = unspecified */
    uint32_t    strength;       /* security strength in bits, 0 = derive */
    uint32_t    pqc_category;   /* NIST PQC category, 0 = classical/unspecified */
    uint32_t    seipd_version;  /* SEIPD version (1 or 2), 0 = unspecified */
    uint64_t    s2k_iterations; /* S2K iteration count, 0 = unspecified */
    uint64_t    created;        /* subject creation time, 0 = unspecified */
    uint32_t    flags;          /* RNP_SECURITY_SUBJECT_* flags */
} rnp_security_subject_t;
#endif

/**
 * Encryption flags
 */
#define RNP_ENCRYPT_NOWRAP (1U << 0)

/**
 * Decryption/verification flags
 */
#define RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT (1U << 0)
#define RNP_VERIFY_REQUIRE_ALL_SIGS (1U << 1)
#define RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT (1U << 2)
#define RNP_VERIFY_ALLOW_UNPROTECTED (1U << 3)
#define RNP_VERIFY_AUTHENTICATED_OUTPUT (1U << 4)
#define RNP_VERIFY_UNWRAP (1U << 5)

/**
 * Revocation key flags.
 */
#define RNP_REVOKER_SENSITIVE (1U << 0)

/**
 * Key feature flags.
 */
#define RNP_KEY_FEATURE_MDC (1U << 0)
#define RNP_KEY_FEATURE_AEAD (1U << 1)
#define RNP_KEY_FEATURE_V5 (1U << 2)

/**
 *  Key usage flags.
 */

#define RNP_KEY_USAGE_CERTIFY (1U << 0)
#define RNP_KEY_USAGE_SIGN (1U << 1)
#define RNP_KEY_USAGE_ENCRYPT_COMMS (1U << 2)
#define RNP_KEY_USAGE_ENCRYPT_STORAGE (1U << 3)
/* Second octet key flags (RFC 9580 section 5.2.3.29), reserved names. */
#define RNP_KEY_USAGE_ADSK (1U << 10)
#define RNP_KEY_USAGE_TIMESTAMPING (1U << 11)

/**
 *  Key server preferences flags.
 */

#define RNP_KEY_SERVER_NO_MODIFY (1U << 7)

/**
 *  Signature validation flags.
 */

#define RNP_SIGNATURE_REVALIDATE (1U << 0)

/**
 * Return a constant string describing the result code
 */
RNP_API const char *rnp_result_to_string(rnp_result_t result);

RNP_API const char *rnp_version_string();
RNP_API const char *rnp_version_string_full();

/** return a value representing the version of librnp
 *
 *  This function is only useful for releases. For non-releases,
 *  it will return 0.
 *
 *  The value returned can be used in comparisons by utilizing
 *  rnp_version_for.
 *
 *  @return a value representing the librnp version
 **/
RNP_API uint32_t rnp_version();

/** return a value representing a specific version of librnp
 *
 *  This value can be used in comparisons.
 *
 *  @return a value representing a librnp version
 **/
RNP_API uint32_t rnp_version_for(uint32_t major, uint32_t minor, uint32_t patch);

/** return the librnp major version
 *
 *  @return
 **/
RNP_API uint32_t rnp_version_major(uint32_t version);

/** return the librnp minor version
 *
 *  @return
 **/
RNP_API uint32_t rnp_version_minor(uint32_t version);

/** return the librnp patch version
 *
 *  @return
 **/
RNP_API uint32_t rnp_version_patch(uint32_t version);

/** return a unix timestamp of the last commit, if available
 *
 *  This function is only useful for non-releases. For releases,
 *  it will return 0.
 *
 *  The intended usage is to provide a form of versioning for the main
 *  branch.
 *
 *  @return the unix timestamp of the last commit, or 0 if unavailable
 **/
RNP_API uint64_t rnp_version_commit_timestamp();

#ifndef RNP_NO_DEPRECATED
/** @brief This function is deprecated and should not be used anymore. It would just silently
 *         return RNP_SUCCESS.
 *
 * @param file name of the sourcer file. Use 'all' to enable debug for all code.
 *
 */
RNP_API RNP_DEPRECATED rnp_result_t rnp_enable_debug(const char *file);

/**
 * @brief This function is deprecated and should not be used anymore. It would just silently
 *        return RNP_SUCCESS.
 *
 */
RNP_API RNP_DEPRECATED rnp_result_t rnp_disable_debug();
#endif

/*
 * Opaque structures
 */
typedef struct rnp_ffi_st *                rnp_ffi_t;
typedef struct rnp_key_handle_st *         rnp_key_handle_t;
typedef struct rnp_token_st *              rnp_token_t;
typedef struct rnp_input_st *              rnp_input_t;
typedef struct rnp_output_st *             rnp_output_t;
typedef struct rnp_op_generate_st *        rnp_op_generate_t;
typedef struct rnp_op_sign_st *            rnp_op_sign_t;
typedef struct rnp_op_sign_signature_st *  rnp_op_sign_signature_t;
typedef struct rnp_op_verify_st *          rnp_op_verify_t;
typedef struct rnp_op_verify_signature_st *rnp_op_verify_signature_t;
typedef struct rnp_op_encrypt_st *         rnp_op_encrypt_t;
typedef struct rnp_identifier_iterator_st *rnp_identifier_iterator_t;
typedef struct rnp_uid_handle_st *         rnp_uid_handle_t;
typedef struct rnp_signature_handle_st *   rnp_signature_handle_t;
typedef struct rnp_sig_subpacket_st *      rnp_sig_subpacket_t;
typedef struct rnp_recipient_handle_st *   rnp_recipient_handle_t;
typedef struct rnp_symenc_handle_st *      rnp_symenc_handle_t;

/* Callbacks */
/**
 * @brief Callback, used to read data from the source.
 *
 * @param app_ctx custom parameter, passed back to the function.
 * @param buf on successful call data should be put here. Cannot be NULL,
 *            and must be capable to store at least len bytes.
 * @param len number of bytes to read.
 * @param read on successful call number of read bytes must be put here.
 * @return true on success (including EOF condition), or false on read error.
 *         EOF case is indicated by zero bytes read on non-zero read call.
 */
typedef bool rnp_input_reader_t(void *app_ctx, void *buf, size_t len, size_t *read);
/**
 * @brief Callback, used to close input stream.
 *
 * @param app_ctx custom parameter, passed back to the function.
 * @return void
 */
typedef void rnp_input_closer_t(void *app_ctx);
/**
 * @brief Callback, used to write data to the output stream.
 *
 * @param app_ctx custom parameter, passed back to the function.
 * @param buf buffer with data, cannot be NULL.
 * @param len number of bytes to write.
 * @return true if call was successful and all data is written, or false otherwise.
 */
typedef bool rnp_output_writer_t(void *app_ctx, const void *buf, size_t len);

/**
 * @brief Callback, used to close output stream.
 *
 * @param app_ctx custom parameter, passed back to the function.
 * @param discard true if the already written data should be deleted.
 * @return void
 */
typedef void rnp_output_closer_t(void *app_ctx, bool discard);

/**
 * Callback used for retrieving existing passwords and hardware credentials.
 *
 * Password provider contract:
 *
 *  - The callback is used ONLY to retrieve credentials for material that already exists:
 *    passwords protecting secret keys already in the keyring (unlocking, unprotecting,
 *    signing, decrypting, certifying, adding user IDs/subkeys, revoking and re-protecting
 *    an existing key), passwords for symmetrically encrypted messages being decrypted,
 *    and hardware credentials for existing token objects (OpenPGP card PIN, PKCS#11 PIN,
 *    TPM object auth value).
 *  - The callback is NEVER used to obtain a new password for material being created or
 *    re-protected. New passwords must be passed explicitly to the creating/protecting API:
 *    rnp_op_generate_set_protection_password(), rnp_key_protect()/rnp_key_protect_ex(),
 *    rnp_op_encrypt_add_password(), or the "password" member of the "protection" object
 *    of rnp_generate_key_json().
 *  - Where an API takes an explicit password for existing material (for example
 *    rnp_key_unlock() and rnp_key_unprotect()), a non-NULL argument is always used as-is
 *    and takes precedence over the provider; NULL means "ask the provider".
 *  - APIs that leave newly generated material unprotected unless a password is supplied
 *    (rnp_generate_key_ex()/rnp_generate_key_*(), rnp_op_generate without
 *    rnp_op_generate_set_protection_password(), and rnp_generate_key_json() without a
 *    "protection" object) never fall back to the provider: an omitted or NULL password
 *    means no protection.
 *  - rnp_request_password() invokes this callback explicitly with a caller-supplied
 *    context. Applications may use it to prompt the user for a new password and then pass
 *    the result explicitly to a creating API (for example rnp_key_protect() or
 *    rnp_op_encrypt_add_password()).
 *
 * @param ffi
 * @param app_ctx provided by application
 * @param key the key, if any, for which the password is being requested.
 *        Note: this key handle should not be held by the application,
 *        it is destroyed after the callback. It should only be used to
 *        retrieve information like the userids, grip, etc.
 * @param pgp_context a descriptive string on why the password is being
 *        requested. For requests initiated by rnp itself this is one of:
 *         - "add subkey": unlock the existing secret key to add a subkey
 *         - "add userid": unlock the existing secret key to add a userid or photo
 *         - "sign": unlock the existing secret key to sign data
 *         - "decrypt": unlock the existing secret key to decrypt data
 *         - "unlock": unlock the existing secret key (explicit unlock, or decryption of an
 *           already protected key while it is being re-protected)
 *         - "unprotect": decrypt the existing secret key fields, leaving them in a raw format
 *         - "decrypt (symmetric)": decrypt data using the existing password
 *        Requests made through rnp_request_password() carry the caller-supplied context
 *        string unchanged.
 * @param buf to which the callback should write the returned password, NULL terminated.
 * @param buf_len the size of buf
 * @return true if a password was provided, false otherwise
 */
typedef bool (*rnp_password_cb)(rnp_ffi_t        ffi,
                                void *           app_ctx,
                                rnp_key_handle_t key,
                                const char *     pgp_context,
                                char             buf[],
                                size_t           buf_len);

/** callback used to signal the application that a key is needed
 *
 *  The application should use the appropriate functions (rnp_load_keys() or
 *  rnp_import_keys()) to load the requested key.
 *
 *  This may be called multiple times for the same key. For example, if attempting
 *  to verify a signature, the signer's keyid may be used first to request the key.
 *  If that is not successful, the signer's fingerprint (if available) may be used.
 *
 *  Please note that there is a special case with 'hidden' recipient, with all-zero keyid. In
 *  this case implementation should load all available secret keys for the decryption attempt
 *  (or do nothing, in this case decryption to the hidden recipient would fail).
 *
 *  Situations in which this callback would be used include:
 *   - When decrypting data that includes a public-key encrypted session key,
 *     and the key is not found in the keyrings.
 *   - When attempting to verify a signature, when the signer's key is not found in
 *     the keyrings.
 *
 *  @param ffi
 *  @param app_ctx provided by application in rnp_ffi_set_key_provider()
 *  @param identifier_type the type of identifier ("userid", "keyid", "grip")
 *  @param identifier the identifier for locating the key
 *  @param secret true if a secret key is being requested
 */
typedef void (*rnp_get_key_cb)(rnp_ffi_t   ffi,
                               void *      app_ctx,
                               const char *identifier_type,
                               const char *identifier,
                               bool        secret);

/**
 * @brief callback used to report back signatures from the function
 *        rnp_key_remove_signatures(). This may be used to implement custom signature filtering
 *        code or record information about the signatures which are removed.
 * @param ffi
 * @param app_ctx custom context, provided by application.
 * @param sig signature handle to retrieve information about the signature. Callback must not
 *            call rnp_signature_handle_destroy() on it.
 * @param action action which will be performed on the signature. Currently defined are
 *               RNP_KEY_SIGNATURE_KEEP an RNP_KEY_SIGNATURE_REMOVE.
 *               Callback may overwrite this value.
 *
 */
typedef void (*rnp_key_signatures_cb)(rnp_ffi_t              ffi,
                                      void *                 app_ctx,
                                      rnp_signature_handle_t sig,
                                      uint32_t *             action);

/**
 * @brief External signer callback, used to delegate the secret-key signing operation
 *        for keys marked as external (see rnp_key_set_external() and
 *        rnp_ffi_set_external_signer()).
 *
 * When rnp creates a signature with a key marked as external, it computes the OpenPGP
 * hash and signature fields exactly as it does for local keys, then calls this callback
 * instead of using secret key material. The callback receives only public parameters and
 * the hash to be signed, never secret key material. The returned raw signature is then
 * written into the signature packet by rnp; the resulting signature is a normal OpenPGP
 * signature.
 *
 * @param app_ctx application context passed to rnp_ffi_set_external_signer()
 * @param fingerprint binary fingerprint of the signing key (the subkey if a subkey is
 *        signing), in the form returned by the key packet (20 octets for v4, 32 octets
 *        for v5/v6)
 * @param fingerprint_len length of fingerprint, in octets
 * @param key_alg OpenPGP public key algorithm ID of the signing key (pgp_pubkey_alg_t)
 * @param hash_alg OpenPGP hash algorithm ID used to compute hash (pgp_hash_alg_t)
 * @param hash the finished OpenPGP hash digest of the signed data and signature trailer
 *        (for v6 signatures the salt is already included), which is the same digest rnp
 *        would pass to the local signing implementation
 * @param hash_len length of hash, in octets
 * @param sig_out on success must be set to a buffer allocated with malloc() containing
 *        the raw signature in the format specific to key_alg, see below. rnp takes
 *        ownership of the buffer and releases it with free() (rnp_buffer_destroy()).
 *        On failure the callback must leave sig_out untouched (NULL).
 * @param sig_len_out on success must be set to the length of the signature in sig_out,
 *        in octets
 * @return RNP_SUCCESS on success. Any other rnp_result_t value aborts the signing
 *         operation and is returned by the operation as its result code. If the callback
 *         returns RNP_SUCCESS but sig_out is NULL or sig_len_out is zero, the operation
 *         fails with RNP_ERROR_SIGNING_FAILED.
 *
 * Raw signature formats expected by rnp:
 *  - RSA (PGP_PKA_RSA, PGP_PKA_RSA_SIGN_ONLY): the raw RSA signature value as a
 *    big-endian unsigned integer of at most the modulus length in octets. The callback
 *    must apply the PKCS#1 v1.5 DigestInfo encoding for hash_alg to hash before the RSA
 *    private-key operation (the input to the RSA operation is the DigestInfo-encoded
 *    hash, as with EVP_PKEY_sign() with RSA_PKCS1_PADDING and the matching signature MD).
 *  - ECDSA (PGP_PKA_ECDSA): the pair r || s, where r and s are fixed-width big-endian
 *    integers of ceil(curve_bits / 8) octets each (32 octets each for P-256, 48 for
 *    P-384, 66 for P-521), computed over hash as the digest.
 *  - EdDSALegacy (PGP_PKA_EDDSA): the 64-octet Ed25519 signature R || S computed over
 *    hash as the message (PureEd25519). rnp converts it to the two-MPI OpenPGP wire
 *    format.
 *  - Ed25519 (PGP_PKA_ED25519): the 64-octet Ed25519 signature computed over hash as
 *    the message.
 *  - Ed448 (PGP_PKA_ED448): the 114-octet Ed448 signature computed over hash as the
 *    message.
 *  - ML-DSA composites (PGP_PKA_DILITHIUM*): the concatenation of the ExDSA component
 *    signature (raw 64-octet Ed25519, 114-octet Ed448, or fixed-width r || s ECDSA
 *    signature according to the composite algorithm) followed by the ML-DSA component
 *    signature, both computed over hash (with hash_alg where applicable), as defined by
 *    RFC 9980 and the draft-ietf-openpgp-nist-bp-comp specification. The total length
 *    is the composite signature size for key_alg.
 *  - SLH-DSA (PGP_PKA_SPHINCSPLUS*): the raw SLH-DSA signature computed over hash as the
 *    message.
 * Other key algorithms are not supported for external signing and fail with
 * RNP_ERROR_NOT_SUPPORTED.
 *
 * Trust assumptions: the callback is registered for the whole ffi object and may be
 * invoked for any key marked as external on that ffi. rnp does not restrict which
 * external key the callback signs for and cannot verify that the signature was made by
 * the claimed key; the application controls the mapping between keys (fingerprints)
 * and signers and must implement the callback accordingly. The callback should only
 * return signatures produced by the private key matching fingerprint and key_alg.
 */
typedef rnp_result_t (*rnp_external_signer_cb)(void *         app_ctx,
                                               const uint8_t *fingerprint,
                                               size_t         fingerprint_len,
                                               uint8_t        key_alg,
                                               uint8_t        hash_alg,
                                               const uint8_t *hash,
                                               size_t         hash_len,
                                               uint8_t **     sig_out,
                                               size_t *       sig_len_out);

/**
 * @brief External decryptor callback, used to delegate the public-key decryption
 *        operation for keys marked as external (see rnp_key_set_external() and
 *        rnp_ffi_set_external_decryptor()).
 *
 * When rnp decrypts a public-key encrypted session key (PKESK) whose key is marked
 * as external, it calls this callback with the algorithm-specific encrypted
 * session-key material from the PKESK instead of using secret key material. The
 * callback receives only public parameters and the encrypted material, never secret
 * key material. The returned decrypted session-key block is then parsed and
 * validated by rnp exactly as it is for locally decrypted keys, and the resulting
 * message decryption is a normal OpenPGP decryption.
 *
 * @param app_ctx application context passed to rnp_ffi_set_external_decryptor()
 * @param fingerprint binary fingerprint of the decrypting key (the subkey if a subkey
 *        decrypts), in the form returned by the key packet (20 octets for v4, 32
 *        octets for v5/v6)
 * @param fingerprint_len length of fingerprint, in octets
 * @param key_alg OpenPGP public key algorithm ID of the decrypting key
 *        (pgp_pubkey_alg_t)
 * @param pkesk_version version of the PKESK packet carrying the encrypted session
 *        key (3 for v3 PKESK, 6 for v6 PKESK)
 * @param ciphertext algorithm-specific encrypted session-key material from the PKESK
 *        packet body, in wire encoding as it follows the version, keyid/fingerprint
 *        and algorithm fields (see the formats below); MPI and length prefixes are
 *        included
 * @param ciphertext_len length of ciphertext, in octets
 * @param plaintext_out on success must be set to a buffer allocated with malloc()
 *        containing the decrypted session-key block in the format described below.
 *        rnp takes ownership of the buffer and releases it with free()
 *        (rnp_buffer_destroy()). On failure the callback must leave plaintext_out
 *        untouched (NULL).
 * @param plaintext_len_out on success must be set to the length of the decrypted
 *        session-key block in plaintext_out, in octets
 * @return RNP_SUCCESS on success. Any other rnp_result_t value fails this decryption
 *         attempt (rnp may still try other recipients), and if no recipient
 *         succeeds the operation fails with RNP_ERROR_DECRYPT_FAILED. If the
 *         callback returns RNP_SUCCESS but plaintext_out is NULL or
 *         plaintext_len_out is zero, the attempt fails as well.
 *
 * Ciphertext and session-key block formats expected by rnp:
 *  - RSA (PGP_PKA_RSA, PGP_PKA_RSA_ENCRYPT_ONLY): ciphertext is the PKESK MPI of
 *    the RSA-encrypted session key (two-octet bit length followed by the
 *    big-endian ciphertext value). The callback performs the RSA private-key
 *    operation and PKCS#1 v1.5 decryption (as with EVP_PKEY_decrypt() and
 *    RSA_PKCS1_PADDING) and returns the plaintext: for v3 PKESK the symmetric
 *    algorithm octet followed by the session key and its two-octet checksum; for v6
 *    PKESK the session key and checksum without an algorithm octet.
 *  - ECDH (PGP_PKA_ECDH): ciphertext is the MPI of the ephemeral point followed by
 *    a one-octet length and the wrapped session key. The callback returns the
 *    session-key block per RFC 6637 (ECDH shared secret, KDF using the recipient
 *    fingerprint and the key's curve/KDF/wrap parameters, AES key unwrap and
 *    PKCS#7 unpadding): for v3 PKESK the symmetric algorithm octet followed by the
 *    session key and checksum; for v6 PKESK the session key and checksum without an
 *    algorithm octet.
 *  - X25519 (PGP_PKA_X25519): ciphertext is the 32-octet ephemeral public key
 *    followed by a one-octet length, then for v3 PKESK the symmetric algorithm
 *    octet and the encrypted session key, or for v6 PKESK the encrypted session key
 *    only. The callback returns the session key (RFC 9580: X25519, HKDF and AES key
 *    unwrap).
 *  - X448 (PGP_PKA_X448): as X25519, with a 56-octet ephemeral public key.
 *  - ML-KEM composites (PGP_PKA_KYBER*, in builds with post-quantum support):
 *    ciphertext is the algorithm-specific PKESK material in its wire encoding
 *    (ML-KEM ciphertext, ECDH ephemeral point, one-octet wrapped-key length and
 *    for v3 PKESK the symmetric algorithm octet + wrapped session key). The
 *    callback performs the KEM decapsulation, combiner and AES key unwrap and
 *    returns the session key.
 *  - Other key algorithms are not supported for external decryption and fail with
 *    RNP_ERROR_NOT_SUPPORTED.
 *
 * Decryption with an external key requires at least the public key material to be
 * loaded and marked as external with rnp_key_set_external(). Hidden recipients
 * require a secret key stub (a public-only key cannot be found for an all-zero key
 * ID). The key used for decryption is normally the encryption subkey: mark that
 * subkey as external.
 *
 * GnuPG smartcard stub keys do not need this callback when a matching PC/SC
 * OpenPGP card is present: rnp performs the operation on the card directly.
 *
 * Trust assumptions: the callback is registered for the whole ffi object and may be
 * invoked for any key marked as external on that ffi. rnp does not restrict which
 * external key the callback decrypts for and cannot verify that the returned
 * session key was produced by the claimed key; the application controls the mapping
 * between keys (fingerprints) and decryptors and must implement the callback
 * accordingly. The callback should only process session keys encrypted to the
 * private key matching fingerprint and key_alg.
 */
typedef rnp_result_t (*rnp_external_decryptor_cb)(void *         app_ctx,
                                                  const uint8_t *fingerprint,
                                                  size_t         fingerprint_len,
                                                  uint8_t        key_alg,
                                                  uint8_t        pkesk_version,
                                                  const uint8_t *ciphertext,
                                                  size_t         ciphertext_len,
                                                  uint8_t **     plaintext_out,
                                                  size_t *       plaintext_len_out);

/** create the top-level object used for interacting with the library
 *
 *  Thread safety: separate rnp_ffi_t objects may be used concurrently from different
 *  threads. A single rnp_ffi_t object, and the key, uid, signature, recipient, symenc,
 *  input, output and operation handles created from it, must not be used concurrently from
 *  multiple threads without external synchronization.
 *
 *  @param ffi pointer that will be set to the created ffi object
 *  @param pub_format the format of the public keyring, RNP_KEYSTORE_GPG or other
 *         RNP_KEYSTORE_* constant. RNP_KEYSTORE_GPG21 is accepted here and
 *         resolved to the KBX format.
 *  @param sec_format the format of the secret keyring, RNP_KEYSTORE_GPG or other
 *         RNP_KEYSTORE_* constant. RNP_KEYSTORE_GPG21 is accepted here and
 *         resolved to the G10 format.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if any of the parameters is NULL,
 *          or RNP_ERROR_BAD_PARAMETERS if pub_format or sec_format is not a known keyring
 *          format.
 */
RNP_API rnp_result_t rnp_ffi_create(rnp_ffi_t * ffi,
                                    const char *pub_format,
                                    const char *sec_format);

/** destroy the top-level object used for interacting with the library
 *
 *  Note that this invalidates key handles, keyrings, and any other
 *  objects associated with this particular object.
 *
 *  @param ffi the ffi object
 *  @return RNP_SUCCESS (also when ffi is NULL, in which case nothing is done)
 */
RNP_API rnp_result_t rnp_ffi_destroy(rnp_ffi_t ffi);

/**
 * Callback receiving the diagnostic messages emitted by the library.
 *
 * The callback is invoked with the formatted log line, including the trailing newline
 * (lines longer than 2047 bytes are truncated), and may be called concurrently from
 * multiple threads; it must therefore be thread-safe. Messages logged from within the
 * callback itself are written to stderr. The message string is only valid for the
 * duration of the call.
 *
 * @param userdata the context passed to rnp_log_set_callback()
 * @param message the formatted log message
 */
typedef void (*rnp_log_cb)(void *userdata, const char *message);

/**
 * Direct library diagnostic log messages to a file descriptor.
 *
 * The descriptor is duplicated before being used, so the caller remains responsible for
 * closing fd. Installing a sink also enables logging; pass -1 to remove the sink and
 * restore the default stderr sink and default logging state. Setting an fd replaces any
 * callback installed by rnp_log_set_callback(); on return no callback invocation uses the
 * replaced userdata any more, except for invocations already in progress when called from
 * within a callback.
 *
 * @param fd the file descriptor to write log messages to, or -1 to restore the default
 * @return RNP_SUCCESS on success, or RNP_ERROR_ACCESS if fd cannot be duplicated or opened
 */
RNP_API rnp_result_t rnp_log_set_fd(int fd);

/**
 * Install a callback receiving the library's diagnostic log messages.
 *
 * The callback receives every message routed to the process-wide log sink, including
 * messages from the low-level parsing, keyring and crypto code. Installing a callback
 * also enables logging; pass NULL to remove the callback and restore the default stderr
 * sink and default logging state. Setting a callback replaces any sink installed by
 * rnp_log_set_fd(); on return no previous callback invocation is running any more, except
 * for invocations already in progress when called from within a callback.
 *
 * @param cb the callback to invoke, or NULL to restore the default
 * @param userdata implementation-specific context passed to cb
 * @return RNP_SUCCESS
 */
RNP_API rnp_result_t rnp_log_set_callback(rnp_log_cb cb, void *userdata);

RNP_API rnp_result_t rnp_ffi_set_log_fd(rnp_ffi_t ffi, int fd);

/** Upper bound on the worker thread count accepted by rnp_ffi_set_max_threads()
 *  and the RNP_THREADS environment variable. */
#define RNP_MAX_THREADS_LIMIT 16U

/**
 * @brief Set the maximum number of threads used for parallel public-key
 *        operations on this context.
 *
 * Encrypting to multiple recipients prepares the recipients' public-key
 * encrypted session key packets concurrently, and decrypting a hidden
 * (all-zero key ID or anonymous v6) recipient tries the available secret keys
 * concurrently. Both paths use at most max_threads threads taking part in the
 * operation, including the calling thread. A value of 0 or 1 disables worker
 * threads: all operations run serially on the calling thread. Values above
 * RNP_MAX_THREADS_LIMIT are clamped to the limit.
 *
 * The initial value is resolved when the ffi object is created: the RNP_THREADS
 * environment variable when it holds a valid decimal number (0 and 1 meaning
 * serial), otherwise one thread per available hardware core, capped at
 * RNP_MAX_THREADS_LIMIT. An invalid RNP_THREADS value is ignored and the
 * default is used. Calling this function overrides the environment setting for
 * this ffi object.
 *
 * This setting does not affect the safety rules of the operation: key
 * unlocking, the password provider and token, PKCS#11 and external-key
 * operations still happen on the calling thread, and a message encrypted to a
 * single visible recipient does not use worker threads.
 *
 * @param ffi initialized ffi object, cannot be NULL.
 * @param max_threads maximum number of threads taking part in an operation;
 *        0 or 1 means serial execution. Larger values are capped at
 *        RNP_MAX_THREADS_LIMIT.
 * @return RNP_SUCCESS on success, or RNP_ERROR_NULL_POINTER if ffi is NULL.
 */
RNP_API rnp_result_t rnp_ffi_set_max_threads(rnp_ffi_t ffi, size_t max_threads);

/**
 * @brief Get the effective maximum number of threads used for parallel
 *        public-key operations on this context.
 *
 * The returned value is normalized to the range [1, RNP_MAX_THREADS_LIMIT]; 1
 * means all operations run serially on the calling thread.
 *
 * @param ffi initialized ffi object, cannot be NULL.
 * @param max_threads pointer that will receive the configured thread count.
 * @return RNP_SUCCESS on success, or RNP_ERROR_NULL_POINTER if ffi or
 *         max_threads is NULL.
 */
RNP_API rnp_result_t rnp_ffi_get_max_threads(rnp_ffi_t ffi, size_t *max_threads);

/**
 * @brief Set key provider callback. This callback would be called in case when required public
 *        or secret key is not loaded to the keyrings.
 *
 * @param ffi initialized ffi object, cannot be NULL.
 * @param getkeycb callback function. See rnp_get_key_cb documentation for details.
 * @param getkeycb_ctx implementation-specific context, which would be passed to the getkeycb
 *                      on invocation.
 * @return RNP_SUCCESS on success, or RNP_ERROR_NULL_POINTER if ffi is NULL.
 */
RNP_API rnp_result_t rnp_ffi_set_key_provider(rnp_ffi_t      ffi,
                                              rnp_get_key_cb getkeycb,
                                              void *         getkeycb_ctx);

/**
 * @brief Set the password provider callback.
 *
 * The callback is used only to retrieve existing passwords and hardware credentials for
 * existing material; it is never used to generate new passwords. See rnp_password_cb()
 * for the full password contract.
 *
 * @param ffi initialized ffi object, cannot be NULL.
 * @param getpasscb callback function, or NULL to clear the password provider.
 * @param getpasscb_ctx implementation-specific context, which would be passed to the
 *                      getpasscb on invocation.
 * @return RNP_SUCCESS on success, or RNP_ERROR_NULL_POINTER if ffi is NULL.
 */
RNP_API rnp_result_t rnp_ffi_set_pass_provider(rnp_ffi_t       ffi,
                                               rnp_password_cb getpasscb,
                                               void *          getpasscb_ctx);

/**
 * @brief Set the maximum number of password provider attempts for an operation.
 *
 * When a provided password is wrong (for example, unlocking a protected key or decrypting
 * a symmetrically encrypted message), RNP calls the password callback again up to this
 * number of attempts. The default (0) keeps the historical behaviour: one attempt for key
 * unlocks and three attempts for symmetric decryption. Pass -1 for unlimited attempts
 * (the callback can still stop retries by returning false).
 *
 * @param ffi initialized ffi object, cannot be NULL.
 * @param max_tries positive attempt limit, -1 for unlimited, or 0 to restore the default.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS for other negative values.
 */
RNP_API rnp_result_t rnp_ffi_set_password_tries(rnp_ffi_t ffi, int max_tries);

/**
 * @brief Set external signer callback. The callback is used by signing operations
 *        (embedded, detached, cleartext, encrypt-and-sign) whenever a signing key has
 *        been marked as external with rnp_key_set_external().
 *
 * A single callback and application context apply to all signing operations using the
 * ffi object. A key marked as external that is used for signing without a registered
 * callback fails the operation with RNP_ERROR_SIGNING_FAILED. Keys not marked as
 * external are signed as usual with their secret key material.
 *
 * @param ffi initialized ffi object, cannot be NULL.
 * @param cb callback function, or NULL to unregister the external signer. See
 *           rnp_external_signer_cb documentation for the callback contract and signature
 *           formats.
 * @param app_ctx implementation-specific context passed to cb on invocation.
 * @return RNP_SUCCESS on success, or RNP_ERROR_NULL_POINTER if ffi is NULL.
 */
RNP_API rnp_result_t rnp_ffi_set_external_signer(rnp_ffi_t              ffi,
                                                 rnp_external_signer_cb cb,
                                                 void *                 app_ctx);

/**
 * @brief Set external decryptor callback. The callback is used by decryption
 *        operations (rnp_decrypt(), rnp_op_verify_*(), and packet dumping with
 *        RNP_JSON_DUMP_DECRYPT) whenever a decryption key has been marked as
 *        external with rnp_key_set_external().
 *
 * A single callback and application context apply to all decryption operations
 * using the ffi object. A key marked as external that is used for decryption
 * without a registered callback fails the decryption attempt. Keys not marked as
 * external are decrypted as usual with their secret key material.
 *
 * @param ffi initialized ffi object, cannot be NULL.
 * @param cb callback function, or NULL to unregister the external decryptor. See
 *           rnp_external_decryptor_cb documentation for the callback contract and
 *           formats.
 * @param app_ctx implementation-specific context passed to cb on invocation.
 * @return RNP_SUCCESS on success, or RNP_ERROR_NULL_POINTER if ffi is NULL.
 */
RNP_API rnp_result_t rnp_ffi_set_external_decryptor(rnp_ffi_t                 ffi,
                                                    rnp_external_decryptor_cb cb,
                                                    void *                    app_ctx);

/* Operations on key rings */

/** retrieve the default homedir (example: /home/user/.rnp)
 *
 * @param homedir pointer that will be set to the homedir path.
 *        The caller should free this with rnp_buffer_destroy.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if homedir is NULL, or
 *         RNP_ERROR_NOT_SUPPORTED if the home directory cannot be determined.
 */
RNP_API rnp_result_t rnp_get_default_homedir(char **homedir);

/** Try to detect the formats and paths of the homedir keyrings.
 * @param homedir the path to the home directory (example: /home/user/.rnp)
 * @param pub_format pointer that will be set to the format of the public keyring.
 *        The caller should free this with rnp_buffer_destroy.
 *        Note: this and below may be set to NULL in case of no known format is found.
 * @param pub_path pointer that will be set to the path to the public keyring.
 *        The caller should free this with rnp_buffer_destroy.
 * @param sec_format pointer that will be set to the format of the secret keyring.
 *        The caller should free this with rnp_buffer_destroy.
 * @param sec_path pointer that will be set to the path to the secret keyring.
 *        The caller should free this with rnp_buffer_destroy.
 * @return RNP_SUCCESS on success (even if no known format was found), or any other value on
 *         error.
 */
RNP_API rnp_result_t rnp_detect_homedir_info(
  const char *homedir, char **pub_format, char **pub_path, char **sec_format, char **sec_path);

/** try to detect the key format of the provided data
 *
 * @param buf the key data, must not be NULL
 * @param buf_len the size of the buffer, must be > 0
 * @param format pointer that will be set to the format of the keyring.
 *        Must not be NULL. The caller should free this with rnp_buffer_destroy.
 * @return RNP_SUCCESS on success (also when the format could not be detected, in which case
 *         *format is set to NULL), RNP_ERROR_NULL_POINTER if buf or format is NULL, or
 *         RNP_ERROR_SHORT_BUFFER if buf_len is 0.
 */
RNP_API rnp_result_t rnp_detect_key_format(const uint8_t buf[], size_t buf_len, char **format);

/** Get the number of s2k hash iterations, based on calculation time requested.
 *  Number of iterations is used to derive encryption key from password.
 *
 * @param hash hash algorithm to try
 * @param msec number of milliseconds which will be needed to derive key from the password.
 *             Since it depends on CPU speed the calculated value will make sense only for the
 *             system it was calculated for.
 * @param iterations approximate number of iterations to satisfy time complexity.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_calculate_iterations(const char *hash,
                                              size_t      msec,
                                              size_t *    iterations);

/** Check whether rnp supports specific feature (algorithm, elliptic curve, whatever else).
 *
 * @param type string with the feature type. See RNP_FEATURE_* defines for the supported
 * values.
 * @param name value of the feature to check whether it is supported.
 * @param supported will contain true or false depending whether feature is supported or not.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if any of the parameters is NULL,
 *         or RNP_ERROR_BAD_PARAMETERS if type is not a known feature type.
 */
RNP_API rnp_result_t rnp_supports_feature(const char *type, const char *name, bool *supported);

/** Get the JSON with array of supported rnp feature values (algorithms, curves, etc) by type.
 *
 * @param type type of the feature. See RNP_FEATURE_* defines for the supported values.
 * @param result after successful execution will contain the JSON array with supported feature
 *        string values. You must destroy it using the rnp_buffer_destroy() function.\n
 *        Example JSON array output listing available hash algorithms:\n
 *
 *            [
 *              "MD5",
 *              "SHA1",
 *              "RIPEMD160",
 *              "SHA256",
 *              "SHA384",
 *              "SHA512",
 *              "SHA224",
 *              "SHA3-256",
 *              "SHA3-512"
 *            ]
 *
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if type or result is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if type is not a known feature type, or
 *         RNP_ERROR_BAD_STATE on an internal error.
 */
RNP_API rnp_result_t rnp_supported_features(const char *type, char **result);

/**
 * @brief Add new security rule to the FFI. Security rules allows to override default algorithm
 *        security settings by disabling them or marking as insecure. After creation of FFI
 *        object default rules are added, however caller may add more strict rules or
 *        completely overwrite rule table by calling rnp_remove_security_rule().
 *        Note: key signature validation status is cached in memory and in the keyring
 *        cache, so rules should be changed before keyrings are loaded or keyrings should
 *        be reloaded after updating rules. The keyring cache keys validation results by a
 *        digest of the active profile, so a changed profile causes validation to be
 *        recomputed when the keyring is reloaded.
 *
 * @param ffi initialized FFI object.
 * @param type type of the feature, cannot be NULL. Supported values are
 *             RNP_FEATURE_HASH_ALG, RNP_FEATURE_SYMM_ALG and RNP_FEATURE_PK_ALG.
 * @param name name of the feature, i.e. SHA1, MD5. The same values are used in
 *             rnp_supports_feature()/rnp_supported_features().
 * @param flags additional flags. Following ones currently supported:
 *              - RNP_SECURITY_OVERRIDE : override all other rules for the specified feature.
 *                May be used to temporarily enable or disable some feature value (e.g., to
 *                enable verification of SHA1 or MD5 signature), and then revert changes via
 *                rnp_remove_security_rule().
 *              - RNP_SECURITY_VERIFY_KEY : limit rule only to key signature verification.
 *              - RNP_SECURITY_VERIFY_DATA : limit rule only to data signature verification.
 *              - RNP_SECURITY_SIGN_KEY : limit rule to creating key signatures.
 *              - RNP_SECURITY_SIGN_DATA : limit rule to creating data signatures.
 *              - RNP_SECURITY_ENCRYPT : limit rule to encryption (public-key session
 *                key encryption and symmetric encryption).
 *              - RNP_SECURITY_DECRYPT : limit rule to decryption (public-key session
 *                key decryption and symmetric decryption).
 *              - RNP_SECURITY_GENERATE_KEY : limit rule to key generation.
 *              Action flags may be combined; when none is given the rule applies to any
 *              action. Note: by default rule applies to all possible usages.
 *
 * @param from timestamp, from when the rule is active. Objects that have creation time (like
 *             signatures) are matched with the closest rules from the past, unless there is
 *             a rule with an override flag. For instance, given a single rule with algorithm
 *             'MD5', level 'insecure' and timestamp '2012-01-01', all signatures made before
 *             2012-01-01 using the MD5 hash algorithm are considered to be at the default
 *             security level (i.e., valid),  whereas all signatures made after 2021-01-01 will
 *             be marked as 'insecure' (i.e., invalid).
 * @param level security level of the rule. Currently the following ones are defined:
 *              - RNP_SECURITY_PROHIBITED : feature (for instance, MD5 algorithm) is completely
 *                disabled, so no processing can be done. In terms of signature check, that
 *                would mean the check will fail right after the hashing begins.
 *                Note: Currently it works in the same way as RNP_SECURITY_INSECURE.
 *              - RNP_SECURITY_INSECURE : feature (for instance, SHA1 algorithm) is marked as
 *                insecure. So even valid signatures, produced later than `from`, will be
 *                marked as invalid.
 *              - RNP_SECURITY_DEFAULT : feature is secure enough. Default value when there are
 *                no other rules for feature.
 *
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi, type or name is NULL,
 *         or RNP_ERROR_BAD_PARAMETERS if the feature type or name, the security level, or the
 *         flags are invalid.
 */
RNP_API rnp_result_t rnp_add_security_rule(rnp_ffi_t   ffi,
                                           const char *type,
                                           const char *name,
                                           uint32_t    flags,
                                           uint64_t    from,
                                           uint32_t    level);

/**
 * @brief Get security rule applicable for the corresponding feature value and timestamp.
 *        Note: if there is no matching rule, it will fall back to the default security level
 *        with empty flags and `from`.
 *
 * @param ffi initialized FFI object.
 * @param type feature type to search for. Supported values are
 *             RNP_FEATURE_HASH_ALG, RNP_FEATURE_SYMM_ALG and RNP_FEATURE_PK_ALG.
 * @param name feature name, i.e. SHA1 or so on.
 * @param time timestamp for which feature should be checked.
 * @param flags if non-NULL then rule's flags will be put here. In this case *flags must be
 *              initialized to the desired usage limitation:
 *               - 0 to look up for any usage (this is also assumed if flags parameter is
 *                 NULL).
 *               - RNP_SECURITY_VERIFY_KEY, RNP_SECURITY_VERIFY_DATA,
 *                 RNP_SECURITY_SIGN_KEY, RNP_SECURITY_SIGN_DATA,
 *                 RNP_SECURITY_ENCRYPT, RNP_SECURITY_DECRYPT or
 *                 RNP_SECURITY_GENERATE_KEY to look up for the specific usage.
 *                 Please note that action flags cannot be ORed in this input, only a
 *                 single one must be present (override/removal flags are handled
 *                 separately).
 * @param from if non-NULL then rule's from time will be put here.
 * @param level cannot be NULL. Security level will be stored here.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi, type, name or level is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if the feature type or name is not known, or
 *         RNP_ERROR_BAD_STATE if the matched rule has an unknown security level.
 */
RNP_API rnp_result_t rnp_get_security_rule(rnp_ffi_t   ffi,
                                           const char *type,
                                           const char *name,
                                           uint64_t    time,
                                           uint32_t *  flags,
                                           uint64_t *  from,
                                           uint32_t *  level);

/**
 * @brief Remove security rule(s), matching the parameters.
 *        Note: use this with caution, as this may also clear default security rules, so
 *        all affected features would be considered of the default security level.
 *
 * @param ffi populated FFI structure, cannot be NULL.
 * @param type type of the feature. If NULL, then all of the rules will be cleared.
 * @param name name of the feature. If NULL, then all rules of the type will be cleared.
 * @param level security level of the rule.
 * @param flags additional flags, following are defined at the moment:
 *          - RNP_SECURITY_OVERRIDE : rule should match this flag
 *          - RNP_SECURITY_VERIFY_KEY, RNP_SECURITY_VERIFY_DATA,
 *            RNP_SECURITY_SIGN_KEY, RNP_SECURITY_SIGN_DATA,
 *            RNP_SECURITY_ENCRYPT, RNP_SECURITY_DECRYPT,
 *            RNP_SECURITY_GENERATE_KEY : rule should match the given action
 *          - RNP_SECURITY_REMOVE_ALL : remove all rules for type and name.
 * @param from timestamp, for when the rule should be removed. Ignored if
 *             RNP_SECURITY_REMOVE_ALL_FROM is specified.
 * @param removed if non-NULL then number of removed rules will be stored here.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the flags are unknown, or the non-NULL type, name or
 *         level does not match a known feature value. Please note that if no rules are
 *         matched, execution will be marked as successful. Use the `removed` parameter to
 *         check for this case.
 */
RNP_API rnp_result_t rnp_remove_security_rule(rnp_ffi_t   ffi,
                                              const char *type,
                                              const char *name,
                                              uint32_t    level,
                                              uint32_t    flags,
                                              uint64_t    from,
                                              size_t *    removed);

/**
 * @brief Get the number of security rules in the profile. Includes both
 *        default rules (SHA-1, MD5, etc.) and user-added rules.
 *
 * @param ffi populated FFI structure, cannot be NULL.
 * @param count on success, number of security rules.
 * @return RNP_SUCCESS on success.
 */
RNP_API rnp_result_t rnp_get_security_rule_count(rnp_ffi_t ffi, size_t *count);

/**
 * @brief Get a security rule by index. Use with rnp_get_security_rule_count()
 *        to enumerate all rules. The caller owns type and name and must free
 *        them via rnp_buffer_destroy.
 *
 * @param ffi populated FFI structure, cannot be NULL.
 * @param idx rule index (0-based).
 * @param type on success, feature type string ("hash", "symmetric", "public-key").
 *             Caller must free via rnp_buffer_destroy. May be NULL.
 * @param name on success, feature name (e.g. "SHA1", "CAST5"). Caller must free
 *             via rnp_buffer_destroy. May be NULL.
 * @param level on success, security level (RNP_SECURITY_PROHIBITED, INSECURE, or DEFAULT).
 * @param from on success, timestamp from which the rule applies.
 * @param flags on success, rule flags (RNP_SECURITY_OVERRIDE and any
 *              RNP_SECURITY_VERIFY_KEY, VERIFY_DATA, SIGN_KEY, SIGN_DATA,
 *              ENCRYPT, DECRYPT or GENERATE_KEY action).
 * @return RNP_SUCCESS on success or RNP_ERROR_BAD_PARAMETERS if idx is out of range.
 */
RNP_API rnp_result_t rnp_get_security_rule_at(rnp_ffi_t ffi,
                                              size_t    idx,
                                              char **   type,
                                              char **   name,
                                              uint32_t *level,
                                              uint64_t *from,
                                              uint32_t *flags);

/**
 * @brief Add a security rule and tag its origin.
 *
 * Behaves like rnp_add_security_rule(), but records the supplied origin and
 * human-readable source (for example "--allow-old-ciphers" or a policy file
 * path) on the rule. The origin values are RNP_SECURITY_ORIGIN_*; the
 * built-in and FIPS origins are reserved for compiled-in profiles.
 *
 * @param ffi initialized FFI object.
 * @param type feature type (RNP_FEATURE_HASH_ALG, RNP_FEATURE_SYMM_ALG or
 *             RNP_FEATURE_PK_ALG).
 * @param name feature name, e.g. "SHA1".
 * @param flags rule flags, as for rnp_add_security_rule().
 * @param from timestamp from which the rule is active.
 * @param level security level (RNP_SECURITY_PROHIBITED, RNP_SECURITY_INSECURE
 *              or RNP_SECURITY_DEFAULT).
 * @param origin one of the RNP_SECURITY_ORIGIN_* values.
 * @param source optional human-readable source description; may be NULL.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi, type or name
 *         is NULL, or RNP_ERROR_BAD_PARAMETERS if the feature, level, flags or
 *         origin is invalid.
 */
RNP_API rnp_result_t rnp_add_security_rule_with_origin(rnp_ffi_t   ffi,
                                                       const char *type,
                                                       const char *name,
                                                       uint32_t    flags,
                                                       uint64_t    from,
                                                       uint32_t    level,
                                                       uint32_t    origin,
                                                       const char *source);

/**
 * @brief Get the origin of a security rule by index.
 *
 * Use with rnp_get_security_rule_count()/rnp_get_security_rule_at() to
 * enumerate the rule table together with rule provenance. Both output
 * strings are owned by the caller and must be freed with
 * rnp_buffer_destroy().
 *
 * @param ffi initialized FFI object.
 * @param idx rule index (0-based).
 * @param origin on success, one of "built-in", "fips", "environment",
 *               "admin-set" or "policy-file". May be NULL.
 * @param source on success, the rule source (profile name, option, environment
 *               variable, policy file path or API name); empty when unset.
 *               May be NULL.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if idx is out of range.
 */
RNP_API rnp_result_t rnp_get_security_rule_origin_at(rnp_ffi_t ffi,
                                                     size_t    idx,
                                                     char **   origin,
                                                     char **   source);

/**
 * @brief Load security rules from a declarative JSON policy file.
 *
 * The policy is parsed and validated completely before any rule is added, so
 * a failed load leaves the active profile unchanged. Rules are added on top
 * of the built-in profile rules and are tagged with the "policy-file" origin.
 * The file format is documented in docs/security.adoc.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param path path to the policy file, cannot be NULL.
 * @param error optional; on failure receives a newly allocated diagnostic
 *              message that must be freed with rnp_buffer_destroy().
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi or path is
 *         NULL, RNP_ERROR_READ if the file cannot be read,
 *         RNP_ERROR_BAD_FORMAT for invalid JSON, or
 *         RNP_ERROR_BAD_PARAMETERS for an unknown or invalid rule.
 */
RNP_API rnp_result_t rnp_load_security_policy_file(rnp_ffi_t   ffi,
                                                   const char *path,
                                                   char **     error);

/**
 * @brief Get the last environment policy load error.
 *
 * When a security context cannot be created because RNP_SECURITY_POLICY_FILE
 * or RNP_SECURITY_POLICY contains an invalid policy, the diagnostic message
 * is available here after the failed call (for example after
 * rnp_ffi_create() returns an error). The error is per thread and cleared on
 * the next successful environment policy load.
 *
 * @param error on success receives the error message (empty when none);
 *              free with rnp_buffer_destroy().
 * @return RNP_SUCCESS on success, or RNP_ERROR_NULL_POINTER if error is NULL.
 */
RNP_API rnp_result_t rnp_get_last_security_policy_error(char **error);

/**
 * @brief Explain the security policy in effect for an operation.
 *
 * With a NULL or empty algorithm, the report lists the rules in effect for
 * the operation with their origin. With an algorithm, the report gives the
 * decision for that operation and algorithm and names the firing rule,
 * verdict and origin. Use rnp_explain_security_policy_subject() to supply the
 * full subject descriptor (bits, curve, version, strength, PQC category,
 * usage, key usage, integrity mode, SEIPD version, S2K parameters, creation
 * time).
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param operation one of "sign", "verify", "encrypt", "decrypt",
 *                  "generate-key", or the specific "sign-data", "sign-key",
 *                  "verify-data" and "verify-key" actions.
 * @param algorithm optional algorithm name; NULL or empty lists all rules.
 * @param report on success receives the report text; free with
 *               rnp_buffer_destroy().
 * @param error optional; on failure receives a newly allocated diagnostic
 *              message; free with rnp_buffer_destroy().
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi, operation or
 *         report is NULL, or RNP_ERROR_BAD_PARAMETERS for an unknown operation
 *         or algorithm.
 */
RNP_API rnp_result_t rnp_explain_security_policy(
  rnp_ffi_t ffi, const char *operation, const char *algorithm, char **report, char **error);

/**
 * @brief Get the number of security decisions recorded by this FFI.
 *
 * Every decision taken through the active security profile (sign, verify,
 * encrypt, decrypt and key generation checks) records the feature, action,
 * effective level, and the matching rule and origin. The log is bounded and
 * keeps the most recent decisions.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param count on success, number of recorded decisions.
 * @return RNP_SUCCESS on success.
 */
RNP_API rnp_result_t rnp_get_security_decision_count(rnp_ffi_t ffi, size_t *count);

/**
 * @brief Get a recorded security decision by index.
 *
 * Use with rnp_get_security_decision_count() to enumerate decisions in
 * chronological order. String outputs are owned by the caller and must be
 * freed with rnp_buffer_destroy().
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param idx decision index (0-based).
 * @param operation on success, the queried action ("sign-data", "encrypt",
 *                  etc.). May be NULL.
 * @param type on success, feature type ("hash", "symmetric", "public-key").
 *             May be NULL.
 * @param algorithm on success, feature name. May be NULL.
 * @param level on success, effective security level (RNP_SECURITY_PROHIBITED,
 *              RNP_SECURITY_INSECURE or RNP_SECURITY_DEFAULT). May be NULL.
 * @param from on success, the firing rule's start timestamp, or 0 when no
 *             rule matched. May be NULL.
 * @param flags on success, the firing rule's flags (RNP_SECURITY_OVERRIDE
 *              and action flags), or 0 when no rule matched. May be NULL.
 * @param origin on success, the firing rule's origin name, or "none" when no
 *               rule matched. May be NULL.
 * @param source on success, the firing rule's source, or empty when none.
 *               May be NULL.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if idx is out of range.
 */
RNP_API rnp_result_t rnp_get_security_decision_at(rnp_ffi_t ffi,
                                                  size_t    idx,
                                                  char **   operation,
                                                  char **   type,
                                                  char **   algorithm,
                                                  uint32_t *level,
                                                  uint64_t *from,
                                                  uint32_t *flags,
                                                  char **   origin,
                                                  char **   source);

/**
 * @brief Apply a named post-quantum security preset to the active security profile.
 *
 * The preset disables public-key algorithms of one class by adding security
 * rules: RNP_SECURITY_PRESET_CLASSICAL disables the post-quantum algorithms
 * (ML-KEM, ML-DSA and SLH-DSA composites), while RNP_SECURITY_PRESET_PQ_ONLY
 * disables all classical public-key algorithms. RNP_SECURITY_PRESET_HYBRID
 * allows both classes and removes any rules added by a previous preset call.
 * Classification is based on the algorithm registry's NIST quantum security
 * level; symmetric algorithms and hashes are not affected.
 *
 * Rules previously added by a preset are replaced on the next call to this
 * function; rules added directly via rnp_add_security_rule() are left
 * untouched. As with rnp_add_security_rule(), the preset should be applied
 * before keyrings are loaded, or keyrings should be reloaded afterwards,
 * because signature validation results are cached; the keyring cache digest
 * covers the profile so a changed preset invalidates persisted validation.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param preset one of RNP_SECURITY_PRESET_CLASSICAL, RNP_SECURITY_PRESET_HYBRID
 *               or RNP_SECURITY_PRESET_PQ_ONLY.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the preset is not known.
 */
RNP_API rnp_result_t rnp_ffi_set_security_preset(rnp_ffi_t ffi, uint32_t preset);

/**
 * @brief Apply a named security preset and tag the added rules with an origin.
 *
 * Same as rnp_ffi_set_security_preset(), but the rules created by the preset
 * are recorded with the supplied origin (RNP_SECURITY_ORIGIN_*) and source.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param preset one of RNP_SECURITY_PRESET_CLASSICAL, HYBRID or PQ_ONLY.
 * @param origin one of the RNP_SECURITY_ORIGIN_* values.
 * @param source optional source description; may be NULL.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the preset or origin is not known.
 */
RNP_API rnp_result_t rnp_ffi_set_security_preset_with_origin(rnp_ffi_t   ffi,
                                                             uint32_t    preset,
                                                             uint32_t    origin,
                                                             const char *source);

/**
 * @brief Apply a composable named security policy.
 *
 * Named policies can be composed with '+', for example "default+no-pq".
 * Supported terms are: default (the built-in defaults), hybrid (same as
 * default for compatibility), classical and no-pq (post-quantum public-key
 * algorithms disabled), pq-only (classical public-key algorithms disabled),
 * and fips (the FIPS non-approved algorithm rows). Rules added by a previous
 * named-policy call are replaced; rules added directly through the FFI are
 * preserved.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param profile policy name or '+' composed policy list, cannot be NULL.
 * @param origin one of the RNP_SECURITY_ORIGIN_* runtime origins.
 * @param source optional human-readable source; may be NULL.
 * @param error optional; on failure receives a newly allocated diagnostic.
 * @return RNP_SUCCESS, RNP_ERROR_NULL_POINTER, RNP_ERROR_BAD_PARAMETERS for an
 *         unknown policy name or origin.
 */
RNP_API rnp_result_t rnp_ffi_apply_security_profile(
  rnp_ffi_t ffi, const char *profile, uint32_t origin, const char *source, char **error);

/**
 * @brief Load security policy rules from an inline JSON policy document.
 *
 * Shares the policy file parser and schema with rnp_load_security_policy_file().
 * The document is validated completely before any rule is added; profile-level
 * options (default_verdict, evaluation_time) are applied when present.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param json JSON policy document, cannot be NULL.
 * @param origin one of the RNP_SECURITY_ORIGIN_* runtime origins.
 * @param source optional source description; may be NULL.
 * @param error optional; on failure receives a newly allocated diagnostic.
 * @return RNP_SUCCESS on success, RNP_ERROR_BAD_FORMAT for invalid JSON,
 *         RNP_ERROR_BAD_PARAMETERS for an invalid rule or option.
 */
RNP_API rnp_result_t rnp_load_security_policy_json(
  rnp_ffi_t ffi, const char *json, uint32_t origin, const char *source, char **error);

/**
 * @brief Set the profile-level default verdict used when no rule matches.
 *
 * The default is RNP_SECURITY_VERDICT_ALLOW (the open-by-default denylist
 * mode). RNP_SECURITY_VERDICT_DENY / WARN turn the profile into an allowlist:
 * subjects without an allowing rule are denied or warned about.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param verdict one of the RNP_SECURITY_VERDICT_* values.
 * @return RNP_SUCCESS or RNP_ERROR_BAD_PARAMETERS for an unknown verdict.
 */
RNP_API rnp_result_t rnp_ffi_set_security_default_verdict(rnp_ffi_t ffi, uint32_t verdict);

/**
 * @brief Set the profile-level evaluation time mode for rule time windows.
 *
 * The default RNP_SECURITY_EVAL_TIME_OPERATION evaluates `from`/`until`
 * windows at the current operation time. RNP_SECURITY_EVAL_TIME_CREATION
 * evaluates them at the signature creation time, for callers that vouch for
 * that time.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param mode RNP_SECURITY_EVAL_TIME_OPERATION or RNP_SECURITY_EVAL_TIME_CREATION.
 * @return RNP_SUCCESS or RNP_ERROR_BAD_PARAMETERS.
 */
RNP_API rnp_result_t rnp_ffi_set_security_evaluation_time(rnp_ffi_t ffi, uint32_t mode);

/**
 * @brief Evaluate the active security profile for a subject descriptor.
 *
 * The evaluation is a pure function of the descriptor, the operation action
 * and the given time (0 selects the current operation time). The decision is
 * recorded in the FFI security decision log.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param subject subject descriptor, cannot be NULL.
 * @param time evaluation timestamp, or 0 for the current operation time.
 * @param verdict on success, RNP_SECURITY_VERDICT_ALLOW, _WARN or _DENY. May be NULL.
 * @param level on success, the legacy effective security level
 *              (RNP_SECURITY_DEFAULT, RNP_SECURITY_INSECURE or
 *              RNP_SECURITY_PROHIBITED). May be NULL.
 * @param rule on success receives the human-readable firing rule, or an empty
 *             string when no rule matched. Free with rnp_buffer_destroy(). May be NULL.
 * @param origin on success receives the firing rule origin name ("built-in",
 *               "fips", "system", "environment", "admin-set", "policy-file"),
 *               or "none" when no rule matched. Free with rnp_buffer_destroy().
 *               May be NULL.
 * @param source on success receives the firing rule source, or an empty string.
 *               Free with rnp_buffer_destroy(). May be NULL.
 * @return RNP_SUCCESS, RNP_ERROR_NULL_POINTER, RNP_ERROR_BAD_PARAMETERS for an
 *         invalid descriptor field.
 */
RNP_API rnp_result_t rnp_security_evaluate_subject(rnp_ffi_t                     ffi,
                                                   const rnp_security_subject_t *subject,
                                                   uint64_t                      time,
                                                   uint32_t *                    verdict,
                                                   uint32_t *                    level,
                                                   char **                       rule,
                                                   char **                       origin,
                                                   char **                       source);

/**
 * @brief Explain the active security policy for a full subject descriptor.
 *
 * Like rnp_explain_security_policy(), but accepts every descriptor facet
 * (key bits, curve, version, strength, PQC category, usage, key usage,
 * integrity mode, SEIPD version, S2K type and iterations, creation time).
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param operation one of "sign", "verify", "encrypt", "decrypt",
 *                  "generate-key" or the specific actions.
 * @param subject subject descriptor, cannot be NULL.
 * @param report on success receives the report text; free with
 *               rnp_buffer_destroy().
 * @param error optional; on failure receives a newly allocated diagnostic.
 * @return RNP_SUCCESS or RNP_ERROR_BAD_PARAMETERS for an invalid operation or
 *         descriptor.
 */
RNP_API rnp_result_t rnp_explain_security_policy_subject(rnp_ffi_t   ffi,
                                                         const char *operation,
                                                         const rnp_security_subject_t *subject,
                                                         char **                       report,
                                                         char **                       error);

/**
 * @brief Get the verdict of a security rule by index.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param idx rule index (0-based).
 * @param verdict on success, RNP_SECURITY_VERDICT_ALLOW, _WARN or _DENY.
 * @return RNP_SUCCESS or RNP_ERROR_BAD_PARAMETERS if idx is out of range.
 */
RNP_API rnp_result_t rnp_get_security_rule_verdict_at(rnp_ffi_t ffi,
                                                      size_t    idx,
                                                      uint32_t *verdict);

/**
 * @brief Get the verdict of a recorded security decision by index.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param idx decision index (0-based), as for rnp_get_security_decision_at().
 * @param verdict on success, the effective verdict
 *                (RNP_SECURITY_VERDICT_ALLOW, _WARN or _DENY).
 * @return RNP_SUCCESS or RNP_ERROR_BAD_PARAMETERS if idx is out of range.
 */
RNP_API rnp_result_t rnp_get_security_decision_verdict_at(rnp_ffi_t ffi,
                                                          size_t    idx,
                                                          uint32_t *verdict);

/**
 * @brief Get the number of security findings attached to a verification or
 *        decryption result.
 *
 * Every subject evaluated during the operation is evaluated; subjects whose
 * verdict is warn or deny produce a finding: the signature hash, the
 * public-key algorithm and key strength (both components of a composite),
 * the cipher, the integrity mode, the PKESK public key, the KDF hash and the
 * S2K parameters. Allowed subjects are silent.
 *
 * @param op verification/decryption operation, cannot be NULL.
 * @param count on success, number of findings.
 * @return RNP_SUCCESS or RNP_ERROR_NULL_POINTER.
 */
RNP_API rnp_result_t rnp_op_verify_get_findings_count(rnp_op_verify_t op, size_t *count);

/**
 * @brief Get an operation-level security finding by index.
 *
 * String outputs are owned by the caller and freed with rnp_buffer_destroy().
 *
 * @param op verification/decryption operation, cannot be NULL.
 * @param idx finding index (0-based).
 * @param type on success, subject type name ("hash", "symmetric", "public-key",
 *             "s2k", "integrity", "aead"). May be NULL.
 * @param algorithm on success, subject algorithm name. May be NULL.
 * @param operation on success, subject action name. May be NULL.
 * @param verdict on success, "warn" or "deny". May be NULL.
 * @param rule on success, the human-readable firing rule. May be NULL.
 * @param origin on success, firing rule origin name. May be NULL.
 * @param source on success, firing rule source. May be NULL.
 * @return RNP_SUCCESS or RNP_ERROR_BAD_PARAMETERS for an out-of-range index.
 */
RNP_API rnp_result_t rnp_op_verify_get_finding_at(rnp_op_verify_t op,
                                                  size_t          idx,
                                                  char **         type,
                                                  char **         algorithm,
                                                  char **         operation,
                                                  char **         verdict,
                                                  char **         rule,
                                                  char **         origin,
                                                  char **         source);

/**
 * @brief Get the number of security findings attached to one signature of a
 *        verification result.
 *
 * @param sig signature result, cannot be NULL.
 * @param count on success, number of findings.
 * @return RNP_SUCCESS or RNP_ERROR_NULL_POINTER.
 */
RNP_API rnp_result_t rnp_op_verify_signature_get_findings_count(rnp_op_verify_signature_t sig,
                                                                size_t *count);

/**
 * @brief Get a per-signature security finding by index.
 *
 * Parameters and ownership match rnp_op_verify_get_finding_at().
 *
 * @param sig signature result, cannot be NULL.
 * @param idx finding index (0-based).
 * @return RNP_SUCCESS or RNP_ERROR_BAD_PARAMETERS for an out-of-range index.
 */
RNP_API rnp_result_t rnp_op_verify_signature_get_finding_at(rnp_op_verify_signature_t sig,
                                                            size_t                    idx,
                                                            char **                   type,
                                                            char **algorithm,
                                                            char **operation,
                                                            char **verdict,
                                                            char **rule,
                                                            char **origin,
                                                            char **source);

/**
 * @brief Query whether the library was built with FIPS-compliant defaults.
 *
 * FIPS mode is a compile-time choice (cmake -DENABLE_FIPS_MODE=On) that
 * tightens the default security profile: non-FIPS-approved algorithms are
 * marked as Disabled in the default SecurityProfile, and only the OpenSSL
 * backend is allowed. This function returns whether that build switch was
 * set; it does not reflect any runtime modifications to the security profile,
 * nor whether the OpenSSL FIPS provider is available or active in this
 * process. Use rnp_get_fips_provider_status() for the runtime provider
 * boundary.
 *
 * See docs/security.adoc for the certification boundary and limitations.
 * rnp is a consumer of OpenSSL's FIPS provider module, not a validated
 * module itself.
 *
 * @param ffi initialized FFI structure, cannot be NULL.
 * @param enabled on success, set to 1 if the library was built with
 *                ENABLE_FIPS_MODE=On, 0 otherwise.
 * @return RNP_SUCCESS on success.
 */
RNP_API rnp_result_t rnp_is_fips_mode_enabled(rnp_ffi_t ffi, size_t *enabled);

/**
 * @brief Query the runtime FIPS provider status of the crypto backend.
 *
 * rnp does not load or activate the OpenSSL FIPS provider itself; the
 * operator installs, configures and validates it (for example through
 * openssl.cnf and its default properties). This function reports the runtime
 * provider boundary separately from the compile-time ENABLE_FIPS_MODE build
 * switch reported by rnp_is_fips_mode_enabled():
 *
 *  - provider_available is 1 when the OpenSSL 3.x "fips" provider module can
 *    be loaded by this process (OSSL_PROVIDER_available), 0 otherwise and
 *    always 0 for Botan, LibreSSL and OpenSSL 1.1.x builds. Probing may load
 *    the provider module if it has not been loaded yet.
 *  - provider_active is 1 when the OpenSSL default library context enforces
 *    FIPS properties (fips=yes, EVP_default_properties_is_fips_enabled), so
 *    cryptographic operations resolve through the FIPS provider; 0 otherwise
 *    and always 0 for backends without the OpenSSL 3 provider model.
 *
 * The compile-time switch only tightens the rnp security profile; it is not a
 * validation and does not by itself activate the provider. The same status is
 * reported by `rnp --capabilities` (the `fipsProvider.available` and
 * `fipsProvider.active` fields).
 *
 * @param provider_available on success, set to 1 if the FIPS provider module
 *                           is available, 0 otherwise; cannot be NULL.
 * @param provider_active on success, set to 1 if the FIPS provider is active
 *                        in the default library context, 0 otherwise; cannot
 *                        be NULL.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if an output pointer
 *         is NULL.
 */
RNP_API rnp_result_t rnp_get_fips_provider_status(size_t *provider_available,
                                                  size_t *provider_active);

/**
 * @brief Request a password via the configured FFI password provider
 *
 * Invokes the callback registered with rnp_ffi_set_pass_provider() explicitly. The
 * library itself uses the password provider only for existing credentials; applications
 * may call this function to prompt the user for a new password and then pass the result
 * explicitly to a creation or protection API such as rnp_key_protect(),
 * rnp_op_encrypt_add_password() or rnp_op_generate_set_protection_password().
 *
 * @param ffi initialized FFI structure
 * @param key key handle for which password is requested. May be NULL.
 * @param context string describing the purpose of password request. It is passed to the
 *                callback unchanged; see rnp_password_cb for the library-defined context
 *                strings.
 * @param password password will be put here on success. Must be destroyed via
 *                 rnp_buffer_destroy(), also it is good idea to securely clear it via
 *                 rnp_buffer_clear().
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi or password is NULL or no
 *         password provider is configured, or another error value if the callback did not
 *         provide a password.
 */
RNP_API rnp_result_t rnp_request_password(rnp_ffi_t        ffi,
                                          rnp_key_handle_t key,
                                          const char *     context,
                                          char **          password);

/**
 * @brief Set timestamp, used in all operations instead of system's time. These operations
 *        include key/signature generation (this timestamp will be used as signature/key
 *        creation date), verification of the keys and signatures (this timestamp will be used
 *        as 'current' time).
 *        Please note, that exactly this timestamp will be used during the whole ffi lifetime.
 *
 * @param ffi initialized FFI structure
 * @param time non-zero timestamp to be used. Zero value restores original behaviour and uses
 *             system's time.
 * @return RNP_SUCCESS or other value on error.
 */
RNP_API rnp_result_t rnp_set_timestamp(rnp_ffi_t ffi, uint64_t time);

/** load keys
 *
 * Note that for G10, the input must be a directory (which must already exist).
 * Note that unlike rnp_ffi_create(), this function addresses a single key store, so
 * the combined RNP_KEYSTORE_GPG21 format is not accepted here: the format of the data
 * being loaded must be named instead.
 *
 * When input was created with rnp_input_from_path() and names a regular file in GPG or
 * KBX format, a parsed-keyring cache is kept next to it as <keyring>.cache. The cache
 * holds the parsed public key packets, user IDs and signature packets together with a
 * fingerprint index, and the validation results of key signatures whose signer key is
 * part of the keyring. It is keyed by the SHA-256 hash of the keyring file and by the
 * librnp version, build features and crypto backend; validation results are
 * additionally keyed by a digest of the active security profile (rules, default
 * verdict and evaluation-time mode) and are restored only while the current FFI
 * timestamp (or system time) lies within a validity horizon derived from every
 * signature and key expiration and every policy rule time window. A changed keyring
 * (including added or removed revocations, certifications or signer keys), changed
 * rules or profile, time moved outside the horizon, or a corrupt, truncated or
 * structurally invalid cache causes cached validation results to be discarded and
 * recomputed by the normal validation code. Validation results that depend on a signer
 * key outside the keyring are never cached, and key trust and validity projections are
 * recomputed from the restored signature results rather than persisted. Secret key
 * material is never written to the cache. Keyring parsing results are discarded in
 * favour of a full parse when the keyring hash or librnp build differs or the cache is
 * corrupt. The cache is written atomically with the permissions of the keyring file.
 * Set the environment variable RNP_NO_KEYRING_CACHE to a non-empty value other than "0"
 * (or pass RNP_LOAD_SAVE_NO_CACHE) to disable both the parsed-keyring and validation
 * cache, and pass RNP_LOAD_SAVE_REBUILD_CACHE to reparse the keyring and rewrite the
 * cache.
 *
 * @param ffi
 * @param format the key format of the data (GPG, KBX, G10). Must not be NULL.
 *              RNP_KEYSTORE_GPG21 is not accepted here, see the note above.
 * @param input source to read from.
 * @param flags the flags. See RNP_LOAD_SAVE_*. If RNP_LOAD_SAVE_PERMISSIVE is specified,
 *              then keys/signatures which fail to parse are skipped instead of failing the
 *              whole load. See RNP_LOAD_SAVE_NO_CACHE and RNP_LOAD_SAVE_REBUILD_CACHE for
 *              the keyring cache.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi, format or input is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if the flags or the key store format are invalid,
 *         RNP_ERROR_NOT_SUPPORTED if the build has no support for the key store format,
 *         RNP_ERROR_BAD_FORMAT if the key data could not be loaded and parsed, or
 *         RNP_ERROR_NOT_IMPLEMENTED if a loaded key (public or secret) needs an
 *         unsupported key format conversion.
 */
RNP_API rnp_result_t rnp_load_keys(rnp_ffi_t   ffi,
                                   const char *format,
                                   rnp_input_t input,
                                   uint32_t    flags);

/** unload public and/or secret keys
 *  Note: After unloading all key handles will become invalid and must be destroyed.
 * @param ffi
 * @param flags choose which keys should be unloaded (pubic, secret or both).
 *              See RNP_KEY_UNLOAD_PUBLIC/RNP_KEY_UNLOAD_SECRET.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if flags contain unknown values.
 */
RNP_API rnp_result_t rnp_unload_keys(rnp_ffi_t ffi, uint32_t flags);

/** import keys to the keyring and receive JSON list of the new/updated keys.
 *  Note: this will work only with keys in OpenPGP format, use rnp_load_keys for other formats.
 * @param ffi
 * @param input source to read from. Cannot be NULL.
 * @param flags see RNP_LOAD_SAVE_* constants. If RNP_LOAD_SAVE_PERMISSIVE is specified
 *              then import process will skip unrecognized or bad keys/signatures instead of
 *              failing the whole operation.
 *              If flag RNP_LOAD_SAVE_SINGLE is set, then only first key will be loaded (subkey
 *              or primary key with its subkeys). In case RNP_LOAD_SAVE_PERMISSIVE and
 *              erroneous first key on the stream RNP_SUCCESS will be returned, but results
 *              will include an empty array. Also RNP_ERROR_EOF will be returned if the last
 *              key was read.
 *              RNP_LOAD_SAVE_BASE64 should set to allow import of base64-encoded keys (i.e.
 *              autocrypt ones). By default only binary and OpenPGP-armored keys are allowed.
 * @param results if not NULL then after the successful execution will contain JSON with
 *              information about new and updated keys. You must free it using the
 *              rnp_buffer_destroy() function.
 *              JSON output is an object containing array of objects named "keys".
 *              Each array item is an object representing an imported key.
 *              It contains the following members:\n
 * JSON member  | Description
 * -------------|------------
 * "public"     | string, status of a public key, one of "new", "updated", "unchanged", "none"
 * "secret"     | string, status of a secret key, same possible values as for public
 * "fingerprint"| string, hexadecimal fingerprint of the key
 *              The result also contains an "errors" array (empty when there were no
 *              errors). It describes keys or key components which failed to parse or were
 *              skipped, for example with RNP_LOAD_SAVE_PERMISSIVE. Each object contains:

 * JSON member  | Description
 * -------------|------------
 * "offset"     | unsigned integer, byte offset in the decoded input of the errored packet
 * "tag"        | integer, OpenPGP packet tag of the errored key or component
 * "type"       | string, packet type name
 * "error"      | string, error description
 * "fingerprint"| string, fingerprint of the owning primary key when known (optional)
 *              Example of JSON output:\n
 *
 *                  {
 *                      "keys":[
 *                       {
 *                          "public":"unchanged",
 *                          "secret":"new",
 *                          "fingerprint":"090bd712a1166be572252c3c9747d2a6b3a63124"
 *                       }
 *                      ],
 *                      "errors":[]
 *                  }
 *
 * @return RNP_SUCCESS on success
 *         RNP_ERROR_EOF if last key was read (if RNP_LOAD_SAVE_SINGLE was used)
 *         RNP_ERROR_NULL_POINTER if ffi or input is NULL
 *         RNP_ERROR_BAD_PARAMETERS if the flags are invalid or a key could not be imported
 *         RNP_ERROR_BAD_FORMAT if the key data is malformed (unless
 *         RNP_LOAD_SAVE_PERMISSIVE is specified)
 *         RNP_ERROR_BAD_STATE if no key packet was processed (e.g. the input contains
 *         only ignorable packets or ends, having no key packet, at a key boundary)
 *         RNP_ERROR_READ if the input could not be read
 */
RNP_API rnp_result_t rnp_import_keys(rnp_ffi_t   ffi,
                                     rnp_input_t input,
                                     uint32_t    flags,
                                     char **     results);

/** import standalone signatures to the keyring and receive JSON list of the updated
 * signatures.
 *
 *  @param ffi
 *  @param input source to read from. Cannot be NULL.
 *  @param flags additional import flags, currently must be 0.
 *  @param results if not NULL then after the successful execution will contain JSON with
 *                 information about the updated signatures. You must free it using the
 *                 rnp_buffer_destroy() function.
 *                 JSON output is an object containing array of objects named "sigs".
 *                 Each array item is an object representing imported signature.
 *                 It contains the following members:\n
 * JSON member         | Description
 * --------------------|------------
 * "public"            |string, signature import status in a public keyring
 * "secret"            |string, signature import status in a secret keyring
 * "signer fingerprint"|string, optional, fingerprint of a signing key
 *                 "public" and "secret" status strings can have any of these string values:
 *                 "new", "unchanged", "unknown key", "none".
 *                 The "signer fingerprint" member could be missing
 *                 if the signer key is not available.\n
 *                 Example JSON output:\n
 *
 *                     {
 *                       "sigs":[
 *                         {
 *                           "public":"new",
 *                           "secret":"unknown key",
 *                           "signer fingerprint":"73edcc9119afc8e2dbbdcde50451409669ffde3c"
 *                         },
 *                         {
 *                           "public":"none",
 *                           "secret":"none",
 *                         }
 *                       ]
 *                     }
 *
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi or input is NULL,
 *          RNP_ERROR_BAD_PARAMETERS if flags is non-zero, RNP_ERROR_BAD_FORMAT if the
 *          signature data is malformed, or RNP_ERROR_READ if the input could not be read.
 */
RNP_API rnp_result_t rnp_import_signatures(rnp_ffi_t   ffi,
                                           rnp_input_t input,
                                           uint32_t    flags,
                                           char **     results);

/** save keys
 *
 * Note that for G10, the output must be a directory (which must already exist).
 * Note that unlike rnp_ffi_create(), this function addresses a single key store, so
 * the combined RNP_KEYSTORE_GPG21 format is not accepted here: the format of the key
 * store being written must be named instead.
 *
 * @param ffi
 * @param format the key format of the data (GPG, KBX, G10). Must not be NULL.
 *              RNP_KEYSTORE_GPG21 is not accepted here, see the note above.
 * @param output the output destination to write to.
 * @param flags the flags. See RNP_LOAD_SAVE_*.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi, format or output is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if the flags or the key store format are invalid,
 *         RNP_ERROR_NOT_SUPPORTED if the build has no support for the key store format,
 *         RNP_ERROR_NOT_IMPLEMENTED if the keys cannot be written in the named format,
 *         or RNP_ERROR_WRITE if the output could not be written.
 */
RNP_API rnp_result_t rnp_save_keys(rnp_ffi_t    ffi,
                                   const char * format,
                                   rnp_output_t output,
                                   uint32_t     flags);

RNP_API rnp_result_t rnp_get_public_key_count(rnp_ffi_t ffi, size_t *count);
RNP_API rnp_result_t rnp_get_secret_key_count(rnp_ffi_t ffi, size_t *count);

/** Search for the key
 *  Note: only valid userids are checked while searching by userid.
 *
 *  @param ffi
 *  @param identifier_type string with type of the identifier: userid, keyid, fingerprint, grip
 *  @param identifier for userid is the userid string, for other search types - hex string
 *         representation of the value
 *  @param key if key was found then the resulting key handle will be stored here, otherwise it
 *         will contain NULL value. You must free handle after use with rnp_key_handle_destroy.
 *  @return RNP_SUCCESS on success (including case where key is not found), or any other value
 * on error
 */
RNP_API rnp_result_t rnp_locate_key(rnp_ffi_t         ffi,
                                    const char *      identifier_type,
                                    const char *      identifier,
                                    rnp_key_handle_t *key);

RNP_API rnp_result_t rnp_key_handle_destroy(rnp_key_handle_t key);

/** generate a key or pair of keys using a JSON description
 *
 *  Notes:
 *  - When generating a subkey, the password provider may be required to unlock the
 *    existing primary key. The password provider is never used for the protection password
 *    of the generated key(s): a "protection" object must include an explicit "password".
 *
 *  @param ffi
 *  @param json the json data that describes the key generation.
 *         Must not be NULL.
 *         JSON input must be an object containing one or two members:\n
 *
 *         JSON member | Description
 *         ------------|------------
 *         "primary"   | JSON object describing parameters of primary key generation.
 *         "sub"       | optional member, JSON object describing subkey generation parameters.
 *         Both "primary" and "sub" objects can contain the following members,
 *         if not specified otherwise:\n
 *         JSON member  | Description
 *         -------------|------------
 *         "type"       | string, key algorithm, see rnp_op_generate_create()
 *         "length"     | integer, key size in bits, see rnp_op_generate_set_bits()
 *         "curve"      | string, curve name, see rnp_op_generate_set_curve()
 *         "expiration" | integer, see rnp_op_generate_set_expiration()
 *         "usage"      | string or array of strings, see rnp_op_generate_add_usage()
 *         "hash"       | string, hash algorithm, see rnp_op_generate_set_hash()
 *         "userid"     | string, primary key only, user ID, see rnp_op_generate_set_userid()
 *         "preferences"| object, primary key only, user preferences, see description below
 *         "protection" | object, secret key protection settings, see description below
 *         A persistent symmetric key ("type": "Persistent Symmetric") is a
 *         standalone primary packet: it accepts only "type", "length" and
 *         "protection", cannot have a "sub" member and generates no public key.
 *         The "preferences" member object can contain the following members:\n
 *         JSON member  | Description
 *         -------------|------------
 *         "hashes"     | array of strings, see rnp_op_generate_add_pref_hash()
 *         "ciphers"    | array of strings, see rnp_op_generate_add_pref_cipher()
 *         "compression"| array of strings, see rnp_op_generate_add_pref_compression()
 *         "key server" | string, see rnp_op_generate_set_pref_keyserver()
 *         The "protection" member object describes the secret key protection settings
 *         and it can contain the following members (if the object is present, "password"
 *         is required):\n
 *         JSON member | Description
 *         ------------|------------
 *         "password"  | string, the new protection password for the generated key. Required
 *                       when "protection" is present; the password provider is not used.
 *         "cipher"    | string, protection cipher, see rnp_op_generate_set_protection_cipher()
 *         "hash"      | string, protection hash, see rnp_op_generate_set_protection_hash()
 *         "mode"      | string, protection mode, see rnp_op_generate_set_protection_mode()
 *         "iterations"| integer, see rnp_op_generate_set_protection_iterations()
 *         "argon2_t"  | integer, Argon2 time parameter, used for v6 keys. 0 = default.
 *         "argon2_p"  | integer, Argon2 parallelism, used for v6 keys. 0 = default.
 *         "argon2_m_kib"| integer, Argon2 memory in KiB, used for v6 keys. 0 = default.
 *         Example JSON input:\n
 *
 *             {
 *               "primary": {
 *                   "type": "ECDSA",
 *                   "curve": "NIST P-256",
 *                   "userid": "test0",
 *                   "usage": "sign",
 *                   "expiration": 0,
 *                   "hash": "SHA256",
 *                   "preferences" : {
 *                     "hashes": ["SHA512", "SHA256"],
 *                     "ciphers": ["AES256", "AES128"],
 *                     "compression": ["Zlib"],
 *                     "key server": "hkp://pgp.mit.edu"
 *                   },
 *                   "protection" : {
 *                       "password": "password",
 *                       "cipher": "AES256",
 *                       "hash": "SHA256",
 *                       "mode":  "CBC",
 *                       "iterations": 65536
 *                   }
 *                },
 *                "sub": {
 *                   "type": "RSA",
 *                   "length": 1024
 *                }
 *             }
 *
 *  @param results pointer that will be set to the JSON results.
 *         Must not be NULL. The caller should free this with rnp_buffer_destroy.
 *         Serialized JSON output will contain a JSON object with a mandatory
 *         "primary" member object for the generated primary key and an optional "sub"
 *         member object if the subkey generation was requested. Both of them contain
 *         a single string member "grip" that holds
 *         hexadecimal key grip of a generated key.\n
 *         Example JSON output:\n
 *
 *             {
 *               "primary":{
 *                 "grip":"9F593A6333467A534BE8520CAE2600206BFE3681"
 *               },
 *               "sub":{
 *                 "grip":"ED822D77DDF199707B13D0E1BCA00868314FE47D"
 *               }
 *             }
 *
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi, json or results is NULL,
 *          RNP_ERROR_BAD_FORMAT if json is not valid JSON, RNP_ERROR_BAD_PARAMETERS if the
 *          JSON parameters are invalid (including a "protection" object without a
 *          "password" member) or the key protection failed, RNP_ERROR_KEY_NOT_FOUND
 *          if the parent primary key for a subkey-only generation was not found, or
 *          RNP_ERROR_GENERIC if the key generation itself failed.
 */
RNP_API rnp_result_t rnp_generate_key_json(rnp_ffi_t ffi, const char *json, char **results);

/* Key operations */

/** Shortcut function for rsa key-subkey pair generation. See rnp_generate_key_ex() for the
 *  detailed parameters description.
 */
RNP_API rnp_result_t rnp_generate_key_rsa(rnp_ffi_t         ffi,
                                          uint32_t          bits,
                                          uint32_t          subbits,
                                          const char *      userid,
                                          const char *      password,
                                          rnp_key_handle_t *key);

/** Shortcut function for DSA/ElGamal key-subkey pair generation. See rnp_generate_key_ex() for
 *  the detailed parameters description.
 */
RNP_API rnp_result_t rnp_generate_key_dsa_eg(rnp_ffi_t         ffi,
                                             uint32_t          bits,
                                             uint32_t          subbits,
                                             const char *      userid,
                                             const char *      password,
                                             rnp_key_handle_t *key);

/** Shortcut function for ECDSA/ECDH key-subkey pair generation. See rnp_generate_key_ex() for
 *  the detailed parameters description.
 */
RNP_API rnp_result_t rnp_generate_key_ec(rnp_ffi_t         ffi,
                                         const char *      curve,
                                         const char *      userid,
                                         const char *      password,
                                         rnp_key_handle_t *key);

/** Shortcut function for EdDSA/x25519 key-subkey pair generation. See rnp_generate_key_ex()
 *  for the detailed parameters description.
 */
RNP_API rnp_result_t rnp_generate_key_25519(rnp_ffi_t         ffi,
                                            const char *      userid,
                                            const char *      password,
                                            rnp_key_handle_t *key);

/** Shortcut function for SM2/SM2 key-subkey pair generation. See rnp_generate_key_ex() for
 *  for the detailed parameters description.
 */
RNP_API rnp_result_t rnp_generate_key_sm2(rnp_ffi_t         ffi,
                                          const char *      userid,
                                          const char *      password,
                                          rnp_key_handle_t *key);

/**
 * @brief Shortcut for quick key generation. It is used in other shortcut functions for
 *        key generation (rnp_generate_key_*).
 *
 * @param ffi
 * @param key_alg string with primary key algorithm. Cannot be NULL.
 * @param sub_alg string with subkey algorithm. If NULL then subkey will not be generated.
 * @param key_bits size of key in bits. If zero then default value will be used.
 *             Must be zero for EC-based primary key algorithm (use curve instead).
 * @param sub_bits size of subkey in bits. If zero then default value will be used.
 *              Must be zero for EC-based subkey algorithm (use scurve instead).
 * @param key_curve Curve name. Must be non-NULL only with EC-based primary key algorithm,
 *              otherwise error will be returned.
 * @param sub_curve Subkey curve name. Must be non-NULL only with EC-based subkey algorithm,
 *               otherwise error will be returned.
 * @param userid String with userid. Cannot be NULL.
 * @param password String with password which would be used to protect the key and subkey.
 *                 If NULL then key will be stored in cleartext (unencrypted). The password
 *                 provider is not consulted for this new password.
 * @param key if non-NULL, then handle of the primary key will be stored here on success.
 *            Caller must destroy it with rnp_key_handle_destroy() call.
 * @return RNP_SUCCESS, RNP_ERROR_DEPRECATED_ALGORITHM if the algorithm is
 *         rejected by the active security profile, or another error code.
 */
RNP_API rnp_result_t rnp_generate_key_ex(rnp_ffi_t         ffi,
                                         const char *      key_alg,
                                         const char *      sub_alg,
                                         uint32_t          key_bits,
                                         uint32_t          sub_bits,
                                         const char *      key_curve,
                                         const char *      sub_curve,
                                         const char *      userid,
                                         const char *      password,
                                         rnp_key_handle_t *key);

/** Create key generation context for the primary key.
 *  To generate a subkey use function rnp_op_generate_subkey_create() instead.
 *  Note: to generate a protected key use rnp_op_generate_set_protection_password()
 *        with the new password explicitly. The password provider is not used to obtain a
 *        new protection password.
 *  Note: the 'Persistent Symmetric' algorithm (RNP_ALGNAME_PERSISTENT_SYMMETRIC),
 *        when supported by the build, generates a standalone v6 persistent
 *        symmetric key stored only in the secret keyring (no public key, userid
 *        or subkey is produced); rnp_op_generate_set_bits() selects
 *        AES-128/192/256 (default 256). Other primary-key generation parameters
 *        (userid, usage, expiration, hash, curve and preferences) do not apply
 *        to persistent symmetric keys and are rejected with
 *        RNP_ERROR_BAD_PARAMETERS.
 *
 * @param op pointer to opaque key generation context.
 * @param ffi
 * @param alg key algorithm as string. Must be able to sign. Currently the following algorithms
 *            are supported (case-insensitive) : 'rsa', 'dsa', 'ecdsa', 'eddsa', 'sm2'.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_create(rnp_op_generate_t *op,
                                            rnp_ffi_t          ffi,
                                            const char *       alg);

/** Create key generation context for the subkey.
 *  Note: you need to have primary key before calling this function. It can be loaded from
 * keyring or generated via the function rnp_op_generate_create(). Also pass provider is needed
 * if primary key is encrypted (protected and locked).
 *
 * @param op pointer to opaque key generation context.
 * @param ffi
 * @param primary primary key handle, must have secret part.
 * @param alg key algorithm as string. Currently the following algorithms are supported
 *            (case-insensitive) : 'rsa', 'dsa', 'elgamal', 'ecdsa', 'eddsa', 'ecdh', 'sm2'.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_subkey_create(rnp_op_generate_t *op,
                                                   rnp_ffi_t          ffi,
                                                   rnp_key_handle_t   primary,
                                                   const char *       alg);

/** Set bits of the generated key or subkey.
 *  Note: this is applicable only to rsa, dsa and el-gamal keys, and to
 *        persistent symmetric keys (128, 192 or 256 to select AES-128/192/256).
 *
 * @param op pointer to opaque key generation context.
 * @param bits number of bits
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_bits(rnp_op_generate_t op, uint32_t bits);

/** Set hash algorithm used in self signature or subkey binding signature.
 *
 * @param op pointer to opaque key generation context.
 * @param hash string with hash algorithm name. Following hash algorithms are supported:
 *             "MD5", "SHA1", "RIPEMD160", "SHA256", "SHA384", "SHA512", "SHA224", "SM3"
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_hash(rnp_op_generate_t op, const char *hash);

/** Set size of q parameter for DSA key.
 *  Note: appropriate default value will be set, depending on key bits. However you may
 *        override it if needed.
 * @param op pointer to opaque key generation context.
 * @param qbits number of bits
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_dsa_qbits(rnp_op_generate_t op, uint32_t qbits);

/** Set the curve used for ECC key
 *  Note: this is only applicable for ECDSA, ECDH and SM2 keys.
 * @param op pointer to opaque key generation context.
 * @param curve string with curve name. Following curve names may be used:
 *              "NIST P-256", "NIST P-384", "NIST P-521", "Curve25519" (ECDH only),
 *              "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1", "secp256k1",
 *              "SM2 P-256" (SM2 only)
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_curve(rnp_op_generate_t op, const char *curve);

/** Set password, used to encrypt secret key data. If this method is not called then
 *  key will be generated without protection (unencrypted).
 *
 *  This is the new protection password for the key or subkey being generated. It is used
 *  exactly as supplied; the password provider is never consulted for it.
 *
 * @param op pointer to opaque key generation context.
 * @param password string with password. Cannot be NULL (RNP_ERROR_NULL_POINTER is
 *                 returned). Will be copied internally so may be safely freed after the
 *                 call.
 * @return RNP_SUCCESS, RNP_ERROR_NULL_POINTER if op or password is NULL, or another error
 *         code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_protection_password(rnp_op_generate_t op,
                                                             const char *      password);

#ifndef RNP_NO_DEPRECATED
/**
 * @brief Deprecated: request a new protection password from the FFI password provider.
 *
 *        The password provider is used only for existing credentials, so a new protection
 *        password for a generated key can no longer be obtained from it. Use
 *        rnp_op_generate_set_protection_password() with an explicit password instead.
 *
 *        Calling this with request == true returns RNP_ERROR_NOT_SUPPORTED, and any
 *        subsequent rnp_op_generate_execute() fails with RNP_ERROR_NOT_SUPPORTED instead
 *        of silently generating an unprotected key, unless an explicit password is set
 *        with rnp_op_generate_set_protection_password() (which takes precedence).
 *        Calling this with request == false succeeds and clears any previous request.
 *
 * @param op pointer to opaque key generation context.
 * @param request true to request password provider use (unsupported), false to clear.
 * @return RNP_SUCCESS for request == false, RNP_ERROR_NULL_POINTER if op is NULL, or
 *         RNP_ERROR_NOT_SUPPORTED for request == true.
 */
RNP_API RNP_DEPRECATED rnp_result_t rnp_op_generate_set_request_password(rnp_op_generate_t op,
                                                                         bool request);
#endif

/** Set cipher used to encrypt secret key data. If not called then default one will be used.
 *
 * @param op pointer to opaque key generation context.
 * @param cipher string with cipher name. Following ciphers are supported:
 *               "Idea", "Tripledes", "Cast5", "Blowfish", "AES128", "AES192", "AES256",
 *               "Twofish", "Camellia128", "Camellia192", "Camellia256", "SM4".
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_protection_cipher(rnp_op_generate_t op,
                                                           const char *      cipher);

/** Set hash algorithm, used to derive key from password for secret key data encryption.
 *  If not called then default one will be used.
 *
 * @param op pointer to opaque key generation context.
 * @param hash string with hash algorithm, see rnp_op_generate_set_hash() for the whole list.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_protection_hash(rnp_op_generate_t op,
                                                         const char *      hash);

/** Set encryption mode, used for secret key data encryption.
 *  Note: currently this makes sense only for G10 key format
 *
 * @param op pointer to opaque key generation context.
 * @param mode string with mode name: "CFB", "CBC", "OCB"
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_protection_mode(rnp_op_generate_t op,
                                                         const char *      mode);

/** Set number of iterations used to derive key from password for secret key encryption.
 *  If not called then default one will be used.
 *
 * @param op pointer to opaque key generation context.
 * @param iterations number of iterations
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_protection_iterations(rnp_op_generate_t op,
                                                               uint32_t          iterations);

/** Add key usage flag to the key or subkey.
 *  Note: use it only if you need to override defaults, which depend on primary key or subkey,
 *        and public key algorithm.
 *
 * @param op pointer to opaque key generation context.
 * @param usage string, representing key usage. Following values are supported: "sign",
 *              "certify", "encrypt", "authenticate".
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_add_usage(rnp_op_generate_t op, const char *usage);

/** Reset key usage flags, so default ones will be used during key/subkey generation
 *
 * @param op pointer to opaque key generation context.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_clear_usage(rnp_op_generate_t op);

/** Set the userid which will represent the generate key.
 *  Note: Makes sense only for primary key generation.
 *
 * @param op pointer to opaque key generation context.
 * @param userid NULL-terminated string with userid.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_userid(rnp_op_generate_t op, const char *userid);

/** Set the key or subkey expiration time.
 *
 * @param op pointer to opaque key generation context.
 * @param expiration expiration time in seconds. 0 value means that key doesn't expire.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_expiration(rnp_op_generate_t op, uint32_t expiration);

/** Add preferred hash to user preferences.
 *  Note: the first added hash algorithm has the highest priority, then the second and so on.
 *        Applicable only for the primary key generation.
 *
 * @param op pointer to opaque key generation context.
 * @param hash string, representing the hash algorithm. See the rnp_op_generate_set_hash()
 *             function description for the list of possible values.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_add_pref_hash(rnp_op_generate_t op, const char *hash);

/** Clear the preferred hash algorithms list, so default ones will be used.
 *
 * @param op pointer to opaque key generation context.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_clear_pref_hashes(rnp_op_generate_t op);

/** Add preferred compression algorithm to user preferences.
 *  Note: the first added algorithm has the highest priority, then the second and so on.
 *        Applicable only for the primary key generation.
 *
 * @param op pointer to opaque key generation context.
 * @param compression string, representing the compression algorithm. Possible values are:
 *                    "zip", "zlib", "bzip2"
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_add_pref_compression(rnp_op_generate_t op,
                                                          const char *      compression);

/** Clear the preferred compression algorithms list, so default ones will be used.
 *
 * @param op pointer to opaque key generation context.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_clear_pref_compression(rnp_op_generate_t op);

/** Add preferred encryption algorithm to user preferences.
 *  Note: the first added algorithm has the highest priority, then the second and so on.
 *        Applicable only for the primary key generation.
 *
 * @param op pointer to opaque key generation context.
 * @param cipher string, representing the encryption algorithm.
 *               See the rnp_op_generate_set_protection_cipher() function description for
 *               the list of possible values.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_add_pref_cipher(rnp_op_generate_t op, const char *cipher);

/** Clear the preferred encryption algorithms list, so default ones will be used.
 *
 * @param op pointer to opaque key generation context.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_clear_pref_ciphers(rnp_op_generate_t op);

/** Set the preferred key server. Applicable only for the primary key.
 *
 * @param op pointer to opaque key generation context.
 * @param keyserver NULL-terminated string with key server's URL, or NULL to delete it from
 *                  user preferences.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_pref_keyserver(rnp_op_generate_t op,
                                                        const char *      keyserver);

/** Select a named key generation profile for the key or subkey operation.
 *
 *  The built-in key generation profiles select the algorithm and certificate
 *  version of generated keys:
 *
 *  - "rfc4880" (aliases "default", "compatibility"): RSA 4096, version 4;
 *  - "rfc9580" (alias "performance"): ED448 primary and X448 subkey,
 *    version 6;
 *  - "rfc9980" (alias "security"): ML-DSA-65+Ed25519 primary and
 *    ML-KEM-768+X25519 subkey, version 6 (the RFC 9980 post-quantum
 *    profile);
 *  - "draft-dkg-openpgp-compat-2026-02": version 4 NIST P-384 ECDSA
 *    primary and NIST P-384 ECDH encryption subkey, SHA-384 self-signatures,
 *    AES-256 and AES-256+OCB preferences, SEIPDv1/v2 features, and an
 *    expiration of two years or the end of 2029, whichever is earlier. The
 *    rnpsop generate-key profile also adds an ML-KEM-768+X25519 encryption
 *    subkey.
 *
 *  For a primary key operation the profile selects the profile's primary
 *  algorithm; for a subkey operation it selects the profile's subkey
 *  algorithm, and the operation keeps the version of its primary key. A
 *  version 6 profile cannot be selected for a subkey of a version 4
 *  certificate. The profile also applies its curve, hash, preferences, key
 *  features and expiration limit where the profile defines them. When the
 *  operation still has the default key usage flags of its previous algorithm
 *  they are updated to the new algorithm's defaults; explicitly configured
 *  usages and other parameters are kept.
 *
 *  @param op pointer to opaque key generation context.
 *  @param profile profile name or alias.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if op or profile is
 *          NULL, RNP_ERROR_BAD_PARAMETERS if the profile is unknown, is not a
 *          key generation profile, or cannot be used for the operation, or
 *          RNP_ERROR_NOT_SUPPORTED if a profile algorithm is not available in
 *          this build.
 */
RNP_API rnp_result_t rnp_op_generate_set_profile(rnp_op_generate_t op, const char *profile);

#if defined(RNP_CRYPTO_REFRESH)
/** Set the generated key version to v6.
 *
 * @param op pointer to opaque key generation context.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_set_v6_key(rnp_op_generate_t op);
#endif

/** Execute the prepared key or subkey generation operation.
 *  If protection was requested with rnp_op_generate_set_protection_password(), the key is
 *  protected with that explicit password. The password provider is used only to unlock an
 *  existing protected primary key when generating a subkey.
 *
 * @param op pointer to opaque key generation context.
 * @return RNP_SUCCESS, RNP_ERROR_NOT_SUPPORTED if the deprecated
 *         rnp_op_generate_set_request_password() with request == true was used and no
 *         explicit protection password was set, or another error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_execute(rnp_op_generate_t op);

/** Get the generated key's handle. Should be called only after successful execution of
 *  rnp_op_generate_execute().
 *
 * @param op pointer to opaque key generation context.
 * @param handle pointer to key handle will be stored here.
 *            You must free handle after use with rnp_key_handle_destroy.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_get_key(rnp_op_generate_t op, rnp_key_handle_t *handle);

/** Free resources associated with key generation operation.
 *
 *  @param op opaque key generation context. Must be successfully initialized with one of the
 *         rnp_op_generate_*_create functions.
 *  @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_generate_destroy(rnp_op_generate_t op);

/** export a key
 *
 *  @param key the key to export
 *  @param output the stream to write to
 *  @param flags see RNP_KEY_EXPORT_*.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or output is NULL,
 *          RNP_ERROR_BAD_PARAMETERS if the flags are invalid (both public and secret
 *          requested, neither of the two, unknown flags, subkeys requested for a
 *          non-primary key, or RNP_KEY_EXPORT_PUBLIC_PRIMARY requested without
 *          RNP_KEY_EXPORT_SECRET), RNP_ERROR_NO_SUITABLE_KEY if the requested public or secret
 *          key is not available, RNP_ERROR_NOT_IMPLEMENTED if the key is not in an
 *          OpenPGP-compatible format, or RNP_ERROR_WRITE if the output could not be written.
 **/
RNP_API rnp_result_t rnp_key_export(rnp_key_handle_t key, rnp_output_t output, uint32_t flags);

/**
 * @brief Export minimal key for autocrypt feature (just 5 packets: key, uid, signature,
 *        encryption subkey, signature)
 *
 * @param key primary key handle, cannot be NULL.
 * @param subkey subkey to export. May be NULL to pick the first suitable.
 * @param uid userid to export. May be NULL if key has only one uid.
 * @param output the stream to write to
 * @param flags additional flags. Currently only RNP_KEY_EXPORT_BASE64 is supported. Enabling
 *              it would export key base64-encoded instead of binary.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or output is NULL,
 *         RNP_ERROR_KEY_NOT_FOUND if no usable encryption subkey is available, or
 *         RNP_ERROR_BAD_PARAMETERS if the flags are unknown, the primary key cannot be used
 *         to sign, the uid was not found or is ambiguous, or the key could not be written.
 */
RNP_API rnp_result_t rnp_key_export_autocrypt(rnp_key_handle_t key,
                                              rnp_key_handle_t subkey,
                                              const char *     uid,
                                              rnp_output_t     output,
                                              uint32_t         flags);

/**
 * @brief Generate and export primary key revocation signature.
 *        Note: to revoke a key you'll need to import this signature into the keystore or use
 *        rnp_key_revoke() function.
 * @param key primary key to be revoked. Must have secret key, otherwise keyrings will be
 *            searched for the authorized to issue revocation signature secret key. If secret
 *            key is locked then password will be asked via password provider.
 * @param output signature contents will be saved here.
 * @param flags must be RNP_KEY_EXPORT_ARMORED or 0.
 * @param hash hash algorithm used to calculate signature. Pass NULL for default algorithm
 *             selection.
 * @param code reason for revocation code. Possible values: 'no', 'superseded', 'compromised',
 *             'retired'. May be NULL - then 'no' value will be used.
 * @param reason textual representation of the reason for revocation. May be NULL or empty
 *               string.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or output is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if the flags, the hash algorithm or the revocation code are
 *         invalid, or the key is not a primary key and no revoker secret key was found,
 *         RNP_ERROR_BAD_PASSWORD if the revoker secret key could not be unlocked,
 *         RNP_ERROR_BAD_STATE if the revocation signature could not be generated, or
 *         RNP_ERROR_WRITE if the output could not be written.
 */
RNP_API rnp_result_t rnp_key_export_revocation(rnp_key_handle_t key,
                                               rnp_output_t     output,
                                               uint32_t         flags,
                                               const char *     hash,
                                               const char *     code,
                                               const char *     reason);

/**
 * @brief revoke a key or subkey by generating and adding revocation signature.
 * @param key key or subkey to be revoked. For primary key must have secret key, otherwise
 *            keyrings will be searched for the authorized to issue revocation signatures
 *            secret key. For subkey keyrings must have primary secret key.
 *            If secret key is locked then password will be asked via password provider.
 * @param flags currently must be 0.
 * @param hash hash algorithm used to calculate signature. Pass NULL for default algorithm
 *             selection.
 * @param code reason for revocation code. Possible values: 'no', 'superseded', 'compromised',
 *             'retired'. May be NULL - then 'no' value will be used.
 * @param reason textual representation of the reason for revocation. May be NULL or empty
 *               string.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if flags is non-zero, the key is not found, the revoker
 *         secret key is missing or cannot issue certifications, or the hash algorithm or
 *         revocation code is invalid, RNP_ERROR_BAD_PASSWORD if the revoker secret key could
 *         not be unlocked, RNP_ERROR_BAD_STATE if the revocation signature could not be
 *         generated, or RNP_ERROR_GENERIC if the revocation signature could not be imported.
 */
RNP_API rnp_result_t rnp_key_revoke(rnp_key_handle_t key,
                                    uint32_t         flags,
                                    const char *     hash,
                                    const char *     code,
                                    const char *     reason);

/**
 * @brief Check whether Curve25519 secret key's bits are correctly set, i.e. 3 least
 *        significant bits are zero and key is exactly 255 bits in size. See RFC 7748, section
 *        5 for the details. RNP interpreted RFC requirements in the way that Curve25519 secret
 *        key is random 32-byte string, which bits are correctly tweaked afterwards within
 *        secret key operation. However, for compatibility reasons, it would be more correct to
 *        store/transfer secret key with bits already tweaked.
 *
 *        Note: this operation requires unlocked secret key, so make sure to call
 *        rnp_key_lock() afterwards.
 *
 * @param key key handle, cannot be NULL. Must be ECDH Curve25519 unlocked secret key.
 * @param result true will be stored here if secret key's low/high bits are correctly set
 *               (tweaked). If false is stored here then you may need to call
 *               `rnp_key_25519_bits_tweak()` on it to set bits to correct values, so
 *               exported secret key will be compatible with implementations which do
 *               not tweak these bits automatically.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_25519_bits_tweaked(rnp_key_handle_t key, bool *result);

/**
 * @brief Make sure Curve25519 secret key's least significant and most significant bits are
 *        correctly set, see rnp_key_25519_bits_tweaked() documentation for the details.
 *        Note: this operation requires unprotected secret key since it would modify secret
 *        key's data, so make sure to call rnp_key_protect() afterwards.
 *
 * @param key key handle, cannot be NULL. Must be ECDH Curve25519 unprotected secret key.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_25519_bits_tweak(rnp_key_handle_t key);

/** remove a key from keyring(s)
 *  Note: you need to call rnp_save_keys() to write updated keyring(s) out.
 *        Other handles of the same key should not be used after this call.
 * @param key pointer to the key handle.
 * @param flags see RNP_KEY_REMOVE_* constants. Flag RNP_KEY_REMOVE_SUBKEYS will work only for
 *              primary key, and remove all of its subkeys as well.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_remove(rnp_key_handle_t key, uint32_t flags);

/**
 * @brief Remove unneeded signatures from the key, it's userids and subkeys if any.
 *        May be called on subkey handle as well.
 *        Note: you'll need to call rnp_save_keys() to write updated keyring(s) out.
 *        Any signature handles related to this key, it's uids or subkeys should not be used
 *        after this call.
 *
 * @param key key handle, cannot be NULL.
 * @param flags flags, controlling which signatures to remove. Signature will be removed if it
 *              matches at least one of these flags.
 *              Currently following signature matching flags are defined:
 *              - RNP_KEY_SIGNATURE_INVALID : signature is invalid and was never valid. Note,
 *                  that this will not remove invalid signature if there is no signer's public
 *                  key in the keyring.
 *              - RNP_KEY_SIGNATURE_UNKNOWN_KEY : signature is made by the key which is not
 *                  known/available.
 *              - RNP_KEY_SIGNATURE_NON_SELF_SIG : signature is not a self-signature (i.e. made
 *                  by the key itself or corresponding primary key).
 *
 *             Note: if RNP_KEY_SIGNATURE_NON_SELF_SIG is not specified then function will
 *             attempt to validate all the signatures, and look up for the signer's public key
 *             via keyring/key provider.
 *
 * @param sigcb callback, used to record information about the removed signatures, or further
 *              filter out the signatures. May be NULL.
 * @param app_ctx context information, passed to sigcb. May be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_remove_signatures(rnp_key_handle_t      key,
                                               uint32_t              flags,
                                               rnp_key_signatures_cb sigcb,
                                               void *                app_ctx);

/**
 * @brief Guess contents of the OpenPGP data stream.
 *        Note: This call just peeks data from the stream, so stream is still usable for
 *              the further processing.
 * @param input stream with data. Must be opened and cannot be NULL.
 * @param contents string with guessed data format will be stored here.
 *                 Possible values: 'message', 'public key', 'secret key', 'signature',
 *                 'unknown'. May be used as type in rnp_enarmor() function. Must be
 *                 deallocated with rnp_buffer_destroy() call.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if input or contents is NULL, or
 *         RNP_ERROR_OUT_OF_MEMORY if the result string cannot be allocated.
 */
RNP_API rnp_result_t rnp_guess_contents(rnp_input_t input, char **contents);

/** Add ASCII Armor
 *
 *  @param input stream to read data from
 *  @param output stream to write armored data to
 *  @param type the type of armor to add ("message", "public key",
 *         "secret key", "signature", "cleartext"). Use NULL to try
 *         to guess the type.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if input or output is NULL,
 *          RNP_ERROR_BAD_PARAMETERS if the armor type is unknown or could not be guessed, or
 *          RNP_ERROR_READ or RNP_ERROR_WRITE if the data could not be read or written.
 */
RNP_API rnp_result_t rnp_enarmor(rnp_input_t input, rnp_output_t output, const char *type);

/** Remove ASCII Armor
 *
 *  @param input stream to read armored data from
 *  @param output stream to write dearmored data to
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if input or output is NULL,
 *          RNP_ERROR_BAD_FORMAT if the input is not validly armored data, or
 *          RNP_ERROR_READ or RNP_ERROR_WRITE if the data could not be read or written.
 */
RNP_API rnp_result_t rnp_dearmor(rnp_input_t input, rnp_output_t output);

/** Get key's primary user id.
 *  Note: userid considered as primary if it has marked as primary in self-certification, and
 *        is valid (i.e. both certification and key are valid, not expired and not revoked). If
 *        there is no userid marked as primary then the first valid userid handle will be
 *        returned.
 * @param key key handle.
 * @param uid pointer to the string with primary user id will be stored here.
 *            You must free it using the rnp_buffer_destroy().
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_primary_uid(rnp_key_handle_t key, char **uid);

/** Get number of the key's user ids.
 *
 * @param key key handle.
 * @param count number of user ids will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_uid_count(rnp_key_handle_t key, size_t *count);

/** Get key's user id by its index.
 *
 * @param key key handle.
 * @param idx zero-based index of the userid.
 * @param uid pointer to the string with user id will be stored here.
 *            You must free it using the rnp_buffer_destroy().
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_uid_at(rnp_key_handle_t key, size_t idx, char **uid);

/** Get key's user id handle by its index.
 *  Note: user id handle may become invalid once corresponding user id or key is removed.
 *
 * @param key key handle
 * @param idx zero-based index of the userid.
 * @param uid user id handle will be stored here on success. You must destroy it
 *            using the rnp_uid_handle_destroy().
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_uid_handle_at(rnp_key_handle_t  key,
                                               size_t            idx,
                                               rnp_uid_handle_t *uid);

/** Get userid's type. Currently two possible values are defined:
 *  - RNP_USER_ID - string representation of user's name and email.
 *  - RNP_USER_ATTR - binary photo of the user

 * @param uid uid handle, cannot be NULL.
 * @param type on success userid type will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_uid_get_type(rnp_uid_handle_t uid, uint32_t *type);

/** Get userid's data. Representation of data depends on userid type (see rnp_uid_get_type()
 * function)
 *
 * @param uid uid handle, cannot be NULL.
 * @param data cannot be NULL. On success pointer to the allocated buffer with data will be
 * stored here. Must be deallocated by caller via rnp_buffer_destroy().
 * @param size cannot be NULL. On success size of the data will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_uid_get_data(rnp_uid_handle_t uid, void **data, size_t *size);

/** Get the photo from a User Attribute UID. Returns just the image bytes
 *  (no UserAttr subpacket framing), along with the detected format.
 *
 *  Format is detected from the image bytes' magic header (JPEG: FF D8 FF,
 *  PNG: 89 50 4E 47), not from the UserAttr header's format byte, which
 *  real-world keys frequently leave at 0. If the bytes don't match either
 *  magic, RNP_PHOTO_FORMAT_UNKNOWN is returned and the bytes are still
 *  handed back so the caller can decide what to do.
 *
 *  If the UID is not a User Attribute packet (rnp_uid_get_type() did not
 *  return RNP_USER_ATTR), this returns RNP_ERROR_BAD_PARAMETERS.
 *
 * @param uid uid handle, cannot be NULL. Must reference a User Attribute UID.
 * @param format cannot be NULL. On success, set to one of RNP_PHOTO_FORMAT_*.
 * @param data cannot be NULL. On success, points to a malloc'd buffer of
 *            image bytes. Must be deallocated by caller via rnp_buffer_destroy().
 * @param size cannot be NULL. On success, size of data in bytes.
 * @return RNP_SUCCESS on success. RNP_ERROR_BAD_PARAMETERS if uid is not a
 *         User Attribute packet. RNP_ERROR_BAD_STATE if the User Attribute
 *         body is malformed or contains no image subpacket.
 */
RNP_API rnp_result_t rnp_uid_get_photo(rnp_uid_handle_t uid,
                                       uint32_t *       format,
                                       void **          data,
                                       size_t *         size);

/** Check whether uid is marked as primary.
 *
 * @param uid uid handle, cannot be NULL
 * @param primary cannot be NULL. On success true or false will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_uid_is_primary(rnp_uid_handle_t uid, bool *primary);

/** Get userid validity status. Userid is considered as valid if key itself is valid, and
 *  userid has at least one valid, non-expired self-certification.
 *  Note: - userid still may be valid even if a primary key is invalid - expired, revoked, etc.
 *        - up to the RNP version 0.15.1 uid was not considered as valid if it's latest
 *          self-signature has key expiration in the past.
 *
 * @param uid user id handle.
 * @param valid validity status will be stored here on success.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_uid_is_valid(rnp_uid_handle_t uid, bool *valid);

/** Get number of key's signatures.
 *  Note: this will not count user id certifications and subkey(s) signatures if any.
 *        I.e. it will return only number of direct-key and key revocation signatures for the
 *        primary key, and number of subkey bindings/revocation signatures for the subkey.
 *        Use rnp_uid_get_signature_count() or call this function on subkey's handle.
 *
 * @param key key handle
 * @param count number of key's signatures will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_signature_count(rnp_key_handle_t key, size_t *count);

/** Get key's signature, based on its index.
 *  Note: see the rnp_key_get_signature_count() description for the details.
 *
 * @param key key handle
 * @param idx zero-based signature index.
 * @param sig signature handle will be stored here on success. You must free it after use with
 *            the rnp_signature_handle_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_signature_at(rnp_key_handle_t        key,
                                              size_t                  idx,
                                              rnp_signature_handle_t *sig);

/**
 * @brief Create new direct-key signature over the target, issued by signer. It may be
 *        customized via the rnp_signature_set_* calls, and finalized via the
 *        rnp_key_signature_sign() call.
 *
 * @param signer signing key, must be secret, and must exist in the keyring up to the
 *               rnp_key_signature_sign() call. Cannot be NULL.
 * @param target target key for which signature should be made. May be NULL, then signature
 *               over the signer (self-signature) will be made.
 *
 * @param sig on success signature handle will be stored here. It is initialized with current
 *            creation time, default hash algorithm and version. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_direct_signature_create(rnp_key_handle_t        signer,
                                                     rnp_key_handle_t        target,
                                                     rnp_signature_handle_t *sig);

/**
 * @brief Create new certification signature, issued by the signer. This could be
 *        self-certification (if uid belongs to the signer key) or certification of the other
 *        key. This signature could be customized by rnp_signature_set_* calls and finalized
 *        via the rnp_key_signature_sign() call.
 *
 * @param signer signing key, must be secret, and must exist in the keyring up to the
 *               rnp_key_signature_sign() call. Cannot be NULL.
 * @param uid user id which should be certified, i.e. bound to the key with signature.
 *            Cannot be NULL.
 * @param type certification type. May be one of the RNP_CERTIFICATION_* values, or NULL
 *             for the default one. Default would be POSITIVE for self-certification or GENERIC
 *             for the certification of another key.
 *             Note: it is common to use RNP_CERTIFICATION_POSITIVE for self-certifications,
 *             and RNP_CERTIFICATION_GENERIC while certifying other keys. However it's up to
 *             the caller to pick the type according to OpenPGP specification.
 * @param sig on success signature handle will be stored here. It is initialized with current
 *            creation time, default hash algorithm and version. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_certification_create(rnp_key_handle_t        signer,
                                                  rnp_uid_handle_t        uid,
                                                  const char *            type,
                                                  rnp_signature_handle_t *sig);

/**
 * @brief Create a certification revocation signature over a user ID certification, issued
 *        by the signer. The returned editable signature can be customized via the
 *        rnp_signature_set_* calls and finalized via rnp_key_signature_sign(), which adds
 *        it to the keyring and revokes the certification.
 *
 * @param signer signing key, must have secret key material and remain in the keyring
 *               until rnp_key_signature_sign() is called. Cannot be NULL.
 * @param uid user ID whose certification is being revoked. Cannot be NULL.
 * @param sig on success signature handle will be stored here. It is initialized with current
 *            creation time, default hash algorithm and version. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_certification_revocation_create(rnp_key_handle_t        signer,
                                                             rnp_uid_handle_t        uid,
                                                             rnp_signature_handle_t *sig);

/**
 * @brief Create new key or subkey revocation signature. It may be
 *        customized via the rnp_signature_set_* calls, and finalized via the
 *        rnp_key_signature_sign() call.
 *
 * @param signer revoker's key, must be secret, and must exist in the keyring up to the
 *               rnp_key_signature_sign() call. Cannot be NULL.
 * @param target target key for which signature should be made. May be NULL, then signer will
 *               revoke itself.
 *
 * @param sig on success signature handle will be stored here. It is initialized with current
 *            creation time, default hash algorithm and version. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_revocation_signature_create(rnp_key_handle_t        signer,
                                                         rnp_key_handle_t        target,
                                                         rnp_signature_handle_t *sig);

/**
 * @brief Set hash algorithm, used during signing.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param hash hash algorithm name, i.e. "SHA256" or others.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_hash(rnp_signature_handle_t sig, const char *hash);

/**
 * @brief Set the signature creation time. While it is set by default to the current time,
 *        caller may override it in case of need.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param creation timestamp with the creation time.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_creation(rnp_signature_handle_t sig,
                                                    uint32_t               ctime);

/**
 * @brief Set the key usage flags, i.e. whether it is usable for signing, encryption, whatever
 *        else.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param flags key flags, which directly maps to the ones described in the OpenPGP
 *              specification. See the RNP_KEY_USAGE_* constants.
 *              Note: RNP will not check whether flags are applicable to the key itself (i.e.
 *              signing flag for encryption-only key), so it's up to the caller to check this.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_key_flags(rnp_signature_handle_t sig,
                                                     uint32_t               flags);

/**
 * @brief Set the key expiration time. Makes sense only for self-certification or direct-key
 *        signatures.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param expiry number of seconds since key creation when it is considered as valid. Zero
 *               value means that key never expires.
 *               I.e. if you want key to last for 1 year from now (given that signature
 *               creation time is set to now), you should calculate the following:
 *               expiry = now() - rnp_key_get_creation() + 365*24*60*60
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_key_expiration(rnp_signature_handle_t sig,
                                                          uint32_t               expiry);

/**
 * @brief Set the key features. Makes sense only for self-signature.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param features or'ed together feature flags (RNP_FEATURE_*). For the list of currently
 *                 supported flags please see the description of rnp_signature_get_features().
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_features(rnp_signature_handle_t sig,
                                                    uint32_t               features);

/**
 * @brief Add preferred symmetric algorithm to the signature. Should be subsequently called for
 *        each algorithm, making first ones of higher priority.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param alg symmetric algorithm name, cannot be NULL. See
 *            rnp_op_generate_set_protection_cipher() for the list of possible values.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_add_preferred_alg(rnp_signature_handle_t sig,
                                                         const char *           alg);

/**
 * @brief Add preferred hash algorithm to the signature. Should be subsequently called for each
 *        algorithm, making first ones of higher priority.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param alg hash algorithm name, cannot be NULL. See rnp_op_generate_set_hash() for the list
 *            of possible values.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_add_preferred_hash(rnp_signature_handle_t sig,
                                                          const char *           hash);

/**
 * @brief Add preferred compression algorithm to the signature. Should be subsequently called
 *        for each algorithm, making first ones of higher priority.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param alg compression algorithm name, cannot be NULL. See
 *            rnp_op_generate_add_pref_compression() for the list of possible values.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_add_preferred_zalg(rnp_signature_handle_t sig,
                                                          const char *           zalg);

/**
 * @brief Set whether corresponding user id should be considered as primary. Makes sense only
 *        for self-certification.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param primary true for primary or false for not.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_primary_uid(rnp_signature_handle_t sig,
                                                       bool                   primary);

/**
 * @brief Set the key server url which is applicable for this key.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param keyserver key server url. If NULL or empty string then key server field in the
 * signature will be removed.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_key_server(rnp_signature_handle_t sig,
                                                      const char *           keyserver);

/**
 * @brief Set the key server preferences flags.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param flags or'ed together preferences flags. Currently only single flag is supported -
 *              RNP_KEY_SERVER_NO_MODIFY.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_key_server_prefs(rnp_signature_handle_t sig,
                                                            uint32_t               flags);

/**
 * @brief Set revocation reason and code for the revocation signature.
 *        See `rnp_key_revoke()` for the details.
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param code revocation reason code. Could be NULL, then default one will be set.
 * @param reason human-readable reason for revocation. Could be NULL or empty string.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_revocation_reason(rnp_signature_handle_t sig,
                                                             const char *           code,
                                                             const char *           reason);

/**
 * @brief Add designated revoker subpacket to the signature. See RFC 4880, section 5.2.3.15.
 *        Only single revoker could be set - subsequent calls would overwrite the previous one.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param revoker revoker's key.
 * @param flags additional flags. The following flag is currently supported:
 *              RNP_REVOKER_SENSITIVE: information about the revocation key should be
 *                considered as sensitive. See RFC for the details.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_revoker(rnp_signature_handle_t sig,
                                                   rnp_key_handle_t       revoker,
                                                   uint32_t               flags);

/**
 * @brief Set the signature trust level and amount. See OpenPGP specification for the details
 *        on their interpretation ('Trust Signature' signature subpacket). Makes sense only for
 *        other key's certification.
 *
 * @param sig editable key signature handle, i.e. created with rnp_key_*_signature_create().
 * @param level trust level
 * @param amount trust amount
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_signature_set_trust_level(rnp_signature_handle_t sig,
                                                       uint8_t                level,
                                                       uint8_t                amount);

/**
 * @brief Finalize populating and sign signature, created with one of the
 *        rnp_key_*_signature_create functions, and add it to the corresponding key.
 *
 * @param sig signature handle.
 * @return RNP_SUCCESS or error code if failed. RNP_ERROR_SIG_WEAK_HASH if the
 *         hash algorithm is rejected by the active security profile for key
 *         signatures, and RNP_ERROR_DEPRECATED_ALGORITHM if the signing key
 *         algorithm is rejected.
 */
RNP_API rnp_result_t rnp_key_signature_sign(rnp_signature_handle_t sig);

/**
 * @brief Get number of the designated revokers for the key. Designated revoker is a key, which
 * is allowed to revoke this key.
 *
 * @param key key handle, cannot be NULL.
 * @param count number of designated revokers will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_revoker_count(rnp_key_handle_t key, size_t *count);

/**
 * @brief Get the fingerprint of designated revoker's key, based on it's index.
 *
 * @param key key handle, cannot be NULL.
 * @param idx zero-based index.
 * @param revoker on success hex-encoded revoker's key fingerprint will be stored here. Must be
 * later freed via rnp_buffer_destroy().
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_revoker_at(rnp_key_handle_t key, size_t idx, char **revoker);

/**
 * @brief Get key's revocation signature handle, if any.
 *
 * @param key key handle
 * @param sig signature handle or NULL will be stored here on success. NULL will be stored in
 *            case when there is no valid revocation signature.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_revocation_signature(rnp_key_handle_t        key,
                                                      rnp_signature_handle_t *sig);

/**
 * @brief Get information on the key's current Replacement Key subpacket
 *        (draft-ietf-openpgp-replacementkey, revision 09, section 4.2).
 *
 * The current subpacket is taken from the most recent valid Key Revocation
 * signature when the primary key is revoked with the "Key is superseded"
 * reason, or from the most recent valid Direct Key signature when the key is
 * not revoked. Revocation signature expiration is ignored, following rnp's
 * validation of revocation signatures; Direct Key signature expiration is
 * enforced by normal signature validation. If several valid signatures share
 * the newest creation time, selection is deterministic: a signature carrying
 * a usable Replacement Key subpacket is preferred, then the lexicographically
 * greater signature ID.
 *
 * Malformed Replacement Key subpackets (including an empty body, zero target
 * records, an unexpected number of records for the class octet, or a
 * truncated/overrunning record) are ignored entirely. Target records with an
 * unknown key version or a malformed body are ignored and are not counted.
 * For keys of version 4, 5 and 6, the fingerprint length and SHA3-256 imprint
 * must match the key version (section 4.1.1).
 *
 * For a non-primary key handle (including a subkey handle), this function
 * succeeds with *count = 0 and *backward = false.
 *
 * @param key key handle, cannot be NULL.
 * @param backward if not NULL, receives true when the current subpacket carries
 *                 backward references (the key replaces the listed deprecated
 *                 keys, ordered by decreasing preference), or false for a
 *                 forward reference (the single target is the key's
 *                 replacement). False when there is no current subpacket.
 * @param count on success the number of understood target records will be
 *              stored here. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_replacement_key_count(rnp_key_handle_t key,
                                                       bool *           backward,
                                                       size_t *         count);

/**
 * @brief Get the fingerprint of a target record in the key's current
 *        Replacement Key subpacket.
 *
 * Target records are indexed by the order of understood records in the
 * subpacket; unknown-version and malformed records are skipped and do not
 * occupy an index. The fingerprint is returned as an uppercase hexadecimal
 * string, matching the other rnp fingerprint APIs.
 *
 * Returns RNP_ERROR_BAD_PARAMETERS when idx is out of range, or when the key
 * has no current Replacement Key subpacket or is not a primary key. On
 * failure *fprint is set to NULL when fprint itself is non-NULL.
 *
 * @param key key handle, cannot be NULL.
 * @param idx zero-based index of the understood target record.
 * @param fprint on success the hex-encoded fingerprint of the target key will
 *               be stored here. Must be freed via rnp_buffer_destroy().
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_replacement_key_at(rnp_key_handle_t key,
                                                    size_t           idx,
                                                    char **          fprint);

/**
 * @brief Check whether a candidate primary key matches a target record in the
 *        key's current Replacement Key subpacket.
 *
 * The candidate's key version, fingerprint and SHA3-256 imprint are verified
 * against the target record (draft-ietf-openpgp-replacementkey, section 4.1.1).
 * Both key and candidate must be primary keys; for a non-primary handle
 * (including a subkey) the function succeeds with *result = false. An error is
 * returned when the imprint cannot be computed (for example, SHA3-256 is
 * unavailable); only a verified mismatch yields *result = false.
 *
 * @param key key handle, cannot be NULL.
 * @param candidate candidate primary key handle, cannot be NULL.
 * @param result on success true if the candidate matches a target record will
 *               be stored here. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_matches_replacement_target(rnp_key_handle_t key,
                                                        rnp_key_handle_t candidate,
                                                        bool *           result);

/**
 * @brief Check whether two primary keys form an Identity Equivalence Binding
 *        (draft-ietf-openpgp-replacementkey, revision 09, section 5.1).
 *
 * The binding requires a matching pair of forward- and backward-reference
 * Replacement Key subpackets on the most recent valid direct self-signatures
 * or key revocations over the two primary keys, each referring to the other
 * primary key (version, fingerprint and SHA3-256 imprint verified). Both
 * arguments must be primary keys; for any non-primary handle (including a
 * subkey) the function succeeds with *result = false.
 *
 * This is a pairwise direct-binding check only: draft section 5.1 makes
 * Identity Equivalence transitive across an Identity Equivalence Set, but
 * this function does not compute the transitive closure; callers may follow
 * chains of pairwise bindings themselves.
 *
 * The binding is invalidated if either primary key is revoked with a reason
 * other than "Key is superseded", or if either signature forming the binding
 * has expired (expiration is evaluated at the FFI context time, including
 * revocation signatures, as section 5.1 requires).
 *
 * Pointer lifetime: signature and subpacket data referenced by the library's
 * internal accessors (and by signature/subpacket handles derived from key
 * storage) borrows the owning keyring entry's storage and remains valid only
 * while that key is alive and unmodified; callers must not free such storage.
 * The functions in this block return only copied values (with strings freed
 * via rnp_buffer_destroy()) and do not expose borrowed pointers directly.
 *
 * @param key primary key handle, cannot be NULL.
 * @param other other primary key handle, cannot be NULL.
 * @param result on success true if the keys are identity equivalent will be
 *               stored here. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_is_identity_equivalent(rnp_key_handle_t key,
                                                    rnp_key_handle_t other,
                                                    bool *           result);

/** Get the number of user id's signatures.
 *
 * @param uid user id handle.
 * @param count number of uid's signatures will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_uid_get_signature_count(rnp_uid_handle_t uid, size_t *count);

/** Get user id's signature, based on its index.
 *
 * @param uid uid handle.
 * @param idx zero-based signature index.
 * @param sig signature handle will be stored here on success. You must free it after use with
 *            the rnp_signature_handle_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_uid_get_signature_at(rnp_uid_handle_t        uid,
                                              size_t                  idx,
                                              rnp_signature_handle_t *sig);

/**
 * @brief Get signature's type.
 *
 * @param sig signature handle.
 * @param type on success string with signature type will be saved here. Cannot be NULL.
 *             You must free it using the rnp_buffer_destroy().
 *             Currently defined values are:
 *             - 'binary' : signature of a binary document
 *             - 'text' : signature of a canonical text document
 *             - 'standalone' : standalone signature
 *             - 'certification (generic)` : generic certification of a user id
 *             - 'certification (persona)' : persona certification of a user id
 *             - 'certification (casual)' : casual certification of a user id
 *             - 'certification (positive)' : positive certification of a user id
 *             - 'subkey binding' : subkey binding signature
 *             - 'primary key binding' : primary key binding signature
 *             - 'direct' : direct-key signature
 *             - 'key revocation' : primary key revocation signature
 *             - 'subkey revocation' : subkey revocation signature
 *             - 'certification revocation' : certification revocation signature
 *             - 'timestamp' : timestamp signature
 *             - 'third-party' : third party confirmation signature
 *             - 'unknown: 0..255' : unknown signature with its type specified as number
 *
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_type(rnp_signature_handle_t sig, char **type);

/** Get signature's algorithm.
 *
 * @param sig signature handle.
 * @param alg on success string with algorithm name will be saved here. Cannot be NULL.
*            You must free it using the rnp_buffer_destroy().

 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_alg(rnp_signature_handle_t sig, char **alg);

/** Get signature's hash algorithm.
 *
 * @param sig signature handle.
 * @param alg on success string with algorithm name will be saved here. Cannot be NULL.
 *            You must free it using the rnp_buffer_destroy().
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_hash_alg(rnp_signature_handle_t sig, char **alg);

/** Get the signature creation time as number of seconds since Jan, 1 1970 UTC
 *
 * @param sig signature handle.
 * @param create on success result will be stored here. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_creation(rnp_signature_handle_t sig, uint32_t *create);

/**
 * @brief Get number of the signature subpackets.
 *
 * @param sig signature handle, cannot be NULL.
 * @param count on success number of the subpackets will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_subpacket_count(rnp_signature_handle_t sig, size_t *count);

/**
 * @brief Get signature subpacket at the specified position.
 *
 * @param sig signature handle, cannot be NULL.
 * @param idx index of the subpacket (see rnp_signature_subpacket_count for the total amount)
 * @param subpkt on success handle to the subpacket object will be stored here. Must be later
 *               destroyed via the rnp_signature_subpacket_destroy() call.
 * @return RNP_SUCCESS on success, RNP_ERROR_NOT_FOUND if index is out of bounds, or any other
 *         error code if failed.
 */
RNP_API rnp_result_t rnp_signature_subpacket_at(rnp_signature_handle_t sig,
                                                size_t                 idx,
                                                rnp_sig_subpacket_t *  subpkt);

/**
 * @brief Find the signature subpacket matching criteria.
 *
 * @param sig signature handle, cannot be NULL.
 * @param type type of the subpacket as per OpenPGP specification.
 * @param hashed if true, then subpacket will be looked only in hashed area. If false - then in
 *               both, hashed and unhashed areas.
 * @param skip number of matching subpackets to skip, allowing to iterate over the subpackets
 *             of the same type.
 * @param subpkt on success handle to the subpacket will be stored here. Must be destroyed via
 *               the rnp_signature_subpacket_destroy() call.
 * @return RNP_SUCCESS if subpacket found, or RNP_ERROR_NOT_FOUND otherwise. Any other value
 *         would mean that search failed.
 */
RNP_API rnp_result_t rnp_signature_subpacket_find(rnp_signature_handle_t sig,
                                                  uint8_t                type,
                                                  bool                   hashed,
                                                  size_t                 skip,
                                                  rnp_sig_subpacket_t *  subpkt);

/**
 * @brief Get the subpacket info.
 *
 * @param subpkt signature subpacket handle, cannot be NULL.
 * @param type type of the subpacket as per OpenPGP specification will be stored here.
 * @param hashed whether subpackets is stored in hased or unhashed area.
 * @param critical whether subpacket has critical bit set.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_subpacket_info(rnp_sig_subpacket_t subpkt,
                                                  uint8_t *           type,
                                                  bool *              hashed,
                                                  bool *              critical);

/**
 * @brief Get signature subpacket raw data.
 *
 * @param subpkt signature subpacket handle, cannot be NULL.
 * @param data pointer to raw data will be stored here. Must be deallocated via the
 * rnp_buffer_destroy() call.
 * @param size size of the data will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_subpacket_data(rnp_sig_subpacket_t subpkt,
                                                  uint8_t **          data,
                                                  size_t *            size);

/**
 * @brief Destroy the subpacket object.
 *
 * @param subpkt initialized signature subpacket handle, cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_subpacket_destroy(rnp_sig_subpacket_t subpkt);

/** Get the signature expiration time as number of seconds after creation time
 *
 * @param sig signature handle.
 * @param expires on success result will be stored here. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_expiration(rnp_signature_handle_t sig,
                                                  uint32_t *             expires);

/**
 * @brief Get the key features if any as per RFC 4880 and later. Do not confuse with key flags.
 *
 * @param sig signature handle, cannot be NULL.
 * @param features on success result will be stored here as or'ed together flag bits.
 *                 If corresponding value is not available then 0 will be stored.
 *                 Currently known feature bit flags are (consult RFC for more details):
 *                 RNP_KEY_FEATURE_MDC  - support for MDC packets (see RFC 4880)
 *                 RNP_KEY_FEATURE_AEAD - support for OCB encrypted packet and v5 SKESK (please
 *                   see LibrePGP standard)
 *                 RNP_KEY_FEATURE_V5   - version 5 public-key format and corresponding
 *                   fingerprint
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_features(rnp_signature_handle_t sig,
                                                uint32_t *             features);

/**
 * @brief Get number of the preferred symmetric algorithms, listed in the signature. Applies to
 *        the self-signature (self-certification or direct-key signature).
 *
 * @param sig signature handle, cannot be NULL.
 * @param count on success nunmber of available algorithms will be stored here. It may be 0 if
 *              no such information is available within the signature.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_preferred_alg_count(rnp_signature_handle_t sig,
                                                           size_t *               count);

/**
 * @brief Get preferred symmetric algorithm from the preferences, specified in the signature.
 *
 * @param sig signature handle, cannot be NULL.
 * @param idx index in the list. Number of available items could be obtained via the
 *            rnp_signature_get_preferred_alg_count() call.
 * @param alg on success algorithm name will be stored here. Caller must deallocate it using
 *            the rnp_buffer_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_preferred_alg(rnp_signature_handle_t sig,
                                                     size_t                 idx,
                                                     char **                alg);

/**
 * @brief Get number of the preferred hash algorithms, listed in the signature. Applies to the
 *        self-signature (self-certification or direct-key signature).
 *
 * @param sig signature handle, cannot be NULL.
 * @param count on success nunmber of available algorithms will be stored here. It may be 0 if
 *              no such information is available within the signature.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_preferred_hash_count(rnp_signature_handle_t sig,
                                                            size_t *               count);

/**
 * @brief Get preferred hash algorithm from the preferences, specified in the signature.
 *
 * @param sig signature handle, cannot be NULL.
 * @param idx index in the list. Number of available items could be obtained via the
 *            rnp_signature_get_preferred_hash_count() call.
 * @param alg on success algorithm name will be stored here. Caller must deallocate it using
 *            the rnp_buffer_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_preferred_hash(rnp_signature_handle_t sig,
                                                      size_t                 idx,
                                                      char **                alg);

/**
 * @brief Get number of the preferred compression algorithms, listed in the signature. Applies
 * to the self-signature (self-certification or direct-key signature).
 *
 * @param sig signature handle, cannot be NULL.
 * @param count on success nunmber of available algorithms will be stored here. It may be 0 if
 *              no such information is available within the signature.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_preferred_zalg_count(rnp_signature_handle_t sig,
                                                            size_t *               count);

/**
 * @brief Get preferred compression algorithm from the preferences, specified in the signature.
 *
 * @param sig signature handle, cannot be NULL.
 * @param idx index in the list. Number of available items could be obtained via the
 *            rnp_signature_get_preferred_zalg_count() call.
 * @param alg on success algorithm name will be stored here. Caller must deallocate it using
 *            the rnp_buffer_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_preferred_zalg(rnp_signature_handle_t sig,
                                                      size_t                 idx,
                                                      char **                alg);

/**
 * @brief Get key usage flags from the signature, if any. Those are mapped directly to the
 *        values described in the OpenPGP specification.
 *
 * @param sig signature handle, cannot be NULL.
 * @param flags on success result will be stored here as or'ed together flag bits.
 *              If corresponding value is not available then 0 will be stored.
 *              These flags would correspond to string values which are passed to the
 *              rnp_op_generate_add_usage(). See the RNP_KEY_USAGE_* constants for possible
 *              values.
 *
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_key_flags(rnp_signature_handle_t sig, uint32_t *flags);

/**
 * @brief Get the key expiration time from the signature.
 *
 * @param sig signature handle, cannot be NULL.
 * @param expiry on success result will be stored here. It is number of seconds since key
 *               creation (not the signature creation) when this key is considered to be valid.
 *               Zero value means that key is valid forever.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_key_expiration(rnp_signature_handle_t sig,
                                                      uint32_t *             expiry);

/**
 * @brief Check whether signature indicates that corresponding user id should be considered as
 *        primary.
 *
 * @param sig signature handle, cannot be NULL.
 * @param primary on success result will be stored here. True for primary and false otherwise.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_primary_uid(rnp_signature_handle_t sig, bool *primary);

/**
 * @brief Get the key server associated with this key, if any.
 *
 * @param sig signature handle, cannot be NULL.
 * @param keyserver on success key server string, stored in the signature, will be stored here.
 *                  If it isn't present in the signature, an empty value will be stored. In
 *                  both cases, the buffer must be deallocated via the rnp_buffer_destroy()
 *                  call.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_key_server(rnp_signature_handle_t sig,
                                                  char **                keyserver);

/**
 * @brief Get the key server preferences flags, if any.
 *
 * @param sig signature handle, cannot be NULL.
 * @param flags on success flags will be stored here. Currently only one flag is supported:
 *              RNP_KEY_SERVER_NO_MODIFY
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_key_server_prefs(rnp_signature_handle_t sig,
                                                        uint32_t *             flags);

/** Get signer's key id from the signature.
 *  Note: if key id is not available from the signature then NULL value will
 *        be stored to result.
 * @param sig signature handle
 * @param result hex-encoded key id will be stored here. Cannot be NULL. You must free it
 *               later on using the rnp_buffer_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_keyid(rnp_signature_handle_t sig, char **result);

/** Get signer's key fingerprint from the signature.
 *  Note: if key fingerprint is not available from the signature then NULL value will
 *        be stored to result.
 * @param sig signature handle
 * @param result hex-encoded key fp will be stored here. Cannot be NULL. You must free it
 *               later on using the rnp_buffer_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_key_fprint(rnp_signature_handle_t sig, char **result);

/** Get signing key handle, if available.
 *  Note: if signing key is not available then NULL will be stored in key.
 * @param sig signature handle
 * @param key on success and key availability will contain signing key's handle. You must
 *            destroy it using the rnp_key_handle_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_signer(rnp_signature_handle_t sig,
                                              rnp_key_handle_t *     key);

/**
 * @brief Get fingerprint of the designated revocation key, if it is available. See
 *        section 5.2.3.15 of the RFC 4880 for the details.
 *
 * @param sig signature handle, cannot be NULL.
 * @param revoker on success hex-encoded revocation key fingerprint will be stored here, if
 *                available. Otherwise NULL will be stored. Must be freed via
 *                rnp_buffer_destroy() if not NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_revoker(rnp_signature_handle_t sig, char **revoker);

/**
 * @brief Get revocation reason data, if it is available in the signature.
 *
 * @param sig signature handle, cannot be NULL.
 * @param code string with revocation code will be stored here, if not NULL. See description of
 *             function rnp_key_revoke() for possible values. If information is not available,
 *             empty string will be stored here.
 * @param reason revocation reason will be stored here, if available. Otherwise empty string
 *               will be stored here. May be NULL if this information is not needed.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_revocation_reason(rnp_signature_handle_t sig,
                                                         char **                code,
                                                         char **                reason);

/**
 * @brief Get the signature trust level and amount. See OpenPGP specification for the details
 *        on their interpretation ('Trust Signature' signature subpacket).
 *
 * @param sig signature handle, cannot be NULL.
 * @param level trust level will be stored here if non-NULL. If corresponding value is not
 *              available then 0 will be stored.
 * @param amount trust amount will be stored here if non-NULL. If corresponding value is not
 *               available then 0 will be stored.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_get_trust_level(rnp_signature_handle_t sig,
                                                   uint8_t *              level,
                                                   uint8_t *              amount);

/**
 * @brief Get signature validity, revalidating it if didn't before.
 *
 * @param sig key/userid/document signature handle
 * @param flags validation flags. Currently supported only single flag:
 *              RNP_SIGNATURE_REVALIDATE - force revalidation of the signature even if it was
 *                  validated previously. Makes sense only for key signatures.
 *
 * @return Following error codes represents the validation status. For more detailed
 *         information why signature is invalid it is recommended to use
 *         rnp_signature_error_count()/rnp_signature_error_at() functions.
 *
 *         RNP_SUCCESS : operation succeeds and signature is valid
 *         RNP_ERROR_KEY_NOT_FOUND : signer's key not found
 *         RNP_ERROR_VERIFICATION_FAILED: verification failed, so validity cannot be checked
 *         RNP_ERROR_SIGNATURE_EXPIRED: signature is valid but expired
 *         RNP_ERROR_SIGNATURE_INVALID: signature is invalid (corrupted, malformed, was issued
 *             by invalid key, whatever else.)
 *
 *         Please also note that other error codes may be returned because of wrong
 *         function call (included, but not limited to):
 *         RNP_ERROR_NULL_POINTER: sig as well as some of its fields are NULL
 *         RNP_ERROR_BAD_PARAMETERS: invalid parameter value (unsupported flag, etc).
 */
RNP_API rnp_result_t rnp_signature_is_valid(rnp_signature_handle_t sig, uint32_t flags);

/**
 * @brief Get number of signature validation errors. This would allow to check in details why
 * signature verification failed.
 *
 * @param sig signature handle. Cannot be NULL.
 * @param count on success number of verification errors would be stored here
 * @return RNP_SUCCESS if operation succeeded,
 *         RNP_ERROR_VERIFICATION_FAILED if signature was not validated,
 *         RNP_ERROR_NULL_POINTER if any of the parameters is NULL.
 */
RNP_API rnp_result_t rnp_signature_error_count(rnp_signature_handle_t sig, size_t *count);

/**
 * @brief Get error code at the specified position.
 *
 * @param sig signature handle, cannot be NULL.
 * @param idx zero-based index of the error. Must be less then count obtained via the
 *            rnp_signature_error_count() call.
 * @param error on success error code will be stored here. Cannot be NULL.
 *        Following error codes are currently defined (but new ones could be added):
 *
 *        RNP_ERROR_SIG_ERROR : some general signature validation error
 *        RNP_ERROR_SIG_PARSE_ERROR : failed to parse signature
 *        RNP_ERROR_SIG_SIGNER_UNTRUSTED : key which produced signature is not trusted
 *        RNP_ERROR_SIG_PUB_ALG_MISMATCH : key and signature algorithms do not match
 *        RNP_ERROR_SIG_WEAK_HASH : too weak hash algorithm (i.e. MD5 or SHA1)
 *        RNP_ERROR_SIG_HASH_ALG_MISMATCH : used hash algorithm is not allowed by signature
 *                                          algorithm
 *        RNP_ERROR_SIG_LBITS_MISMATCH : left 16 bits of hash, stored in signature, do not
 *                                       match hash value. For pre-v6 signatures this is
 *                                       reported only if signature verification failed.
 *        RNP_ERROR_SIG_FROM_FUTURE : signature with timestamp from the future
 *        RNP_ERROR_SIG_EXPIRED : signature is expired
 *        RNP_ERROR_SIG_OLDER_KEY : signature is older than the key
 *        RNP_ERROR_SIG_EXPIRED_KEY : key was expired at signature creation time
 *        RNP_ERROR_SIG_FP_MISMATCH : key fingerprint doesn't match fingerprint from the
 *                                    signature
 *        RNP_ERROR_SIG_UNKNOWN_NOTATION : unknown critical notation
 *        RNP_ERROR_SIG_NOT_DOCUMENT : non-document signature used to sign data
 *        RNP_ERROR_SIG_NO_SIGNER_ID : unknown signer's key id/fingerprint
 *        RNP_ERROR_SIG_NO_SIGNER_KEY : signer's key not found
 *        RNP_ERROR_SIG_NO_HASH_CTX : no corresponding hash context
 *        RNP_ERROR_SIG_WRONG_KEY_SIG : non-key signature used on key
 *        RNP_ERROR_SIG_UID_MISSING : missing uid for certification
 *        RNP_ERROR_SIG_WRONG_BINDING : wrong subkey binding
 *        RNP_ERROR_SIG_WRONG_DIRECT : wrong direct-key signature
 *        RNP_ERROR_SIG_WRONG_REV : wrong revocation
 *        RNP_ERROR_SIG_UNSUPPORTED : unsupported key signature type
 *        RNP_ERROR_SIG_NO_PRIMARY_BINDING : subkey binding without primary key binding
 *        RNP_ERROR_SIG_BINDING_PARSE : failed to parse primary key binding signature
 *        RNP_ERROR_SIG_WRONG_BIND_TYPE : wrong primary key binding type
 *        RNP_ERROR_SIG_INVALID_BINDING : invalid primary key binding
 *        RNP_ERROR_SIG_UNUSABLE_KEY : key is not usable for verification, i.e. wrong key flags
 *        RNP_ERROR_SIG_UNHANDLED_CRITICAL : unknown critical signature subpacket
 *        RNP_ERROR_SIG_WRONG_SIGNER : signature is issued by another key
 *        RNP_ERROR_SIG_NOT_TIMESTAMP : non-timestamp signature in timestamp verification
 *
 * @return RNP_SUCCESS on success or some other value in case of error.
 */
RNP_API rnp_result_t rnp_signature_error_at(rnp_signature_handle_t sig,
                                            size_t                 idx,
                                            rnp_result_t *         error);

/** Dump signature packet to JSON, obtaining the whole information about it.
 *
 * @param sig sigmature handle, cannot be NULL
 * @param flags include additional fields in JSON (see RNP_JSON_DUMP_MPI and other
 *              RNP_JSON_DUMP_* flags)
 * @param result resulting JSON string will be stored here. You must free it using the
 *               rnp_buffer_destroy() function. See rnp_dump_packets_to_json() for
 *               detailed JSON format description.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if sig or result is NULL,
 *         or RNP_ERROR_BAD_PARAMETERS if the handle does not reference a signature packet or
 *         the dump flags are invalid.
 */
RNP_API rnp_result_t rnp_signature_packet_to_json(rnp_signature_handle_t sig,
                                                  uint32_t               flags,
                                                  char **                json);

/**
 * @brief Remove a signature.
 *
 * @param key key handle, cannot be NULL.
 * @param sig signature handle, cannot be NULL. Must be obtained via the key handle or one of
 *            its userids. You still need to call rnp_signature_handle_destroy afterwards to
 *            destroy handle itself. All other handles of the same signature, if any, should
 *            not be used after the call is made.
 * @return RNP_SUCCESS if signature was successfully deleted, RNP_ERROR_NULL_POINTER if key or
 *         sig is NULL, RNP_ERROR_BAD_PARAMETERS if the handle does not reference a signature
 *         packet of the key, or RNP_ERROR_NO_SIGNATURES_FOUND if the signature was not found
 *         in the keyring.
 */
RNP_API rnp_result_t rnp_signature_remove(rnp_key_handle_t key, rnp_signature_handle_t sig);

/**
 * @brief Export a signature.
 *
 * @param sig signature handle, cannot be NULL.
 * @param output destination of the data stream.
 * @param flags must be RNP_KEY_EXPORT_ARMORED or 0.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_export(rnp_signature_handle_t sig,
                                          rnp_output_t           output,
                                          uint32_t               flags);

/** Free signature handle.
 *
 * @param sig signature handle.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_signature_handle_destroy(rnp_signature_handle_t sig);

/** Check whether user id is revoked.
 *
 * @param uid user id handle, should not be NULL.
 * @param result boolean result will be stored here on success. Cannot be NULL.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_uid_is_revoked(rnp_uid_handle_t uid, bool *result);

/** Retrieve uid revocation signature, if any.
 *
 * @param uid user id handle, should not be NULL.
 * @param sig on success signature handle or NULL will be stored here. NULL will be stored in
 *            case when uid is not revoked.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_uid_get_revocation_signature(rnp_uid_handle_t        uid,
                                                      rnp_signature_handle_t *sig);

/**
 * @brief Remove userid with all of its signatures from the key
 *
 * @param key key handle, cannot be NULL and must own the uid.
 * @param uid uid handle, cannot be NULL. Still must be destroyed afterwards via the
 *            rnp_uid_handle_destroy(). All other handles pointing to the same uid will
 *            become invalid and should not be used.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_uid_remove(rnp_key_handle_t key, rnp_uid_handle_t uid);

/** Destroy previously allocated user id handle.
 *
 * @param uid user id handle.
 * @return RNP_SUCCESS or error code
 */
RNP_API rnp_result_t rnp_uid_handle_destroy(rnp_uid_handle_t uid);

/**
 * @brief Get key's version as integer.
 *
 * @param key key handle, should not be NULL
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_get_version(rnp_key_handle_t handle, uint32_t *version);

/**
 * @brief Get the key's usage flags from its self-signature or subkey binding signature.
 *
 *  The flags match the Key Flags subpacket values from RFC 9580 section 5.2.3.29
 *  (for example 0x04 for encrypt communications and 0x08 for encrypt storage).
 *
 * @param handle key handle, cannot be NULL.
 * @param flags on success the key flags are stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_key_flags(rnp_key_handle_t handle, uint32_t *flags);

/** Get number of the key's subkeys.
 *
 * @param key key handle.
 * @param count number of subkeys will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_subkey_count(rnp_key_handle_t key, size_t *count);

/** Get the handle of one of the key's subkeys, using its index in the list.
 *
 * @param key handle of the primary key.
 * @param idx zero-based index of the subkey.
 * @param subkey on success handle for the subkey will be stored here. You must free it
 *               using the rnp_key_handle_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_subkey_at(rnp_key_handle_t  key,
                                           size_t            idx,
                                           rnp_key_handle_t *subkey);

/** Get default key for specified usage. Accepts primary key
 *  and returns one of its subkeys suitable for desired usage.
 *  May return the same primary key if it is suitable for requested
 *  usage and flag RNP_KEY_SUBKEYS_ONLY is not set.
 *
 *  @param primary_key handle of the primary key.
 *  @param usage desired key usage i.e. "sign", "certify", etc,
 *               see rnp_op_generate_add_usage() function description for all possible values.
 *  @param flags possible values:  RNP_KEY_SUBKEYS_ONLY - select only subkeys,
 *               otherwise if flags is 0, primary key can be returned if
 *               it is suitable for specified usage.
 *               Note: If RNP_PQC is set, then the flag
 *               RNP_KEY_PREFER_PQC_ENC_SUBKEY can be used to prefer PQC-encryption subkeys
 *               over non-PQC-encryption subkeys
 *  @param default_key on success resulting key handle will be stored here, otherwise it
 *                     will contain NULL value. You must free this handle after use with
 *                     rnp_key_handle_destroy().
 *  @return RNP_SUCCESS on success, RNP_ERROR_NO_SUITABLE_KEY if no usable key was found
 *          (including when the only suitable key is rejected by the active security
 *          profile for the requested usage), or any other error code.
 */
RNP_API rnp_result_t rnp_key_get_default_key(rnp_key_handle_t  primary_key,
                                             const char *      usage,
                                             uint32_t          flags,
                                             rnp_key_handle_t *default_key);

/** Get the key's algorithm.
 *
 * @param key key handle
 * @param alg string with algorithm name will be stored here. You must free it using the
 *            rnp_buffer_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_alg(rnp_key_handle_t key, char **alg);

/** Get number of bits in the key. For EC-based keys it will return size of the curve.
 *
 * @param key key handle
 * @param bits number of bits will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_bits(rnp_key_handle_t key, uint32_t *bits);

/** Get the number of bits in q parameter of the DSA key. Makes sense only for DSA keys.
 *
 * @param key key handle
 * @param qbits number of bits will be stored here.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_dsa_qbits(rnp_key_handle_t key, uint32_t *qbits);

/** Get the curve of EC-based key.
 *
 * @param key key handle
 * @param curve string with name of the curve will be stored here. You must free it using the
 *              rnp_buffer_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_get_curve(rnp_key_handle_t key, char **curve);

/** Add a new user identifier to a key
 *
 *  @param ffi
 *  @param key the key to add - must be a secret key
 *  @param uid the UID to add
 *  @param hash name of the hash function to use for the uid binding
 *         signature (eg "SHA256"). If NULL, default hash algorithm
 *         will be used.
 *  @param expiration time when this user id expires
 *  @param key_flags usage flags, see section 5.2.3.21 of RFC 4880
 *         or just provide zero to indicate no special handling.
 *  @param primary indicates if this is the primary UID
 *  @return RNP_SUCCESS or error code if failed. RNP_ERROR_SIG_WEAK_HASH if the hash
 *          algorithm is rejected by the active security profile for key signatures,
 *          and RNP_ERROR_DEPRECATED_ALGORITHM if the signing key algorithm is rejected.
 */
RNP_API rnp_result_t rnp_key_add_uid(rnp_key_handle_t key,
                                     const char *     uid,
                                     const char *     hash,
                                     uint32_t         expiration,
                                     uint8_t          key_flags,
                                     bool             primary);

/** Add a User ID packet to a key without a self-certification.
 *
 *  Unlike rnp_key_add_uid(), which requires the secret key and adds a
 *  self-certification, this adds only the User ID packet, so it may be used on
 *  a public certificate. The new User ID can then be certified with
 *  rnp_key_certification_create() and rnp_key_signature_sign().
 *
 *  @param key primary key handle (public or secret)
 *  @param uid the User ID to add; must be non-empty and must not already be
 *         present on the key
 *  @return RNP_SUCCESS or error code if failed. RNP_ERROR_NULL_POINTER if key
 *          or uid is NULL. RNP_ERROR_BAD_PARAMETERS if uid is empty, longer
 *          than the maximum User ID length, already present on the key, or the
 *          key is a persistent symmetric key. RNP_ERROR_NO_SUITABLE_KEY if the
 *          handle has no key. RNP_ERROR_BAD_STATE if the key is not a primary
 *          key, is stored in G10 format, or is a version 2/3 key.
 */
RNP_API rnp_result_t rnp_key_add_uid_packet(rnp_key_handle_t key, const char *uid);

/** Add a photo ID (User Attribute packet with an Image Attribute subpacket)
 *  to a key.
 *
 *  The photo is stored as a User Attribute packet (tag 17) containing an
 *  Image Attribute subpacket (type 1). The encoding is detected from the
 *  image data's magic header (JPEG: FF D8 FF, PNG: 89 50 4E 47); images of
 *  any other format are rejected. The new User Attribute is added to the
 *  key and self-certified with the same parameters as a user identifier.
 *  PNG is stored with encoding 2, a GnuPG extension (RFC 9580 Table 15
 *  defines only 0 for Reserved and 1 for JPEG). If only the secret key is
 *  available
 *  (no public key counterpart), the User Attribute and its self-certification
 *  are added to the secret key once.
 *
 *  @param key the key to add the photo to - must be a secret primary key
 *  @param photo pointer to the image bytes (JPEG or PNG), cannot be NULL
 *  @param photo_size size of the image data in bytes, must be non-zero
 *  @param hash name of the hash function to use for the photo
 *         self-certification (eg "SHA256"). If NULL, default hash algorithm
 *         will be used.
 *  @param expiration time when this photo expires
 *  @param key_flags usage flags, see section 5.2.3.21 of RFC 4880
 *         or just provide zero to indicate no special handling.
 *  @param primary if true, mark this photo as the primary User ID (same
 *         primary User ID flag semantics as rnp_key_add_uid()). Changing the
 *         primary User ID is currently not supported, so this fails if the
 *         key already has a primary User ID.
 *  @return RNP_SUCCESS or error code if failed. RNP_ERROR_NULL_POINTER if key
 *          or photo is NULL. RNP_ERROR_BAD_PARAMETERS if photo_size is zero,
 *          the hash algorithm is invalid, the image is not JPEG or PNG, or
 *          the key already has the same photo. RNP_ERROR_NO_SUITABLE_KEY if
 *          no usable secret primary key is available. RNP_ERROR_BAD_PASSWORD
 *          if the secret key is locked and cannot be unlocked.
 *          RNP_ERROR_BAD_STATE if the key is stored in G10 format, is a
 *          version 2/3 key, or already has a primary User ID when primary is
 *          true. RNP_ERROR_SIG_WEAK_HASH if the hash algorithm is rejected by
 *          the active security profile for key signatures, and
 *          RNP_ERROR_DEPRECATED_ALGORITHM if the signing key algorithm is
 *          rejected.
 */
RNP_API rnp_result_t rnp_key_add_photo(rnp_key_handle_t key,
                                       const void *     photo,
                                       size_t           photo_size,
                                       const char *     hash,
                                       uint32_t         expiration,
                                       uint8_t          key_flags,
                                       bool             primary);

/* The following output hex encoded strings */

/**
 * @brief Get key's fingerprint as hex-encoded string.
 *
 * @param key key handle, should not be NULL
 * @param fprint pointer to the NULL-terminated string with hex-encoded fingerprint will be
 *        stored here. You must free it later using rnp_buffer_destroy function.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_get_fprint(rnp_key_handle_t key, char **fprint);

/**
 * @brief Get key's id as hex-encoded string
 *
 * @param key key handle, should not be NULL
 * @param keyid pointer to the NULL-terminated string with hex-encoded key id will be
 *        stored here. You must free it later using rnp_buffer_destroy function.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_get_keyid(rnp_key_handle_t key, char **keyid);

/**
 * @brief Get key's grip as hex-encoded string
 *
 * @param key key handle, should not be NULL
 * @param grip pointer to the NULL-terminated string with hex-encoded key grip will be
 *        stored here. You must free it later using rnp_buffer_destroy function.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_get_grip(rnp_key_handle_t key, char **grip);

/**
 * @brief Get primary's key grip for the subkey, if available.
 *
 * @param key key handle, should not be NULL
 * @param grip pointer to the NULL-terminated string with hex-encoded key grip or NULL will be
 *        stored here, depending whether primary key is available or not.
 *        You must free it later using rnp_buffer_destroy function.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_get_primary_grip(rnp_key_handle_t key, char **grip);

/**
 * @brief Get primary's key fingerprint for the subkey, if available.
 *
 * @param key subkey handle, should not be NULL
 * @param grip pointer to the NULL-terminated string with hex-encoded key fingerprint or NULL
 *             will be stored here, depending whether primary key is available or not. You must
 *             free it later using rnp_buffer_destroy function.
 * @return RNP_SUCCESS on success, RNP_BAD_PARAMETERS if not a subkey, or other error code
 *         on failure.
 */
RNP_API rnp_result_t rnp_key_get_primary_fprint(rnp_key_handle_t key, char **fprint);

/**
 * @brief Check whether certain usage type is allowed for the key.
 *
 * @param key key handle, should not be NULL
 * @param usage string describing the key usage. For the list of allowed values see the
 *              rnp_op_generate_add_usage() function description.
 * @param result function result will be stored here. Could not be NULL.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_allows_usage(rnp_key_handle_t key,
                                          const char *     usage,
                                          bool *           result);

/**
 * @brief Get the key's creation time.
 *
 * @param key key handle, should not be NULL.
 * @param result creation time will be stored here. Cannot be NULL.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_get_creation(rnp_key_handle_t key, uint32_t *result);

/**
 * @brief Get the key's expiration time in seconds.
 *        Note: 0 means that the key doesn't expire.
 *
 * @param key key handle, should not be NULL
 * @param result expiration time will be stored here. Could not be NULL.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_get_expiration(rnp_key_handle_t key, uint32_t *result);

/**
 * @brief Set the key's expiration time in seconds.
 *        Note: this will require re-signing, which requires availability of the secret key (or
 *        secret primary key for the subkey). If the secret key is locked then may ask for
 *        key's password via FFI callback.
 *
 * @param key key's handle.
 * @param expiry expiration time in seconds (or 0 if key doesn't expire). Please note that it
 *               is calculated from the key creation time, not from the current time.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_set_expiration(rnp_key_handle_t key, uint32_t expiry);

/**
 * @brief Check whether public key is valid. This includes checks of the self-signatures,
 *        expiration times, revocations and so on.
 *        Note: it doesn't take in account secret key, if it is available.
 *
 * @param key key's handle.
 * @param result on success true or false will be stored here. Cannot be NULL.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_is_valid(rnp_key_handle_t key, bool *result);

/**
 * @brief Get the timestamp till which key can be considered as valid for normal key
 *        usage as of the current time.
 *        "Valid" here means that the key is not expired or revoked and its self-
 *        certification (or subkey binding) is valid; it does not mean that
 *        historical data encrypted or signed before a revocation cannot be processed.
 *        A key with a compromised-key revocation, or a key which was never valid,
 *        reports zero; another revocation reports the revocation time (or the
 *        expiration time if it is earlier). For a subkey the primary key's validity
 *        time is also checked.
 *        Note: this API reports a single validity window, from key creation until the
 *        returned timestamp, and is not suitable for deciding whether a key was valid
 *        at an arbitrary past time.
 *        While in OpenPGP key creation and expiration times are 32-bit, their sum may overflow
 *        32 bits, so rnp_key_valid_till64 function should be used.
 *        In case of 32 bit overflow result will be set to the UINT32_MAX - 1.
 * @param key key's handle.
 * @param result on success timestamp will be stored here. If key doesn't expire then maximum
 *               value (UINT32_MAX or UINT64_MAX) will be stored here. If key was never valid
 *               then zero value will be stored here.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_valid_till(rnp_key_handle_t key, uint32_t *result);
RNP_API rnp_result_t rnp_key_valid_till64(rnp_key_handle_t key, uint64_t *result);

/**
 * @brief Check whether key is revoked.
 *
 * @param key key handle, should not be NULL
 * @param result on success result will be stored here. Could not be NULL.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_is_revoked(rnp_key_handle_t key, bool *result);

/**
 * @brief Get textual description of the key's revocation reason (if any)
 *
 * @param key key handle, should not be NULL
 * @param result on success pointer to the NULL-terminated string will be stored here.
 *               You must free it later using rnp_buffer_destroy() function.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_get_revocation_reason(rnp_key_handle_t key, char **result);

/**
 * @brief Check whether revoked key was superseded by other key.
 *
 * @param key key handle, should not be NULL
 * @param result on success result will be stored here. Could not be NULL.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_is_superseded(rnp_key_handle_t key, bool *result);

/**
 * @brief Check whether revoked key's material was compromised.
 *
 * @param key key handle, should not be NULL
 * @param result on success result will be stored here. Could not be NULL.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_is_compromised(rnp_key_handle_t key, bool *result);

/**
 * @brief Check whether revoked key was retired.
 *
 * @param key key handle, should not be NULL
 * @param result on success result will be stored here. Could not be NULL.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_is_retired(rnp_key_handle_t key, bool *result);

/**
 * @brief Check whether key is expired.
 *        Note: while expired key cannot be used to generate new signatures or encrypt to, it
 *        still could be used to check older signatures/decrypt previously encrypted data.
 *
 * @param key key handle, should not be NULL.
 * @param result on success result will be stored here. True means that key is expired and is
 *               not usable and false otherwise.
 * @return RNP_SUCCESS or error code on failure.
 */
RNP_API rnp_result_t rnp_key_is_expired(rnp_key_handle_t key, bool *result);

/** check if a key is currently locked
 *
 *  @param key
 *  @param result pointer to hold the result. This will be set to true if
 *         the key is currently locked, or false otherwise. Must not be NULL.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is NULL, or
 *          RNP_ERROR_NO_SUITABLE_KEY if the key does not have a secret part.
 **/
RNP_API rnp_result_t rnp_key_is_locked(rnp_key_handle_t key, bool *result);

/**
 * @brief Get type of protection, used for secret key data.
 *
 * @param key key handle, cannot be NULL and should have secret part (see function
 *            rnp_key_have_secret()).
 * @param type on success protection type will be stored here. Cannot be NULL.
 *             Must be freed by caller via rnp_buffer_destroy() call.
 *             Currently defined values are:
 *             - "None" : secret key data is stored in plaintext.
 *             - "Encrypted" : secret key data is encrypted, using just CRC as integrity
 *                 protection.
 *             - "Encrypted-Hashed" : secret key data is encrypted, using the SHA1 hash as
 *                 an integrity protection.
 *             - "AEAD-encrypted" : secret key data is encrypted using an AEAD algorithm
 *                 with built-in integrity protection. (only available when built with
 *                 crypto-refresh support: RNP_CRYPTO_REFRESH)
 *             - "GPG-None" : secret key data is not available at all (this would happen if
 *                 secret key is exported from GnuPG via --export-secret-subkeys)
 *             - "GPG-Smartcard" : secret key data is stored on smartcard by GnuPG, so is not
 *                 available
 *             - "Unknown" : key protection type is unknown, so secret key data is not
 *                 available
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or type is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the key does not have a secret part.
 */
RNP_API rnp_result_t rnp_key_get_protection_type(rnp_key_handle_t key, char **type);

/**
 * @brief Get mode in which secret key data is encrypted.
 *
 * @param key key handle, cannot be NULL and should have secret part (see function
 *            rnp_key_have_secret()).
 * @param mode on success secret key protection mode name will be stored here. Cannot be NULL.
 *             Must be freed by caller via rnp_buffer_destroy() call.
 *             Currently defined values are:
 *             - "None" : secret key data is not encrypted at all
 *             - "Unknown" : it is not known how secret key data is encrypted, so there is no
 *                 way to unlock/unprotect the key.
 *             - "CFB" : secret key data is encrypted in CFB mode, using the password
 *             - "CBC" : secret key data is encrypted in CBC mode, using the password
 *                       (only for G10 keys)
 *             - "OCB" : secret key data is encrypted in OCB mode, using the password
 *                       (only for G10 keys)
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or mode is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the key does not have a secret part.
 */
RNP_API rnp_result_t rnp_key_get_protection_mode(rnp_key_handle_t key, char **mode);

/**
 * @brief Get cipher, used to encrypt secret key data.
 *        Note: this call will return an error if secret key data is not available or secret
 *        key is not encrypted.
 *
 * @param key key handle, cannot be NULL and should have secret part.
 * @param cipher on success cipher name will be stored here. See
 *               rnp_op_generate_set_protection_cipher for possible values. Cannot be NULL.
 *               Must be freed by caller via rnp_buffer_destroy() call.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or cipher is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the key does not have a secret part or the secret key
 *         data is not encrypted.
 */
RNP_API rnp_result_t rnp_key_get_protection_cipher(rnp_key_handle_t key, char **cipher);

/**
 * @brief Get hash, used to derive secret key data encrypting key from the password.
 *        Note: this call will return an error if secret key data is not available or secret
 *        key is not encrypted.
 * @param key key handle, cannot be NULL and should have secret part.
 * @param hash on success hash name will be stored here. See rnp_op_generate_set_hash() for the
 *             whole list of possible values. Cannot be NULL.
 *             Must be freed by caller via rnp_buffer_destroy() call.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or hash is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the key does not have a secret part or the secret key
 *         data is not encrypted.
 */
RNP_API rnp_result_t rnp_key_get_protection_hash(rnp_key_handle_t key, char **hash);

/**
 * @brief Get number of iterations used to derive encrypting key from password, using the hash
 *        function.
 *        Note: this call will return an error if secret key data is not available or secret
 *        key is not encrypted.
 *
 * @param key key handle, cannot be NULL and should have secret part.
 * @param iterations on success number of iterations will be stored here. Cannot be NULL.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or iterations is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the key does not have a secret part or the secret key
 *         data is not encrypted.
 */
RNP_API rnp_result_t rnp_key_get_protection_iterations(rnp_key_handle_t key,
                                                       size_t *         iterations);

/** lock the key
 *
 *  A locked key does not have the secret key material immediately
 *  available for use. A locked and protected (aka encrypted) key
 *  is safely encrypted in memory and requires a password for
 *  performing any operations involving the secret key material.
 *
 *  Generally lock/unlock are not useful for unencrypted (not protected) keys.
 *
 *  @param key
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key is NULL,
 *          RNP_ERROR_NO_SUITABLE_KEY if the key does not have a secret part, or
 *          RNP_ERROR_GENERIC if the secret key material could not be locked.
 **/
RNP_API rnp_result_t rnp_key_lock(rnp_key_handle_t key);

/** unlock the key
 *
 *  An unlocked key has unencrypted secret key material available for use
 *  without a password.
 *
 *  Generally lock/unlock are not useful for unencrypted (not protected) keys.
 *
 *  @param key
 *  @param password the existing password to unlock the key. If non-NULL it is used as-is
 *         and takes precedence over the password provider. If NULL, the password provider
 *         is used to retrieve the existing password.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key is NULL,
 *          RNP_ERROR_NO_SUITABLE_KEY if the key does not have a secret part,
 *          RNP_ERROR_KEY_ON_TOKEN if the key is on a hardware token or TPM, or
 *          RNP_ERROR_BAD_PASSWORD if the key could not be unlocked (including when the
 *          provider is not configured or does not provide the password).
 **/
RNP_API rnp_result_t rnp_key_unlock(rnp_key_handle_t key, const char *password);

/** check if a key is currently protected
 *
 *  A protected key is one that is encrypted and can be safely held in memory
 *  and locked/unlocked as needed.
 *
 *  @param key
 *  @param result pointer to hold the result. This will be set to true if
 *         the key is currently protected, or false otherwise. Must not be NULL.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is NULL, or
 *          RNP_ERROR_NO_SUITABLE_KEY if the key does not have a secret part.
 **/
RNP_API rnp_result_t rnp_key_is_protected(rnp_key_handle_t key, bool *result);

/** validate the key material of a key
 *
 *  Checks that the key parameters are internally consistent. If the key has
 *  unlocked secret key material, the secret material is also checked to
 *  correspond to the public key material.
 *
 *  @param key key handle, cannot be NULL.
 *  @param result pointer to hold the result. This will be set to true if the
 *         key material is valid, or false otherwise. Must not be NULL.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is NULL, or
 *          RNP_ERROR_NO_SUITABLE_KEY if the key has no key material.
 **/
RNP_API rnp_result_t rnp_key_validate_material(rnp_key_handle_t key, bool *result);

/** protect the key
 *
 *  This can be used to set a new password on a key or to protect an unprotected
 *  key.
 *
 *  Note that the only required parameter is "password".
 *
 *  The "password" argument is the NEW password and is used exactly as supplied: the
 *  password provider is never consulted for it. If the key is currently encrypted, its
 *  EXISTING password is retrieved through the password provider to decrypt it before
 *  re-protecting (with the "unlock" callback context).
 *
 *  @param key
 *  @param password the new password to encrypt/re-encrypt the key with.
 *         Must not be NULL; the password provider is not used for it.
 *  @param cipher the cipher (AES256, etc) used to encrypt the key. May be NULL,
 *         in which case a default will be used.
 *  @param cipher_mode the cipher mode (CFB, CBC, OCB). This parameter is not
 *         well supported currently and is mostly relevant for G10.
 *         May be NULL.
 *  @param hash the hash algorithm (SHA512, etc) used for the String-to-Key key
 *         derivation. May be NULL, in which case a default will be used.
 *  @param iterations the number of iterations used for the String-to-Key key
 *         derivation. Use 0 to select a reasonable default.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or password is NULL,
 *          RNP_ERROR_BAD_PARAMETERS if the cipher, cipher mode or hash is not known,
 *          RNP_ERROR_NO_SUITABLE_KEY if the key does not have a secret part,
 *          RNP_ERROR_KEY_ON_TOKEN if the key is on a hardware token or TPM, or
 *          RNP_ERROR_GENERIC if the secret key could not be decrypted or protected.
 **/
RNP_API rnp_result_t rnp_key_protect(rnp_key_handle_t handle,
                                     const char *     password,
                                     const char *     cipher,
                                     const char *     cipher_mode,
                                     const char *     hash,
                                     size_t           iterations);

/**
 * @brief Extended key protection parameters, allowing the caller to opt into
 *        Argon2 S2K and AEAD encryption of the secret key material.
 *
 *  Pass a pointer to this struct to rnp_key_protect_ex(). Any field may be
 *  NULL / 0 to take the default, except that selecting "Argon2" for s2k_type
 *  implies AEAD usage (per RFC 9580 §5.13.2 / the OpenPGP crypto refresh),
 *  so aead_alg must also be set or defaulted.
 *
 *  S2K type strings: "Simple", "Salted", "Iterated and salted" (default),
 *  "Argon2". Argon2 requires ENABLE_CRYPTO_REFRESH at build time; on builds
 *  without it, rnp_key_protect_ex() returns RNP_ERROR_NOT_SUPPORTED.
 */
#ifndef RNP_PROTECTION_PARAMS_T_DEFINED
#define RNP_PROTECTION_PARAMS_T_DEFINED
typedef struct rnp_protection_params_t {
    const char *cipher;      /**< Symmetric cipher, e.g. "AES256". NULL = default. */
    const char *cipher_mode; /**< Block cipher mode, e.g. "CFB". NULL = default.
                                  Ignored when aead_alg is set. */
    const char *hash;        /**< Hash for S2K, e.g. "SHA256". NULL = default.
                                  Not used with Argon2. */
    size_t iterations;       /**< Iteration count for iterated-and-salted S2K.
                                  0 = lib default. Ignored for Argon2. */
    const char *s2k_type;    /**< "Simple", "Salted", "Iterated and salted",
                                  "Argon2". NULL = "Iterated and salted". */
    const char *aead_alg;    /**< AEAD algorithm for v6 secret keys, e.g. "OCB",
                                  "EAX". NULL = no AEAD (CFB instead). Required
                                  when s2k_type = "Argon2". */
    size_t argon2_t;         /**< Argon2 time parameter (1-4 typical). 0 = default. */
    size_t argon2_p;         /**< Argon2 parallelism (lanes). 0 = default. */
    size_t argon2_m_kib;     /**< Argon2 memory in KiB. 0 = default. */
                             /**< Defaults (RFC 9106 recommended option 2):
                                  t=3, p=4, m=64 MiB (2^16 KiB). */
} rnp_protection_params_t;
#endif

/**
 * @brief Protect (encrypt) a secret key with the extended parameter set.
 *
 *  Like rnp_key_protect(), but allows selecting Argon2 S2K and AEAD
 *  encryption of the secret-key material (RFC 9580 crypto refresh).
 *  Callers who want the defaults of rnp_key_protect() should keep using it;
 *  this function is for callers that need fine-grained control.
 *
 *  If the key is currently encrypted, it is first decrypted using its existing
 *  password obtained from the FFI password provider (with the "unlock" callback
 *  context). The "password" argument is the new password and is never obtained from the
 *  provider. If params is NULL, behaves like rnp_key_protect()
 *  with all-NULL string parameters.
 *
 *  @param handle secret key handle, cannot be NULL.
 *  @param password new password, cannot be NULL (RNP_ERROR_NULL_POINTER is returned).
 *  @param params protection parameters, may be NULL for defaults.
 *  @return RNP_SUCCESS on success. RNP_ERROR_NOT_SUPPORTED if Argon2 was
 *          requested but the library was built without ENABLE_CRYPTO_REFRESH.
 *          RNP_ERROR_BAD_PARAMETERS for invalid algorithm names or
 *          inconsistent parameter combinations.
 */
RNP_API rnp_result_t rnp_key_protect_ex(rnp_key_handle_t               handle,
                                        const char *                   password,
                                        const rnp_protection_params_t *params);

/** unprotect the key
 *
 *  This removes the encryption from the key.
 *
 *  @param key
 *  @param password the existing password to decrypt the key with. If non-NULL it is used
 *         as-is and takes precedence over the password provider. If NULL, the password
 *         provider is used to retrieve the existing password.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key is NULL,
 *          RNP_ERROR_NO_SUITABLE_KEY if the key does not have a secret part,
 *          RNP_ERROR_KEY_ON_TOKEN if the key is on a hardware token or TPM, or
 *          RNP_ERROR_BAD_PASSWORD if the key could not be unprotected.
 **/
RNP_API rnp_result_t rnp_key_unprotect(rnp_key_handle_t key, const char *password);

/** @brief Split a passphrase into M-of-N shares for key protection.
 *
 *  The passphrase is encoded in a fixed-size Shamir secret-sharing package
 *  over GF(256) and split into `shares` share documents, any `threshold` of
 *  which reconstruct the passphrase.  Fewer than `threshold` shares reveal no
 *  information about the passphrase.  Share documents carry a magic marker,
 *  version, a random set identifier, the threshold and total share count, the
 *  share index, the share value and a SHA-256 checksum; they never contain
 *  the passphrase or any data derived from the key.  Splitting and
 *  reconstruction are performed in constant time with respect to the secret
 *  and the reconstructed passphrase is wiped from internal buffers after use.
 *
 *  Each share may optionally be encrypted with its own passphrase using
 *  AES-256-CFB with an iterated-and-salted SHA-256 S2K.  The share passphrase
 *  protects the share file only; share files never contain the passphrase.
 *
 *  The share document format is described in docs/passphrase-splitting.adoc.
 *
 *  @param passphrase the passphrase to split, a NUL-terminated string of
 *         1 to 255 bytes.  Cannot be NULL or empty.
 *  @param shares total number of shares to generate, 2 to 255 inclusive.
 *  @param threshold number of shares required to reconstruct, 2 to `shares`
 *         inclusive.
 *  @param share_passphrases optional array of `shares` entries giving the
 *         passphrase protecting each share in index order.  Pass NULL to
 *         create unprotected shares, or store NULL or an empty string in an
 *         entry to leave that share unprotected.
 *  @param out_shares on success receives an array of `shares` newly allocated
 *         share documents.  Each string and the array itself must be
 *         released with rnp_passphrase_shares_destroy() (or each string with
 *         rnp_buffer_destroy() and the array with free()).  Cannot be NULL.
 *  @param out_count receives the number of generated shares.  Cannot be NULL.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if a required
 *          pointer is NULL, RNP_ERROR_BAD_PARAMETERS for an empty or oversized
 *          passphrase, invalid share/threshold counts, or an invalid
 *          share_passphrases array.
 */
RNP_API rnp_result_t rnp_passphrase_split(const char *       passphrase,
                                          size_t             shares,
                                          size_t             threshold,
                                          const char *const *share_passphrases,
                                          char ***           out_shares,
                                          size_t *           out_count);

/** @brief Reconstruct a passphrase from M-of-N shares.
 *
 *  Each entry of `shares` is a share document produced by
 *  rnp_passphrase_split().  A duplicate share index, shares from different
 *  sets, or shares with inconsistent parameters are rejected.  At least the
 *  threshold number of shares must be supplied.  Reconstruction is performed
 *  in constant time with respect to the secret and the combined passphrase is
 *  wiped from internal buffers after use.
 *
 *  @param shares array of share document strings, cannot be NULL.
 *  @param share_passphrases optional array of `count` entries giving the
 *         passphrase for each share in the same order as `shares`.  Pass NULL
 *         when all shares are unprotected.  For an unencrypted share the
 *         corresponding entry is ignored; for an encrypted share it must be
 *         supplied.
 *  @param count number of shares, must be at least the threshold.  Cannot be
 *         zero.
 *  @param passphrase on success receives the reconstructed passphrase as a
 *         NUL-terminated string.  The caller must clear it with
 *         rnp_buffer_clear() and release it with rnp_buffer_destroy().
 *         Cannot be NULL.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if a required
 *          pointer is NULL, RNP_ERROR_NOT_ENOUGH_DATA if fewer than the
 *          threshold number of shares were supplied, RNP_ERROR_BAD_PARAMETERS
 *          for duplicate shares, shares from different sets, mismatched
 *          share parameters, or a mismatched share_passphrases array,
 *          RNP_ERROR_BAD_PASSWORD when an encrypted share is missing its
 *          passphrase or its passphrase is wrong, and RNP_ERROR_BAD_FORMAT
 *          when a share document is malformed or its checksum does not match.
 */
RNP_API rnp_result_t rnp_passphrase_reconstruct(const char *const *shares,
                                                const char *const *share_passphrases,
                                                size_t             count,
                                                char **            passphrase);

/** @brief Release an array of share documents returned by
 *         rnp_passphrase_split().
 *
 *  Clears and frees every string in `shares` and then frees the array.
 *  Safe to call with NULL or a zero count.
 *
 *  @param shares array returned through rnp_passphrase_split(), may be NULL.
 *  @param count number of entries in `shares`.
 */
RNP_API void rnp_passphrase_shares_destroy(char **shares, size_t count);

/**
 * @brief Check whether key is primary key.
 *
 * @param key key handle, cannot be NULL.
 * @param result true or false will be stored here on success.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is NULL, or
 *         RNP_ERROR_NO_SUITABLE_KEY if this cannot be determined for a G10 secret key.
 */
RNP_API rnp_result_t rnp_key_is_primary(rnp_key_handle_t key, bool *result);

/**
 * @brief Check whether key is subkey.
 *
 * @param key key handle, cannot be NULL.
 * @param result true or false will be stored here on success.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is NULL, or
 *         RNP_ERROR_NO_SUITABLE_KEY if this cannot be determined for a G10 secret key.
 */
RNP_API rnp_result_t rnp_key_is_sub(rnp_key_handle_t key, bool *result);

/**
 * @brief Check whether key has secret part.
 *
 * @param key key handle, cannot be NULL.
 * @param result true will be stored here on success, or false otherwise.
 * @return RNP_SUCCESS on success, or RNP_ERROR_NULL_POINTER if key or result is NULL.
 */
RNP_API rnp_result_t rnp_key_have_secret(rnp_key_handle_t key, bool *result);

/**
 * @brief Check whether key has public part. Generally all keys would have public part.
 *
 * @param key key handle, cannot be NULL.
 * @param result true will be stored here on success, or false otherwise.
 * @return RNP_SUCCESS on success, or RNP_ERROR_NULL_POINTER if key or result is NULL.
 */
RNP_API rnp_result_t rnp_key_have_public(rnp_key_handle_t key, bool *result);

/**
 * @brief Mark or unmark a key as external.
 *
 * A key marked as external has its secret-key operations delegated to callbacks
 * registered on the ffi object instead of secret key material held by rnp:
 * signing to the callback registered with rnp_ffi_set_external_signer(), and
 * public-key decryption to the callback registered with
 * rnp_ffi_set_external_decryptor(). The key must still be known with its public
 * material (for example a public key imported into the keyring); a secret key part
 * is not required. For signing the callback receives the hash and public parameters
 * and returns the raw signature, which rnp writes into a normal signature packet;
 * supported for data signing operations (rnp_op_sign_create(),
 * rnp_op_sign_detached_create(), rnp_op_sign_cleartext_create() and
 * encrypt-and-sign). For decryption the callback receives the encrypted session-key
 * material from the PKESK and returns the decrypted session-key block; see
 * rnp_external_decryptor_cb().
 * The flag is kept only in memory in this ffi keyring; it is not stored in the key
 * packets, is not exported, and is lost when the keyring is unloaded or the ffi object
 * is destroyed.
 *
 * @param key key handle, cannot be NULL.
 * @param external true to mark the key as external, false to clear the marker.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key is NULL, or
 *         RNP_ERROR_NO_SUITABLE_KEY if the handle does not reference a key.
 */
RNP_API rnp_result_t rnp_key_set_external(rnp_key_handle_t key, bool external);

/**
 * @brief Check whether a key is marked as external.
 *
 * @param key key handle, cannot be NULL.
 * @param result true if the key is marked as external, false otherwise.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is NULL, or
 *         RNP_ERROR_NO_SUITABLE_KEY if the handle does not reference a key.
 */
RNP_API rnp_result_t rnp_key_is_external(rnp_key_handle_t key, bool *result);

/**
 * @brief Configure the PKCS#11 module used for PKCS#11-backed keys.
 *
 * The module is a PKCS#11 shared library loaded at runtime, so builds need no
 * PKCS#11 development dependency. The setting is process-wide. Keys are bound
 * to token objects with rnp_key_set_pkcs11(); private-key operations for those
 * keys are then performed on the token after logging in with the PIN obtained
 * from the password provider registered with rnp_ffi_set_pass_provider().
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param module_path path to the PKCS#11 module, or NULL (or an empty string) to
 *        clear the configuration.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi is NULL, or
 *         RNP_ERROR_NOT_SUPPORTED if the module could not be loaded.
 */
RNP_API rnp_result_t rnp_ffi_set_pkcs11_module(rnp_ffi_t ffi, const char *module_path);

/**
 * @brief Bind a key to a PKCS#11 token object.
 *
 * The key's public material must be known to rnp (for example, a public key
 * imported into the keyring). The PKCS#11 URI (RFC 7512) selects the token and
 * key object; the `token`, `object` (CKA_LABEL) and `id` (CKA_ID) attributes are
 * recognised, and at least `object` or `id` must be present. Signing operations
 * (RSA PKCS#1 v1.5, ECDSA and EdDSA for Ed25519 and Ed448) and PKESK
 * decryption (RSA, ECDH over NIST and Brainpool curves or Curve25519 and
 * Curve448, and RFC 9580 X25519 and X448) are delegated to the token. EdDSA
 * signing uses CKM_EDDSA; the ECDH and X25519/X448 operations use
 * CKM_ECDH1_DERIVE, with Montgomery-curve keys stored as CKK_EC_MONTGOMERY key
 * objects. The PIN is requested through the password provider with operation
 * "sign" or "decrypt".
 *
 * OpenPGP composite post-quantum keys (ML-DSA+EdDSA/ECDSA and
 * ML-KEM+X25519/X448/ECDH) are bound with a two-component binding: two
 * components separated by whitespace, the classical half first and the
 * post-quantum half second. Each component is either a PKCS#11 URI or the
 * literal "software", which performs that half of the operation with the key's
 * local secret material; at least one component must be a PKCS#11 URI. For
 * example:
 *
 *   "pkcs11:token=t;object=ml-dsa-classical;id=%01
 *    pkcs11:token=t;object=ml-dsa-65;id=%02"
 *
 * signs the classical half with the first object and the ML-DSA half with the
 * second, while "software pkcs11:token=t;object=ml-dsa-65;id=%02" keeps the
 * classical half in software. A composite key requires this two-component
 * form; a single URI is rejected for composite keys. The ML-DSA half is signed
 * on a CKK_ML_DSA object with CKM_ML_DSA, and the ML-KEM half is decapsulated
 * on a CKK_ML_KEM object with CKM_ML_KEM via C_DecapsulateKey; the token
 * object's CKA_KEY_TYPE and CKA_PARAMETER_SET must match the key algorithm.
 * The classical half uses the usual Ed25519/Ed448, ECDSA or ECDH token
 * operations. The PIN is requested once per operation and reused for both
 * component sessions.
 *
 * The binding is kept only in memory in this ffi keyring; it is not stored in
 * the key packets, is not exported, and is lost when the keyring is unloaded or
 * the ffi object is destroyed.
 *
 * @param key key handle, cannot be NULL.
 * @param pkcs11_uri PKCS#11 URI ("pkcs11:...") for a classical key, a
 *        two-component composite binding for a post-quantum key, or NULL (or an
 *        empty string) to remove the binding.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key is NULL,
 *         RNP_ERROR_NO_SUITABLE_KEY if the handle does not reference a key, or
 *         RNP_ERROR_BAD_PARAMETERS if the URI or binding is not valid for the
 *         key algorithm.
 */
RNP_API rnp_result_t rnp_key_set_pkcs11(rnp_key_handle_t key, const char *pkcs11_uri);

/**
 * @brief Check whether a key is bound to a PKCS#11 token object.
 *
 * For a composite post-quantum key the result is true when the key has a
 * composite PKCS#11 binding (at least one half is on a token; the other half
 * may be bound as "software").
 *
 * @param key key handle, cannot be NULL.
 * @param result true if the key is bound with rnp_key_set_pkcs11(), false
 *        otherwise.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is
 *         NULL, or RNP_ERROR_NO_SUITABLE_KEY if the handle does not reference a
 *         key.
 */
RNP_API rnp_result_t rnp_key_is_on_pkcs11(rnp_key_handle_t key, bool *result);

/**
 * @brief Return the PKCS#11 binding of a key as JSON.
 *
 * The JSON object has the fields "protection" ("PKCS#11"), "uri" (the bound
 * PKCS#11 URI), "token", "object" and "id" (the URI path attributes; empty
 * strings when the URI does not set them; "id" is lowercase hex).
 *
 * For a composite post-quantum key the JSON object has "protection", "uri"
 * (the full two-component binding), "composite" (true), and the nested
 * objects "classical" and "post-quantum". Each nested object has "software"
 * (true when that half uses local secret material), "uri" (the component URI,
 * empty when software), "token", "object" and "id".
 *
 * @param key key handle, cannot be NULL.
 * @param result pointer to the allocated JSON string; the caller must free it
 *        with rnp_buffer_destroy().
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is
 *         NULL, or RNP_ERROR_NO_SUITABLE_KEY if the key is not bound to a
 *         PKCS#11 token.
 */
RNP_API rnp_result_t rnp_key_get_pkcs11_info(rnp_key_handle_t key, char **result);

/**
 * @brief Configure the TPM 2.0 TCTI used for TPM-backed keys.
 *
 * TPM support is an optional build feature (ENABLE_TPM, off by default). The
 * TCTI string selects the transport to the TPM: for example
 * "device:/dev/tpmrm0" for a Linux TPM device, "swtpm:host=127.0.0.1,port=2321"
 * for a software TPM, or NULL/empty to let the TCTI loader select the default
 * device. The setting is process-wide. TPM-backed keys are created with
 * rnp_generate_key_tpm(); private-key operations for those keys are performed
 * by the TPM after authorizing with the auth value obtained from the password
 * provider registered with rnp_ffi_set_pass_provider().
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param tcti TCTI configuration string, or NULL (or an empty string) for the
 *        default TCTI.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi is NULL,
 *         RNP_ERROR_NOT_SUPPORTED if the library was built without ENABLE_TPM,
 *         or RNP_ERROR_KEY_ON_TOKEN if the TPM cannot be reached with the
 *         configuration.
 */
RNP_API rnp_result_t rnp_ffi_set_tpm_tcti(rnp_ffi_t ffi, const char *tcti);

/**
 * @brief Generate a TPM-backed OpenPGP primary key (RSA).
 *
 * The key pair is generated inside the TPM with the fixedTPM, fixedParent and
 * sensitiveDataOrigin attributes (a non-migratable key where the TPM supports
 * it). The storage parent and the key object are made persistent; the OpenPGP
 * secret key stored in the keyring is a stub holding the persistent TPM handles
 * and the public key material, so the public key exports and verifies normally
 * and the keyring can be saved and reloaded. Signing and PKESK decryption are
 * performed by the TPM with the auth value requested from the password provider
 * (operation "sign" or "decrypt"). The generated primary key can sign, certify
 * and encrypt.
 *
 * A missing or unreachable TPM fails with RNP_ERROR_KEY_ON_TOKEN; a wrong auth
 * value fails with RNP_ERROR_BAD_PASSWORD.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param userid user ID to certify, cannot be NULL.
 * @param bits RSA key size in bits: 2048, 3072 or 4096; 0 selects 2048.
 * @param auth TPM object auth value, or NULL/empty for an object with an empty
 *        auth value.
 * @param key on success the generated key handle is stored here; the caller
 *        must destroy it with rnp_key_handle_destroy().
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi, userid or key
 *         is NULL, RNP_ERROR_BAD_PARAMETERS for invalid arguments,
 *         RNP_ERROR_NOT_SUPPORTED if the library was built without ENABLE_TPM,
 *         RNP_ERROR_KEY_ON_TOKEN if the TPM is missing or unreachable, or
 *         another error code on failure.
 */
RNP_API rnp_result_t rnp_generate_key_tpm(
  rnp_ffi_t ffi, const char *userid, uint32_t bits, const char *auth, rnp_key_handle_t *key);

/**
 * @brief Generate a TPM-backed OpenPGP primary key with an explicit algorithm.
 *
 * Extends rnp_generate_key_tpm() with algorithm selection and optional TPM
 * policy authorization. Supported algorithms are "RSA" (the default when alg
 * is NULL or empty) and "ECDSA". ECDSA keys are generated on the NIST P-256
 * (default), NIST P-384 or NIST P-521 curves and include a TPM-backed ECDH
 * encryption subkey on the same curve; the returned handle refers to the
 * ECDSA primary key. Unsupported algorithms (for example ECDH as a primary
 * algorithm, EdDSA, Ed25519, Ed448, X25519, X448, SM2, DSA and ElGamal) fail
 * with RNP_ERROR_NOT_SUPPORTED, as do non-NIST ECC curves; a curve name that
 * is not known at all fails with RNP_ERROR_BAD_PARAMETERS.
 *
 * When policy is NULL or empty the key is authorized by its user auth value
 * obtained from the password provider, exactly like rnp_generate_key_tpm().
 * When policy is a JSON policy configuration the key objects are created with
 * the corresponding TPM authPolicy and without userWithAuth, so every
 * operation must satisfy the policy. The policy JSON is an object with a
 * non-empty "steps" array, replayed in order at creation (trial session) and
 * at each signing/decryption operation (policy session):
 *
 *   - {"type": "auth-value"} — TPM2_PolicyAuthValue: authorize with the key's
 *     auth value (requested from the password provider like a user-auth key).
 *   - {"type": "password"} — TPM2_PolicyPassword: authorize with the key's
 *     auth value supplied as a policy password.
 *   - {"type": "command-code", "command": "sign"|"rsa-decrypt"|"ecdh-zgen"}
 *     — TPM2_PolicyCommandCode: restrict the key to the given TPM command.
 *   - {"type": "pcr", "hash": "sha1"|"sha256"|"sha384"|"sha512", "pcr": 0..23,
 *     "digest": "<hex>"} — TPM2_PolicyPCR: bind the policy to the selected
 *     PCR's current value (hash selects the PCR bank and defaults to
 *     "sha256"; digest is an optional expected digest of the selected PCR
 *     values as 64 hex characters, matching the SHA-256 policy session auth
 *     hash).
 *
 * The policy configuration is stored in the TPM secret key stub, so the
 * keyring can be saved and reloaded; a key created without a policy keeps the
 * version 1 stub format.
 *
 * A missing or unreachable TPM fails with RNP_ERROR_KEY_ON_TOKEN; an invalid
 * policy configuration fails with RNP_ERROR_BAD_PARAMETERS; a wrong auth value
 * or an unsatisfied policy fails with RNP_ERROR_BAD_PASSWORD.
 *
 * @param ffi initialized FFI object, cannot be NULL.
 * @param userid user ID to certify, cannot be NULL.
 * @param alg key algorithm name: "RSA" (default) or "ECDSA".
 * @param bits RSA key size in bits for "RSA" (2048, 3072 or 4096; 0 selects
 *        2048); must be 0 for "ECDSA".
 * @param curve ECC curve name for "ECDSA" ("NIST P-256", "NIST P-384" or
 *        "NIST P-521"; NULL or empty selects "NIST P-256"); must be NULL or
 *        empty for "RSA".
 * @param auth TPM object auth value, or NULL/empty for an empty auth value.
 * @param policy TPM policy configuration JSON, or NULL/empty for user
 *        authorization.
 * @param key on success the generated primary key handle is stored here; the
 *        caller must destroy it with rnp_key_handle_destroy().
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if ffi, userid or key
 *         is NULL, RNP_ERROR_BAD_PARAMETERS for invalid arguments or policy,
 *         RNP_ERROR_NOT_SUPPORTED for an unsupported algorithm/curve or when
 *         the library was built without ENABLE_TPM, RNP_ERROR_KEY_ON_TOKEN if
 *         the TPM is missing or unreachable, or another error code on failure.
 */
RNP_API rnp_result_t rnp_generate_key_tpm_ex(rnp_ffi_t         ffi,
                                             const char *      userid,
                                             const char *      alg,
                                             uint32_t          bits,
                                             const char *      curve,
                                             const char *      auth,
                                             const char *      policy,
                                             rnp_key_handle_t *key);

/**
 * @brief Check whether a key is backed by a TPM 2.0 key object.
 *
 * @param key key handle, cannot be NULL.
 * @param result true if the key's secret key packet is a TPM stub created by
 *        rnp_generate_key_tpm(), false otherwise.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is
 *         NULL, or RNP_ERROR_NO_SUITABLE_KEY if the handle does not reference a
 *         key.
 */
RNP_API rnp_result_t rnp_key_is_tpm(rnp_key_handle_t key, bool *result);

/**
 * @brief Return the TPM binding of a key as JSON.
 *
 * The JSON object has the fields "protection" ("TPM"), "handle" (the persistent
 * TPM handle of the key object as lowercase hex), "parent" (the persistent
 * handle of its storage parent as lowercase hex) and "authorization" ("user"
 * for a key authorized by its user auth value, "policy" for a key authorized
 * by a TPM policy). Policy-authorized keys also have a "policy" object holding
 * the policy configuration, for example:
 *
 *     {
 *       "protection": "TPM",
 *       "handle": "81000001",
 *       "parent": "81000000",
 *       "authorization": "policy",
 *       "policy": {"steps": [{"type": "auth-value"}]}
 *     }
 *
 * @param key key handle, cannot be NULL.
 * @param result pointer to the allocated JSON string; the caller must free it
 *        with rnp_buffer_destroy().
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is
 *         NULL, or RNP_ERROR_NO_SUITABLE_KEY if the key is not TPM-backed.
 */
RNP_API rnp_result_t rnp_key_get_tpm_info(rnp_key_handle_t key, char **result);

/**
 * @brief Check whether the key's secret material is stored on a smartcard or other
 *        hardware token.
 *
 * GnuPG leaves a "stub" secret key in the keyring when a key is moved to an
 * OpenPGP smartcard (for example a YubiKey). Such a key has no secret material
 * available to rnp: signing and decryption fail with RNP_ERROR_KEY_ON_TOKEN
 * instead of "no suitable key", unless the key is marked as external and delegated
 * to an external signer or decryptor callback.
 *
 * @param key key handle, cannot be NULL.
 * @param result true if the key has a secret part whose secret material is stored on
 *        a hardware token, false otherwise (including when only the public key is
 *        available).
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is NULL, or
 *         RNP_ERROR_NO_SUITABLE_KEY if the handle does not reference a key.
 */
RNP_API rnp_result_t rnp_key_is_on_token(rnp_key_handle_t key, bool *result);

/**
 * @brief Get information about the hardware token holding the key's secret
 *        material, in JSON format.
 *
 * Currently the following fields are returned:
 *   - "protection": protection type, "GPG-Smartcard" for GnuPG smartcard stub keys
 *   - "serial": card serial number stored in the stub as an uppercase hex string
 *     (empty if the stub carries no serial number)
 *   - "serial length": length of the serial number in octets (at most 16)
 *
 * The key slot is not recorded in the stub: OpenPGP card keys are matched to the
 * card by their key grip.
 *
 * @param key key handle, cannot be NULL.
 * @param result on success the JSON string will be stored here. Must be freed by the
 *        caller via rnp_buffer_destroy().
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is NULL,
 *         or RNP_ERROR_NO_SUITABLE_KEY if the key has no secret part or its secret
 *         material is not stored on a hardware token.
 */
RNP_API rnp_result_t rnp_key_get_token_info(rnp_key_handle_t key, char **result);

/**
 * @brief Open an OpenPGP smartcard (hardware token) for management operations.
 *
 * The token handle addresses the card directly over PC/SC and provides the card
 * lifecycle operations of the OpenPGP smartcard application: status and retry
 * counters, PIN changes and resets, PIN KDF configuration and a factory reset.
 * Signing and decryption continue to be invoked through key handles of smartcard
 * stub keys (see rnp_key_is_on_token()).
 *
 * @param ffi the ffi object, cannot be NULL.
 * @param serial card serial as a hexadecimal string (16 octets, as reported in
 *        the "serial" field of rnp_key_get_token_info()), or NULL (or an empty
 *        string) to open the first connected OpenPGP card.
 * @param token on success the token handle will be stored here. Must be
 *        destroyed with rnp_token_destroy().
 * @return RNP_SUCCESS on success; RNP_ERROR_NULL_POINTER if ffi or token is
 *         NULL; RNP_ERROR_BAD_PARAMETERS if serial is not a valid serial;
 *         RNP_ERROR_NOT_FOUND if no matching card is present; or
 *         RNP_ERROR_NOT_SUPPORTED if PC/SC support is not available.
 */
RNP_API rnp_result_t rnp_token_open(rnp_ffi_t ffi, const char *serial, rnp_token_t *token);

/**
 * @brief Destroy a token handle.
 *
 * The handle only references the card: destroying it does not reset or
 * disconnect the card state in any permanent way.
 *
 * @param token token handle, cannot be NULL.
 * @return RNP_SUCCESS on success.
 */
RNP_API rnp_result_t rnp_token_destroy(rnp_token_t token);

/**
 * @brief Get the live status of an OpenPGP card in JSON format.
 *
 * The following fields are returned:
 *   - "serial": card serial (16-byte application identifier with the version
 *     bytes zeroed, uppercase hex; the same value stored in GnuPG stubs)
 *   - "version": OpenPGP card application version, e.g. "3.4"
 *   - "pin retries": object with the remaining retry counters "user", "reset"
 *     and "admin"
 *   - "pin kdf": true if the card PIN KDF is enabled (DO 00F9)
 *   - "key import": true if the card supports importing private keys
 *   - "algorithm attributes changeable": true if DO C1-C3 can be written
 *   - "lifecycle": true if the card supports TERMINATE DF / ACTIVATE FILE
 *   - "algorithm attributes": object with the raw algorithm attribute
 *     templates (hex) for the "sign", "decrypt" and "auth" slots
 *   - "fingerprints": object with the key fingerprints (hex, empty when not
 *     set) for the "sign", "decrypt" and "auth" slots
 *
 * @param token token handle, cannot be NULL.
 * @param result on success the JSON string will be stored here. Must be freed
 *        by the caller via rnp_buffer_destroy().
 * @return RNP_SUCCESS on success; RNP_ERROR_NULL_POINTER if token or result is
 *         NULL; RNP_ERROR_NOT_FOUND if the card is not available; or
 *         RNP_ERROR_NOT_SUPPORTED if PC/SC support is not available.
 */
RNP_API rnp_result_t rnp_token_get_info(rnp_token_t token, char **result);

/**
 * @brief Change the user PIN or the admin PIN of an OpenPGP card.
 *
 * Sends CHANGE REFERENCE DATA (00 24) with the old and new PIN. When the card
 * PIN KDF is enabled, the old and new PINs are hashed with the card's KDF
 * data object exactly as GnuPG does. A wrong old PIN consumes one retry of the
 * corresponding PIN. PIN block format 2 cards are not supported.
 *
 * @param token token handle, cannot be NULL.
 * @param pin "user" for PW1 or "admin" for PW3.
 * @param old_pin the current PIN.
 * @param new_pin the new PIN (at least 6 octets for the user PIN, 8 for the
 *        admin PIN, at most 127 octets and the card's maximum length).
 * @return RNP_SUCCESS on success; RNP_ERROR_NULL_POINTER if an argument is
 *         NULL; RNP_ERROR_BAD_PARAMETERS for an unknown pin selector or an
 *         invalid PIN length; RNP_ERROR_BAD_PASSWORD if the old PIN is wrong
 *         or the PIN is blocked; RNP_ERROR_NOT_FOUND if the card is not
 *         available; or RNP_ERROR_NOT_SUPPORTED for PIN block format 2 cards.
 */
RNP_API rnp_result_t rnp_token_change_pin(rnp_token_t token,
                                          const char *pin,
                                          const char *old_pin,
                                          const char *new_pin);

/**
 * @brief Reset the user PIN and its retry counter.
 *
 * Verifies the admin PIN and sends RESET RETRY COUNTER (00 2C, P1 = 02): the
 * user PIN becomes new_pin and its retry counter is restored to the card
 * default. This also unblocks a blocked user PIN.
 *
 * @param token token handle, cannot be NULL.
 * @param admin_pin the admin PIN (PW3).
 * @param new_pin the new user PIN (at least 6 octets).
 * @return RNP_SUCCESS on success; RNP_ERROR_NULL_POINTER if an argument is
 *         NULL; RNP_ERROR_BAD_PARAMETERS for an invalid PIN length;
 *         RNP_ERROR_BAD_PASSWORD if the admin PIN is wrong or blocked;
 *         RNP_ERROR_NOT_FOUND if the card is not available; or
 *         RNP_ERROR_NOT_SUPPORTED for PIN block format 2 cards.
 */
RNP_API rnp_result_t rnp_token_reset_pin(rnp_token_t token,
                                         const char *admin_pin,
                                         const char *new_pin);

/**
 * @brief Enable or disable the PIN KDF of an OpenPGP card (DO 00F9).
 *
 * Requires the admin PIN. Enabling writes a KDF data object with random salts
 * and SHA-256 iterated+salted S2K hashes of the default PINs ("123456" and
 * "12345678"), so the user and admin PINs are reset to their default values;
 * the card must be in a factory-fresh state without keys. Some cards (for
 * example the YubiKey) refuse the KDF data object with RNP_ERROR_BAD_STATE
 * on a provisioned card; once keys are stored on such a card the KDF can only
 * be changed again by a factory reset (rnp_token_erase()). With the KDF
 * enabled every later VERIFY / CHANGE REFERENCE DATA / RESET RETRY COUNTER
 * hashes the PIN with the card's salts (rnp does this transparently for card
 * operations). Disabling restores plain PIN handling on a factory-fresh card.
 *
 * @param token token handle, cannot be NULL.
 * @param admin_pin the admin PIN (PW3) under the current KDF setting.
 * @param enable true to enable the KDF, false to disable it.
 * @return RNP_SUCCESS on success; RNP_ERROR_NULL_POINTER if an argument is
 *         NULL; RNP_ERROR_BAD_PASSWORD if the admin PIN is wrong or blocked;
 *         RNP_ERROR_BAD_STATE if the card refuses the KDF data object (e.g.
 *         KDF setup requires a factory-fresh card); RNP_ERROR_NOT_SUPPORTED if
 *         the card does not support the KDF; RNP_ERROR_NOT_FOUND if the card
 *         is not available; or RNP_ERROR_GENERIC on other card errors.
 */
RNP_API rnp_result_t rnp_token_set_kdf(rnp_token_t token, const char *admin_pin, bool enable);

/**
 * @brief Factory reset an OpenPGP card (TERMINATE DF then ACTIVATE FILE).
 *
 * This DESTROYS all keys, certificates, PINs and other data stored on the
 * card: the card is reset to its initial state with the default PINs
 * ("123456" / "12345678") and the PIN KDF disabled. To prevent accidental
 * data loss confirm must be true; otherwise the call returns
 * RNP_ERROR_BAD_PARAMETERS without touching the card. The user and admin PIN
 * retry counters are run down first, which is required for TERMINATE DF to be
 * accepted without the admin PIN.
 *
 * @param token token handle, cannot be NULL.
 * @param confirm must be true to perform the reset.
 * @return RNP_SUCCESS on success; RNP_ERROR_NULL_POINTER if token is NULL;
 *         RNP_ERROR_BAD_PARAMETERS if confirm is false; RNP_ERROR_NOT_FOUND if
 *         the card is not available; or RNP_ERROR_NOT_SUPPORTED if the card
 *         does not offer life cycle management.
 */
RNP_API rnp_result_t rnp_token_erase(rnp_token_t token, bool confirm);

/**
 * @brief Generate a key pair on an OpenPGP card (GENERATE ASYMMETRIC KEY PAIR).
 *
 * The key pair is generated and stored on the card in the selected key slot.
 * The card algorithm attributes (DO C1-C3) are used as configured, or are set
 * first when the "algorithm" field is present. The generated public key is
 * returned as a hex-encoded OpenPGP public key packet (a public key packet for
 * the "sign" slot, a public subkey packet for "decrypt" and "auth"), and its
 * v4 fingerprint is stored in the card fingerprint data object together with
 * the generation time.
 *
 * @param token token handle, cannot be NULL.
 * @param params JSON object with the key generation parameters:
 *   - "slot": "sign" (default), "decrypt" or "auth"
 *   - "algorithm": optional, "RSA", "ECDSA", "ECDH" or "EdDSA"; when omitted
 *     the card's current algorithm attributes for the slot are used
 *   - "bits": RSA modulus size in bits (RSA only, default 2048)
 *   - "curve": curve name for ECDSA, ECDH and EdDSA (for example
 *     "NIST P-256" or "Ed25519")
 * @param admin_pin the admin PIN (PW3).
 * @param result on success the JSON string will be stored here. Must be
 *        freed by the caller via rnp_buffer_destroy(). Fields:
 *   - "public key": hex-encoded OpenPGP public (sub)key packet
 *   - "fingerprint": hex-encoded v4 fingerprint of the generated key
 * @return RNP_SUCCESS on success; RNP_ERROR_NULL_POINTER if an argument is
 *         NULL; RNP_ERROR_BAD_PARAMETERS for invalid parameters or an invalid
 *         JSON object; RNP_ERROR_BAD_PASSWORD if the admin PIN is wrong or
 *         blocked; RNP_ERROR_NOT_SUPPORTED if the card does not support the
 *         requested algorithm or cannot change its algorithm attributes;
 *         RNP_ERROR_NOT_FOUND if the card is not available; or
 *         RNP_ERROR_GENERIC on card errors.
 */
RNP_API rnp_result_t rnp_token_generate_key(rnp_token_t token,
                                            const char *params,
                                            const char *admin_pin,
                                            char **     result);

/**
 * @brief Import (move) a secret key onto an OpenPGP card.
 *
 * Uploads the secret key material of the key handle to the selected card key
 * slot using PUT DATA ODD (Cardholder private key template, DO 4D). The card
 * algorithm attributes are updated when required, and the key fingerprint and
 * generation time are stored on the card. On success the key's secret packet
 * in the keyring is replaced with a GnuPG smartcard stub for this card, so
 * subsequent signing and decryption with the key handle use the card, and
 * exporting the secret key yields the stub packet rather than the secret
 * material. Any key previously stored in the slot is overwritten.
 *
 * RSA keys are imported in the format advertised by the card algorithm
 * attribute (standard or CRT); ECC keys support ECDSA, ECDH and EdDSA
 * (Ed25519). If the key is password-protected it is unlocked through the
 * password provider registered with rnp_ffi_set_pass_provider().
 *
 * @param token token handle, cannot be NULL.
 * @param slot "sign", "decrypt" or "auth".
 * @param admin_pin the admin PIN (PW3).
 * @param key handle of the key whose secret material is imported; cannot be
 *        NULL and must reference a key with locally available secret material.
 * @return RNP_SUCCESS on success; RNP_ERROR_NULL_POINTER if an argument is
 *         NULL; RNP_ERROR_BAD_PARAMETERS for an unknown slot;
 *         RNP_ERROR_BAD_PASSWORD if the admin PIN is wrong/blocked or the key
 *         password could not be provided; RNP_ERROR_KEY_ON_TOKEN if the key's
 *         secret material is already on a token; RNP_ERROR_NO_SUITABLE_KEY if
 *         the key has no local secret material; RNP_ERROR_NOT_SUPPORTED if
 *         the key algorithm or key size is not supported by the card;
 *         RNP_ERROR_NOT_FOUND if the card is not available; or
 *         RNP_ERROR_GENERIC on card errors.
 */
RNP_API rnp_result_t rnp_token_import_key(rnp_token_t      token,
                                          const char *     slot,
                                          const char *     admin_pin,
                                          rnp_key_handle_t key);

/** Get the information about key packets in JSON string.
 *  Note: this will not work for G10 keys.
 *
 * @param key key's handle, cannot be NULL
 * @param secret dump secret key instead of public
 * @param flags include additional fields in JSON (see RNP_JSON_DUMP_MPI and other
 *              RNP_JSON_DUMP_* flags)
 * @param result resulting JSON string will be stored here. You must free it using the
 *               rnp_buffer_destroy() function. See rnp_dump_packets_to_json()
 *               for detailed JSON format description.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if key or result is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the requested key part is unavailable or is stored in
 *         the G10 format, or the flags are invalid.
 */
RNP_API rnp_result_t rnp_key_packets_to_json(rnp_key_handle_t key,
                                             bool             secret,
                                             uint32_t         flags,
                                             char **          result);

/** Dump OpenPGP packets stream information to the JSON string.
 * @param input source with OpenPGP data
 * @param flags include additional fields in JSON (see RNP_JSON_DUMP_MPI and other
 *              RNP_JSON_DUMP_* flags)
 * @result resulting JSON string will be stored here. You must free it using the
 *         rnp_buffer_destroy() function.\n
 *         JSON output is an array of JSON objects, each array item
 *         represents an OpenPGP packet. Packet objects have common
 *         member object named "header" and packet-specific members.
 *         The "header" object has the following members:\n
 * JSON member     | Description
 * ----------------|------------
 *  "offset"       | integer, byte offset from the beginning of the binary stream
 *  "tag"          | integer, packet tag numeric value
 *  "tag.str"      | string, packet type string
 *  "raw"          | string, hexadecimal raw value of the packet header
 *  "length"       | integer, packet length in bytes
 *  "partial"      | boolean, true if the header is a partial body length header
 *  "indeterminate"| boolean, true if the packet is of indeterminate length
 *         Example "header" object:\n
 *
 *             "header":{
 *               "offset":63727,
 *               "tag":2,
 *               "tag.str":"Signature",
 *               "raw":"c2c07c",
 *               "length":316,
 *               "partial":false,
 *               "indeterminate":false
 *             }
 *
 *         You can see examples of complete JSON dumps by running the `rnp`
 *         program with `--list-packets --json` command line options.
 *
 *         When a RNP_JSON_DUMP_STRIP_CONFIDENTIAL flag is used, confidential fields
 *         are emitted as placeholder strings rather than hex: "hidden" for user IDs,
 *         user attributes, unknown signature subpacket raw data and masked raw byte
 *         fields, and "hidden-keyid-N", "hidden-fingerprint-N", "hidden-grip-N" or
 *         "hidden-imprint-N" for key identifiers, with the same value always mapping
 *         to the same placeholder within the dump and its nested layers.
 *         RNP_JSON_DUMP_RAW cannot be combined with RNP_JSON_DUMP_STRIP_CONFIDENTIAL.
 *         RNP_JSON_DUMP_MPI prints key material which is not masked.
 *
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if input or result is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if the flags are invalid, RNP_ERROR_BAD_FORMAT if the data
 *         is malformed, or RNP_ERROR_READ if the input could not be read.
 */
RNP_API rnp_result_t rnp_dump_packets_to_json(rnp_input_t input,
                                              uint32_t    flags,
                                              char **     result);

/** Dump OpenPGP packets stream information to the JSON string, optionally decrypting
 *         the encrypted packets.
 * @param ffi ffi handle with the key/password providers used to obtain the session keys.
 *            Must be non-NULL if RNP_JSON_DUMP_DECRYPT is used, otherwise ignored.
 * @param input source with OpenPGP data
 * @param flags include additional fields in JSON (see RNP_JSON_DUMP_MPI and other
 *              RNP_JSON_DUMP_* flags). RNP_JSON_DUMP_DECRYPT tries to decrypt the
 *              encrypted packets using secret keys and/or passwords available via
 *              the ffi, dumping the decrypted packet sequence in the "contents"
 *              member of the packet object, recursively for the nested layers.
 *              RNP_JSON_DUMP_STRIP_CONFIDENTIAL masks values in all nested layers
 *              and cannot be combined with RNP_JSON_DUMP_RAW.
 * @param result resulting JSON string will be stored here. You must free it using the
 *         rnp_buffer_destroy() function. See rnp_dump_packets_to_json()
 *         for detailed JSON format description.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if input or result is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if the flags are invalid or decryption was requested
 *         without an ffi object, RNP_ERROR_BAD_FORMAT if the data is malformed, or
 *         RNP_ERROR_READ if the input could not be read.
 */
RNP_API rnp_result_t rnp_dump_packets_to_json_ex(rnp_ffi_t   ffi,
                                                 rnp_input_t input,
                                                 uint32_t    flags,
                                                 char **     result);

/** Dump OpenPGP packets stream information to output in humand-readable format.
 * @param input source with OpenPGP data
 * @param output text, describing packet sequence, will be written here
 * @param flags see RNP_DUMP_MPI and other RNP_DUMP_* constants.
 *              RNP_DUMP_STRIP_CONFIDENTIAL masks confidential values and cannot be
 *              combined with RNP_DUMP_RAW. RNP_DUMP_MPI prints key material which is
 *              not masked.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if input or output is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if the flags are invalid, RNP_ERROR_BAD_FORMAT if the data
 *         is malformed, or RNP_ERROR_READ or RNP_ERROR_WRITE if the data could not be read or
 *         written.
 */
RNP_API rnp_result_t rnp_dump_packets_to_output(rnp_input_t  input,
                                                rnp_output_t output,
                                                uint32_t     flags);

/** Dump OpenPGP packets stream information to output in humand-readable format,
 *         optionally decrypting the encrypted packets.
 * @param ffi ffi handle with the key/password providers used to obtain the session keys.
 *            Must be non-NULL if RNP_DUMP_DECRYPT is used, otherwise ignored.
 * @param input source with OpenPGP data
 * @param output text, describing packet sequence, will be written here
 * @param flags see RNP_DUMP_MPI and other RNP_DUMP_* constants. RNP_DUMP_DECRYPT
 *        tries to decrypt the encrypted packets using secret keys and/or passwords
 *        available via the ffi, dumping the decrypted packets as well, recursively
 *        for the nested layers. RNP_DUMP_STRIP_CONFIDENTIAL masks values in all
 *        nested layers and cannot be combined with RNP_DUMP_RAW.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if input or output is NULL,
 *         RNP_ERROR_BAD_PARAMETERS if the flags are invalid or decryption was requested
 *         without an ffi object, RNP_ERROR_BAD_FORMAT if the data is malformed, or
 *         RNP_ERROR_READ or RNP_ERROR_WRITE if the data could not be read or written.
 */
RNP_API rnp_result_t rnp_dump_packets_to_output_ex(rnp_ffi_t    ffi,
                                                   rnp_input_t  input,
                                                   rnp_output_t output,
                                                   uint32_t     flags);

/* Signing operations */

/** @brief Create signing operation context. This method should be used for embedded
 *         signatures of binary data. For detached and cleartext signing corresponding
 *         function should be used.
 *  @param op pointer to opaque signing context
 *  @param ffi
 *  @param input stream with data to be signed. Could not be NULL.
 *  @param output stream to write results to. Could not be NULL.
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_create(rnp_op_sign_t *op,
                                        rnp_ffi_t      ffi,
                                        rnp_input_t    input,
                                        rnp_output_t   output);

/** @brief Create cleartext signing operation context. Input should be text data. Output will
 *         contain source data with additional headers and armored signature.
 *  @param op pointer to opaque signing context
 *  @param ffi
 *  @param input stream with data to be signed. Could not be NULL.
 *  @param output stream to write results to. Could not be NULL.
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_cleartext_create(rnp_op_sign_t *op,
                                                  rnp_ffi_t      ffi,
                                                  rnp_input_t    input,
                                                  rnp_output_t   output);

/** @brief Create detached signing operation context. Output will contain only signature of the
 *         source data.
 *  @param op pointer to opaque signing context
 *  @param ffi
 *  @param input stream with data to be signed. Could not be NULL.
 *  @param signature stream to write results to. Could not be NULL.
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_detached_create(rnp_op_sign_t *op,
                                                 rnp_ffi_t      ffi,
                                                 rnp_input_t    input,
                                                 rnp_output_t   signature);

/** @brief Create timestamp signing operation context (OpenPGP signature type 0x40).
 *
 *         A timestamp signature notarizes another OpenPGP signature. RFC 9580, 5.2.1.14
 *         only states that a timestamp signature "is only meaningful for the timestamp
 *         contained in it" and does not define the hash construction. RNP uses the
 *         timestamp-signature construction matching the existing
 *         test_stream_signatures/signature-timestamp.asc vector:
 *
 *         - @p input must contain exactly one OpenPGP signature packet (binary or
 *           armored): the signature being timestamped. It is embedded in the timestamp
 *           signature's hashed subpacket area as a critical Embedded Signature subpacket
 *           (type 32), so the timestamp signature cryptographically covers the exact
 *           target signature bytes, and modifying them invalidates the timestamp
 *           signature.
 *         - The timestamp signature is hashed like a standalone signature: no document
 *           data is hashed, only the signature header, its hashed subpackets and the
 *           signature trailer. The bytes read from @p input are therefore not hashed as
 *           document data.
 *         - Signers are added with rnp_op_sign_add_signature(). A key carrying the RFC
 *           9580 timestamping key flag is recommended for timestamping practice, though
 *           any signing-capable key is accepted. Hash, creation time, expiration time and
 *           armoring settings work as for other sign operations.
 *         - Cleartext and canonical text modes do not apply: setting text mode with
 *           rnp_op_sign_set_text(op, true) makes execute() fail with
 *           RNP_ERROR_BAD_PARAMETERS. Compression, file name and file mtime settings are
 *           ignored because a timestamp signature has no literal data packet.
 *
 *         Output receives one timestamp signature packet per signer (one ASCII-armored
 *         PGP SIGNATURE block when rnp_op_sign_set_armor() is true).
 *  @param op pointer to opaque signing context
 *  @param ffi
 *  @param input stream with the signature to be timestamped. Could not be NULL.
 *  @param output stream to write the timestamp signature(s) to. Could not be NULL.
 *  @return RNP_SUCCESS or error code if failed. At execute time RNP_ERROR_BAD_FORMAT is
 *          returned when @p input does not contain exactly one signature packet.
 */
RNP_API rnp_result_t rnp_op_sign_timestamp_create(rnp_op_sign_t *op,
                                                  rnp_ffi_t      ffi,
                                                  rnp_input_t    input,
                                                  rnp_output_t   output);

/** @brief Add information about the signature so it could be calculated later in execute
 *         function call. Multiple signatures could be added.
 *  @param op opaque signing context. Must be successfully initialized with one of the
 *         rnp_op_sign_*_create functions.
 *  @param key handle of the private key. Private key should be capable for signing.
 *  @param sig pointer to opaque structure holding the signature information. May be NULL.
 *         You should not free it as it will be destroyed together with signing context.
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_add_signature(rnp_op_sign_t            op,
                                               rnp_key_handle_t         key,
                                               rnp_op_sign_signature_t *sig);

/** @brief Set hash algorithm used during signature calculation instead of default one, or one
 *         set by rnp_op_encrypt_set_hash/rnp_op_sign_set_hash
 *  @param sig opaque signature context, returned via rnp_op_sign_add_signature
 *  @param hash hash algorithm to be used
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_signature_set_hash(rnp_op_sign_signature_t sig,
                                                    const char *            hash);

/** @brief Set signature creation time. By default current time is used or value set by
 *         rnp_op_encrypt_set_creation_time/rnp_op_sign_set_creation_time
 *  @param sig opaque signature context, returned via rnp_op_sign_add_signature
 *  @param create creation time in seconds since Jan, 1 1970 UTC
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_signature_set_creation_time(rnp_op_sign_signature_t sig,
                                                             uint32_t                create);

/** @brief Set signature expiration time. By default is set to never expire or to value set by
 *         rnp_op_encrypt_set_expiration_time/rnp_op_sign_set_expiration_time
 *  @param sig opaque signature context, returned via rnp_op_sign_add_signature
 *  @param expire expiration time in seconds since the creation time. 0 value is used to mark
 *         signature as non-expiring (default value)
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_signature_set_expiration_time(rnp_op_sign_signature_t sig,
                                                               uint32_t expires);

/** @brief Set data compression parameters. Makes sense only for embedded signatures.
 *  @param op opaque signing context. Must be initialized with rnp_op_sign_create function
 *  @param compression compression algorithm (zlib, zip, bzip2)
 *  @param level compression level, 0-9. 0 disables compression.
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_set_compression(rnp_op_sign_t op,
                                                 const char *  compression,
                                                 int           level);

/** @brief Enabled or disable armored (textual) output. Doesn't make sense for cleartext sign.
 *  @param op opaque signing context. Must be initialized with rnp_op_sign_create or
 *         rnp_op_sign_detached_create function.
 *  @param armored true if armoring should be used (it is disabled by default)
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_set_armor(rnp_op_sign_t op, bool armored);

/** @brief Create canonical text document signatures (type 0x01).
 *         LF and CRLF line endings are converted to CRLF for hashing; any
 *         other bytes, including extra CRs before LF and a trailing CR at end
 *         of file, are hashed as-is.
 *  @param op opaque signing context. Must be initialized with rnp_op_sign_create or
 *         rnp_op_sign_detached_create function.
 *  @param text true to create canonical text document signatures (type 0x01)
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_set_text(rnp_op_sign_t op, bool text);

/** @brief Set hash algorithm used during signature calculation. This will set hash function
 *         for all signature. To change it for a single signature use
 *         rnp_op_sign_signature_set_hash function.
 *  @param op opaque signing context. Must be successfully initialized with one of the
 *         rnp_op_sign_*_create functions.
 *  @param hash hash algorithm to be used
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_set_hash(rnp_op_sign_t op, const char *hash);

/** @brief Set signature creation time. By default current time is used.
 *  @param op opaque signing context. Must be successfully initialized with one of the
 *         rnp_op_sign_*_create functions.
 *  @param create creation time in seconds since Jan, 1 1970 UTC. 32 bit unsigned integer
 *                datatype is used here instead of 64 bit (like modern timestamps do) because
 *                in OpenPGP messages times are stored as 32-bit unsigned integers.
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_set_creation_time(rnp_op_sign_t op, uint32_t create);

/** @brief Set signature expiration time.
 *  @param op opaque signing context. Must be successfully initialized with one of the
 *         rnp_op_sign_*_create functions.
 *  @param expire expiration time in seconds since the creation time. 0 value is used to mark
 *         signature as non-expiring (default value)
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_sign_set_expiration_time(rnp_op_sign_t op, uint32_t expire);

/** @brief Set input's file name. Makes sense only for embedded signature.
 *  @param op opaque signing context. Must be initialized with rnp_op_sign_create function
 *  @param filename source data file name. Special value _CONSOLE may be used to mark message
 *         as 'for your eyes only', i.e. it should not be stored anywhere but only displayed
 *         to the receiver. Default is the empty string.
 *  @return RNP_SUCCESS or error code if failed. If the resulting message uses v6
 *          framing (e.g. SEIPDv2 encryption, or all-v6 signing keys), a non-empty
 *          value is accepted but silently omitted from the literal data packet
 *          at execute time (a warning is logged), since RFC 9580 says the
 *          filename SHOULD NOT be set on v6 literal data packets.
 */
RNP_API rnp_result_t rnp_op_sign_set_file_name(rnp_op_sign_t op, const char *filename);

/** @brief Set input's file modification date. Makes sense only for embedded signature.
 *  @param op opaque signing context. Must be initialized with rnp_op_sign_create function
 *  @param mtime modification time in seconds since Jan, 1 1970 UTC. 32 bit unsigned integer
 *               datatype is used here instead of 64 bit (like modern timestamps do) because
 *               in OpenPGP messages times are stored as 32-bit unsigned integers.
 *  @return RNP_SUCCESS or error code if failed. If the resulting message uses v6
 *          framing (e.g. SEIPDv2 encryption, or all-v6 signing keys), the value set
 *          here is silently omitted from the literal data packet at execute time
 *          (with a warning logged), since RFC 9580 says the timestamp SHOULD NOT
 *          be set on v6 literal data packets.
 */
RNP_API rnp_result_t rnp_op_sign_set_file_mtime(rnp_op_sign_t op, uint32_t mtime);

/** @brief Execute previously initialized signing operation.
 *  @param op opaque signing context. Must be successfully initialized with one of the
 *         rnp_op_sign_*_create functions. At least one signing key should be added.
 *  @return RNP_SUCCESS or error code if failed. On success output stream, passed in the create
 *          function call, will be populated with signed data
 */
RNP_API rnp_result_t rnp_op_sign_execute(rnp_op_sign_t op);

/** @brief Free resources associated with signing operation.
 *  @param op opaque signing context. Must be successfully initialized with one of the
 *         rnp_op_sign_*_create functions.
 *  @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_sign_destroy(rnp_op_sign_t op);

/**
 * @brief Get the canonical JSON operation receipt for this signing operation.
 *
 * A receipt is a versioned, canonical JSON document (UTF-8, compact, object
 * keys in lexicographic order, no trailing newline) recording the rnp version,
 * the operation and its mode, the algorithm and hash, the involved key
 * fingerprints, the policy profile in effect, the start and finish timestamps,
 * the SHA-256 digest and byte count of the input and output, and the operation
 * status (with a failure reason when the operation failed). The schema is
 * documented in docs/receipts.adoc.
 *
 * The returned string is unsigned JSON; to produce a verifiable receipt, write
 * it to a file and sign that file with a detached signing operation using the
 * same signing key (or another key chosen by the caller).
 *
 * Must be called after rnp_op_sign_execute(). The receipt is available even
 * when execute() failed; it is not available before execute() (which returns
 * RNP_ERROR_BAD_STATE). The caller owns the returned string and must free it
 * with rnp_buffer_destroy().
 *
 * @param op signing operation context.
 * @param receipt on success the allocated canonical JSON receipt string.
 * @return RNP_SUCCESS, RNP_ERROR_NULL_POINTER, RNP_ERROR_BAD_STATE, or
 *         RNP_ERROR_OUT_OF_MEMORY.
 */
RNP_API rnp_result_t rnp_op_sign_get_receipt(rnp_op_sign_t op, char **receipt);

/* Verification */

/** @brief Create verification operation context. This method should be used for embedded
 *         signatures, cleartext signed data and encrypted (and possibly signed) data.
 *         For the detached signature verification the function rnp_op_verify_detached_create()
 *         should be used.
 *  @param op pointer to opaque verification context. When no longer needed must be destroyed
 *            via the rnp_op_verify_destroy() call.
 *  @param ffi
 *  @param input stream with signed data. Could not be NULL.
 *  @param output stream to write results to. Could not be NULL, but may be null output stream
 *         if verified data should be discarded.
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_verify_create(rnp_op_verify_t *op,
                                          rnp_ffi_t        ffi,
                                          rnp_input_t      input,
                                          rnp_output_t     output);

/** @brief Create verification operation context for detached signature.
 *
 *         Timestamp signatures (type 0x40) are accepted as well: they are verified with
 *         the standalone hash construction (no document data is hashed), so @p input
 *         is ignored for them. To verify a self-contained timestamp signature without
 *         any data source, rnp_op_verify_timestamp_create() can be used instead.
 *  @param op pointer to opaque verification context. When no longer needed must be destroyed
 *            via the rnp_op_verify_destroy() call.
 *  @param ffi
 *  @param input stream with raw data. Could not be NULL.
 *  @param signature stream with detached signature data (or timestamp signature data)
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_verify_detached_create(rnp_op_verify_t *op,
                                                   rnp_ffi_t        ffi,
                                                   rnp_input_t      input,
                                                   rnp_input_t      signature);

/** @brief Create verification operation context for self-contained timestamp signatures
 *         (OpenPGP signature type 0x40).
 *
 *         A timestamp signature hashes no document data (standalone construction; see
 *         rnp_op_sign_timestamp_create()), so no detached source stream is needed. The
 *         signature in @p signature may be binary or armored. Only timestamp signatures
 *         (type 0x40) can be valid in this mode: any other signature type is marked
 *         invalid with RNP_ERROR_SIG_NOT_TIMESTAMP in its error list. Combine with
 *         RNP_VERIFY_REQUIRE_ALL_SIGS (rnp_op_verify_set_flags()) to require every
 *         signature in a multi-signature input to be valid. A hashed Embedded Signature
 *         subpacket, when present, is covered by the timestamp signature's hash, so any
 *         modification of the embedded target signature invalidates the timestamp
 *         signature.
 *
 *         Verify the result with rnp_op_verify_execute(); enumerate signatures with
 *         rnp_op_verify_get_signature_count()/rnp_op_verify_get_signature_at(), and read
 *         details (type "timestamp", signer, creation time, hash) from the signature
 *         handle. rnp_op_verify_get_receipt() reports mode "timestamp".
 *
 *         rnp_op_verify_detached_create() also accepts timestamp signatures and verifies
 *         them with the same construction (its data input is ignored for them); attached
 *         signed messages containing timestamp signatures are handled by
 *         rnp_op_verify_create().
 *  @param op pointer to opaque verification context. When no longer needed must be destroyed
 *            via the rnp_op_verify_destroy() call.
 *  @param ffi
 *  @param signature stream with timestamp signature data (binary or armored). Could not be
 *         NULL.
 *  @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_verify_timestamp_create(rnp_op_verify_t *op,
                                                    rnp_ffi_t        ffi,
                                                    rnp_input_t      signature);

/**
 * @brief Set additional flags which control data verification/decryption process.
 *
 * @param op pointer to opaque verification context.
 * @param flags verification flags. OR-ed combination of RNP_VERIFY_* values.
 *              Following flags are supported:
 *              RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT - ignore invalid signatures for the encrypted
 *                and signed data. If this flag is set then rnp_op_verify_execute() call will
 *                succeed and output data even if all signatures are invalid or issued by the
 *                unknown key(s).
 *              RNP_VERIFY_REQUIRE_ALL_SIGS - require that all signatures (if any) must be
 *                valid for successful run of rnp_op_verify_execute().
 *              RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT - allow hidden recipient during the
 *                decryption.
 *              RNP_VERIFY_ALLOW_UNPROTECTED - allow decryption of the obsolete Symmetrically
 *                Encrypted Data packets (tag 9), which have no integrity protection and are
 *                malleable. By default such messages are refused with RNP_ERROR_DECRYPT_FAILED
 *                before any session-key decryption or payload output.
 *                rnp_op_verify_get_protection_info() then reports mode "cfb", cipher
 *                "unknown", and valid == false. If decryption is allowed, that call reports
 *                mode "cfb", the cipher that was used, and valid == false, and the caller
 *                MUST warn the user.
 *              RNP_VERIFY_AUTHENTICATED_OUTPUT - hold decrypted plaintext in memory until
 *                the authentication of the encryption layer has been verified (the SEIPD v1
 *                MDC or the SEIPD v2 summary tag), and write nothing to the output before
 *                that. A message whose authentication fails, or that is truncated, produces
 *                no output and rnp_op_verify_execute() fails with
 *                RNP_ERROR_AUTHENTICATION_FAILED. The held plaintext is bounded (4 MiB by
 *                default, see rnp_op_verify_set_authenticated_output_limit()); a message
 *                whose plaintext exceeds the bound fails with
 *                RNP_ERROR_OUTPUT_LIMIT_EXCEEDED and produces no output. A message without
 *                integrity protection is refused with RNP_ERROR_DECRYPT_FAILED.
 *              RNP_VERIFY_UNWRAP - process only the outermost OpenPGP stream layer instead
 *                of fully unwrapping the message. For example, an encrypted compressed
 *                signed message produces the compressed packet stream on the first
 *                verification, which can then be unwrapped again. A literal data packet
 *                directly inside the layer being unwrapped is still unwrapped to its
 *                contents.
 *
 *              Note: all flags are set at once, if some flag is not present in the subsequent
 *              call then it will be unset.
 * @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_verify_set_flags(rnp_op_verify_t op, uint32_t flags);

/** @brief Execute previously initialized verification operation.
 *  @param op opaque verification context. Must be successfully initialized.
 *  @return RNP_SUCCESS if data was processed successfully and output may be used. By default
 *          this means at least one valid signature for the signed data, or successfully
 *          decrypted data if no signatures are present.
 *          This behaviour may be overridden via rnp_op_verify_set_flags() call.
 *
 *          To check number of signatures and their verification status use functions
 *          rnp_op_verify_get_signature_count() and rnp_op_verify_get_signature_at().
 *          To check data encryption status use rnp_op_verify_get_protection_info().
 *          Success does not by itself mean that an encryption layer was present.
 *          The caller owns the operation. It stays queryable after this call returns
 *          an error, until rnp_op_verify_destroy().
 */
RNP_API rnp_result_t rnp_op_verify_execute(rnp_op_verify_t op);

/** @brief Set the limit for decompressed data during message processing.
 *
 *  The limit counts decompressed bytes over all compression layers of the message,
 *  bounding the work a decompression bomb can force during verification/decryption.
 *  When the limit is exceeded, processing fails with an error.
 *  @param op opaque verification context.
 *  @param limit maximum number of decompressed bytes allowed, summed across all
 *         compression layers. Default is 16 GiB. Pass 0 to disable the limit.
 *  @return RNP_SUCCESS if call succeeded.
 */
RNP_API rnp_result_t rnp_op_verify_set_output_limit(rnp_op_verify_t op, uint64_t limit);

/** @brief Set the limit for plaintext held by the authenticated-output mode.
 *
 *  When RNP_VERIFY_AUTHENTICATED_OUTPUT is set, the decrypted plaintext is held in
 *  memory until the authentication of the encryption layer has been verified and is
 *  not written to the output before that. This call bounds the amount of plaintext
 *  that may be held: a message whose plaintext exceeds the limit fails with
 *  RNP_ERROR_OUTPUT_LIMIT_EXCEEDED and produces no output. The mode trades memory for
 *  the guarantee that no unauthenticated plaintext is released.
 *
 *  @param op opaque verification context.
 *  @param limit maximum number of decrypted bytes held in memory. Default is 4 MiB.
 *         Pass 0 to disable the limit.
 *  @return RNP_SUCCESS if call succeeded.
 */
RNP_API rnp_result_t rnp_op_verify_set_authenticated_output_limit(rnp_op_verify_t op,
                                                                  uint64_t        limit);
/** @brief Resource limits for verification and decryption.
 *
 *  The profile bounds the work an untrusted message can force during
 *  verification/decryption. A value of 0 disables that limit. Use
 *  rnp_resource_profile_init() to fill in the defaults: max_input_bytes 1 GiB,
 *  max_decompressed_bytes 16 GiB, max_packets 65536, max_nesting_depth 32,
 *  max_signatures 16384, max_keys 4096, and max_time_ms 0 (no time limit;
 *  gateways should set a verification time budget). When a limit is hit,
 *  processing fails with RNP_ERROR_RESOURCE_LIMIT and no verification result
 *  is released.
 */
#ifndef RNP_RESOURCE_PROFILE_T_DEFINED
#define RNP_RESOURCE_PROFILE_T_DEFINED
typedef struct rnp_resource_profile_st {
    uint64_t max_input_bytes;
    uint64_t max_decompressed_bytes;
    uint64_t max_packets;
    uint64_t max_nesting_depth;
    uint64_t max_signatures;
    uint64_t max_keys;
    uint64_t max_time_ms;
} rnp_resource_profile_t;
#endif

/** @brief Fill a resource profile with the default limits.
 *  @param profile profile to initialize. Cannot be NULL.
 */
RNP_API void rnp_resource_profile_init(rnp_resource_profile_t *profile);

/** @brief Set the resource limits used by a verification operation.
 *
 *  The profile is copied; changing it afterwards has no effect. When a limit
 *  is hit during rnp_op_verify_execute(), processing fails with
 *  RNP_ERROR_RESOURCE_LIMIT and no verification result is produced.
 *
 *  @param op opaque verification context.
 *  @param profile resource limits to apply. Cannot be NULL.
 *  @return RNP_SUCCESS if call succeeded.
 */
RNP_API rnp_result_t rnp_op_verify_set_resource_profile(rnp_op_verify_t               op,
                                                        const rnp_resource_profile_t *profile);

/** @brief Add an explicit symmetric session key to try when decrypting the input.
 *
 *  The key is used directly against the encrypted data packet, without requiring a
 *  matching PKESK or SKESK packet. One or more session keys may be added. For CFB
 *  encrypted data each key is checked against the encrypted header, so a wrong key
 *  allows the next one to be tried. For AEAD encrypted data a key is authenticated only
 *  while the stream is read, so the first key with a matching cipher is used. The cipher
 *  must be a supported symmetric algorithm name and key_len must match the key size of
 *  that cipher.
 *
 *  @param op opaque verification context.
 *  @param cipher symmetric cipher name, e.g. "AES256".
 *  @param key raw session key bytes.
 *  @param key_len length of the session key in bytes.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER or RNP_ERROR_BAD_PARAMETERS.
 */
RNP_API rnp_result_t rnp_op_verify_add_session_key(rnp_op_verify_t op,
                                                   const char *    cipher,
                                                   const uint8_t * key,
                                                   size_t          key_len);

/** @brief Get the symmetric session key used to decrypt the message.
 *
 *  On success, cipher and key are allocated for the caller and must be freed with
 *  rnp_buffer_destroy(). The key contents should be cleared with rnp_buffer_clear()
 *  before freeing.
 *
 *  @param op opaque verification context, with execute() called successfully.
 *  @param cipher on success the cipher name is stored here.
 *  @param key on success the session key bytes are stored here.
 *  @param key_len on success the session key length is stored here.
 *  @return RNP_SUCCESS on success, RNP_ERROR_NOT_FOUND if no session key is available,
 *          or another error code.
 */
RNP_API rnp_result_t rnp_op_verify_get_session_key(rnp_op_verify_t op,
                                                   char **         cipher,
                                                   uint8_t **      key,
                                                   size_t *        key_len);

/** @brief Get number of the signatures for verified data.
 *  @param op opaque verification context. Must be initialized and have execute() called on it.
 *  @param count result will be stored here on success.
 *  @return RNP_SUCCESS if call succeeded.
 */
RNP_API rnp_result_t rnp_op_verify_get_signature_count(rnp_op_verify_t op, size_t *count);

/** @brief Get single signature information based on its index.
 *  @param op opaque verification context. Must be initialized and have execute() called on it.
 *  @param sig opaque signature context data will be stored here on success. It is not needed
 *             to deallocate this structure manually, it will be destroyed together with op in
 *             rnp_op_verify_destroy() call.
 *  @return RNP_SUCCESS if call succeeded.
 */
RNP_API rnp_result_t rnp_op_verify_get_signature_at(rnp_op_verify_t            op,
                                                    size_t                     idx,
                                                    rnp_op_verify_signature_t *sig);

/** @brief Get embedded in OpenPGP data file name and modification time. Makes sense only for
 *         embedded signature verification.
 *  @param op opaque verification context. Must be initialized and have execute() called on it.
 *  @param filename pointer to the filename. On success caller is responsible for freeing it
 *                  via the rnp_buffer_destroy function call. May be NULL if this information
 *                  is not needed.
 *  @param mtime file modification time will be stored here on success. May be NULL.
 *  @return RNP_SUCCESS if call succeeded.
 */
RNP_API rnp_result_t rnp_op_verify_get_file_info(rnp_op_verify_t op,
                                                 char **         filename,
                                                 uint32_t *      mtime);

/**
 * @brief Get format of the data stored in the message, if available.
 *
 * @param op opaque verification context. Must be initialized and have execute() called on it.
 * @param format character describing format would be stored here, see RFC 4880 section 5.9 and
 *               further standard extensions for possible values. If information is not
 *               available then '\0' value will be stored here. Cannot be NULL.
 * @return RNP_SUCCESS if call succeeded.
 */
RNP_API rnp_result_t rnp_op_verify_get_format(rnp_op_verify_t op, char *format);

/**
 * @brief Get data protection (encryption) mode, used in processed message.
 *
 * @param op opaque verification context. Must be initialized and have execute() called on it.
 * @param mode on success string with mode will be stored here. Caller is responsible for
 *             freeing it using the rnp_buffer_destroy() call. May be NULL if information is
 *             not needed. Currently defined values are as following:
 *             - none : message was not protected/encrypted
 *             - cfb : message was encrypted in CFB mode without the MDC
 *             - cfb-mdc : message was encrypted in CFB mode and protected with MDC
 *             - aead-ocb : message was encrypted in AEAD-OCB mode
 *             - aead-eax : message was encrypted in AEAD-EAX mode
 * @param cipher symmetric cipher, used for data encryption. May be NULL if information is not
 *               needed. Must be freed by rnp_buffer_destroy(). "unknown" means a cipher id was
 *               not available, including a refused Symmetrically Encrypted Data packet whose
 *               session key was not decrypted. "none" means the message was not encrypted.
 * @param valid true only when integrity protection was present (MDC or AEAD) and the check
 *              completed successfully. Otherwise false. false alone is not an integrity
 *              failure: it also covers unencrypted data (mode "none"), a refused
 *              Symmetrically Encrypted Data packet (mode "cfb", cipher "unknown",
 *              execute() returns RNP_ERROR_DECRYPT_FAILED, no payload), raw CFB that was
 *              explicitly allowed, and cases where decryption stopped before the check
 *              (for example a bad password or no suitable key). Read it together with the
 *              execute() result and the mode string. May be NULL if not needed.
 * @return RNP_SUCCESS if the call succeeded, or an error code otherwise. The operation
 *         remains owned by the caller after execute(), including when execute() failed,
 *         until rnp_op_verify_destroy(). On success, each non-NULL mode or cipher
 *         out-parameter is allocated for the caller.
 */
RNP_API rnp_result_t rnp_op_verify_get_protection_info(rnp_op_verify_t op,
                                                       char **         mode,
                                                       char **         cipher,
                                                       bool *          valid);

/**
 * @brief Get number of public keys (recipients) to whom message was encrypted to.
 *
 * @param op opaque verification context. Must be initialized and have execute() called on it.
 * @param count on success number of keys will be stored here. Cannot be NULL.
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_op_verify_get_recipient_count(rnp_op_verify_t op, size_t *count);

/**
 * @brief Get the recipient's handle, used to decrypt message.
 *
 * @param op opaque verification context. Must be initialized and have execute() called on it.
 * @param recipient pointer to the opaque handle context. Cannot be NULL. If recipient's key
 *                  was used to decrypt a message then handle will be stored here, otherwise
 *                  it will be set to NULL.
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_op_verify_get_used_recipient(rnp_op_verify_t         op,
                                                      rnp_recipient_handle_t *recipient);

/**
 * @brief Get the recipient's handle by index.
 *
 * @param op opaque verification context. Must be initialized and have execute() called on it.
 * @param idx zero-based index in array.
 * @param recipient pointer to the opaque handle context. Cannot be NULL. On success handle
 *                  will be stored here.
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_op_verify_get_recipient_at(rnp_op_verify_t         op,
                                                    size_t                  idx,
                                                    rnp_recipient_handle_t *recipient);

/**
 * @brief Get recipient's keyid.
 *
 * @param recipient recipient's handle, obtained via rnp_op_verify_get_used_recipient() or
 *                  rnp_op_verify_get_recipient_at() function call. Cannot be NULL.
 * @param keyid on success pointer to NULL-terminated string with hex-encoded keyid will be
 *              stored here. Cannot be NULL. Must be freed using the rnp_buffer_destroy().
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_recipient_get_keyid(rnp_recipient_handle_t recipient, char **keyid);

/**
 * @brief Get recipient's key algorithm.
 *
 * @param recipient recipient's handle, obtained via rnp_op_verify_get_used_recipient() or
 *                  rnp_op_verify_get_recipient_at() function call. Cannot be NULL.
 * @param alg on success pointer to NULL-terminated string with algorithm will be stored here.
 *            Cannot be NULL. Must be freed using the rnp_buffer_destroy().
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_recipient_get_alg(rnp_recipient_handle_t recipient, char **alg);

/**
 * @brief Get number of symenc entries (i.e. passwords), to which message was encrypted.
 *
 * @param op opaque verification context. Must be initialized and have execute() called on it.
 * @param count on success number of keys will be stored here. Cannot be NULL.
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_op_verify_get_symenc_count(rnp_op_verify_t op, size_t *count);

/**
 * @brief Get the symenc handle, used to decrypt a message.
 *
 * @param op opaque verification context. Must be initialized and have execute() called on it.
 * @param symenc pointer to the opaque symenc context. Cannot be NULL. If password was used to
 *               decrypt a message then handle will be stored here, otherwise it will be set to
 *               NULL.
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_op_verify_get_used_symenc(rnp_op_verify_t      op,
                                                   rnp_symenc_handle_t *symenc);

/**
 * @brief Get the symenc handle by index.
 *
 * @param op opaque verification context. Must be initialized and have execute() called on it.
 * @param idx zero-based index in array.
 * @param symenc pointer to the opaque handle context. Cannot be NULL. On success handle
 *               will be stored here.
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_op_verify_get_symenc_at(rnp_op_verify_t      op,
                                                 size_t               idx,
                                                 rnp_symenc_handle_t *symenc);

/**
 * @brief Get the symmetric cipher, used to encrypt data encryption key.
 *        Note: if message is encrypted with only one passphrase and without public keys, then
 *        key, derived from password, may be used to encrypt the whole message.
 * @param symenc opaque handle, cannot be NULL.
 * @param cipher NULL-terminated string with cipher's name will be stored here. Cannot be NULL.
 *               Must be freed using the rnp_buffer_destroy().
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_symenc_get_cipher(rnp_symenc_handle_t symenc, char **cipher);

/**
 * @brief Get AEAD algorithm if it was used to encrypt data encryption key.
 *
 * @param symenc opaque handle, cannot be NULL.
 * @param alg NULL-terminated string with AEAD algorithm name will be stored here. If AEAD was
 *            not used then it will contain string 'None'. Must be freed using the
 *            rnp_buffer_destroy().
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_symenc_get_aead_alg(rnp_symenc_handle_t symenc, char **alg);

/**
 * @brief Get hash algorithm, used to derive key from the passphrase.
 *
 * @param symenc opaque handle, cannot be NULL.
 * @param alg NULL-terminated string with hash algorithm name will be stored here. Cannot be
 *            NULL. Must be freed using the rnp_buffer_destroy().
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_symenc_get_hash_alg(rnp_symenc_handle_t symenc, char **alg);

/**
 * @brief Get string-to-key type, used to derive password.
 *
 * @param symenc opaque handle, cannot be NULL.
 * @param type NULL-terminated string with s2k type will be stored here. Currently following
 *             types are available: 'Simple', 'Salted', 'Iterated and salted'. Please note that
 *             first two are considered weak and should not be used. Must be freed using the
 *             rnp_buffer_destroy().
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_symenc_get_s2k_type(rnp_symenc_handle_t symenc, char **type);

/**
 * @brief Get number of iterations in iterated-and-salted S2K, if it was used.
 *
 * @param symenc opaque handle, cannot be NULL.
 * @param iterations on success number of iterations will be stored here. Cannot be NULL.
 *                   If non-iterated s2k was used then will be set to 0.
 * @return RNP_SUCCESS if call succeeded, or error code otherwise.
 */
RNP_API rnp_result_t rnp_symenc_get_s2k_iterations(rnp_symenc_handle_t symenc,
                                                   uint32_t *          iterations);

/** @brief Free resources allocated in verification context.
 *  @param op opaque verification context. Must be initialized.
 *  @return RNP_SUCCESS if call succeeded.
 */
RNP_API rnp_result_t rnp_op_verify_destroy(rnp_op_verify_t op);

/**
 * @brief Set the operation name recorded in the verification/decryption receipt.
 *
 * The default operation name is "decrypt" when
 * RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT was set through rnp_op_verify_set_flags()
 * and "verify" otherwise. Callers which know the intended operation (for
 * example a CLI exposing separate verify and decrypt commands) may select it
 * explicitly.
 *
 * @param op verification operation context.
 * @param operation either "verify" or "decrypt".
 * @return RNP_SUCCESS, RNP_ERROR_NULL_POINTER, or RNP_ERROR_BAD_PARAMETERS.
 */
RNP_API rnp_result_t rnp_op_verify_set_receipt_operation(rnp_op_verify_t op,
                                                         const char *    operation);

/**
 * @brief Get the canonical JSON operation receipt for this verification or
 *        decryption operation.
 *
 * The receipt has the same schema and encoding as returned by
 * rnp_op_sign_get_receipt() (see docs/receipts.adoc). Its operation field is
 * "verify" or "decrypt"; for detached verification it additionally records the
 * SHA-256 and size of the detached data source (source_sha256, source_size).
 * For a failed verification the status is "failure" and failure_reason records
 * why the operation failed.
 *
 * Must be called after rnp_op_verify_execute(). The receipt is available even
 * when execute() failed. The caller owns the returned string and must free it
 * with rnp_buffer_destroy().
 *
 * @param op verification operation context.
 * @param receipt on success the allocated canonical JSON receipt string.
 * @return RNP_SUCCESS, RNP_ERROR_NULL_POINTER, RNP_ERROR_BAD_STATE, or
 *         RNP_ERROR_OUT_OF_MEMORY.
 */
RNP_API rnp_result_t rnp_op_verify_get_receipt(rnp_op_verify_t op, char **receipt);

/** @brief Get signature verification status. To get more detailed signature information
 *         function rnp_op_verify_signature_get_handle() should be used.
 *  @param sig opaque signature context obtained via rnp_op_verify_get_signature_at call.
 *  @return signature verification status:
 *          RNP_SUCCESS : signature is valid
 *          RNP_ERROR_SIGNATURE_EXPIRED : signature is valid but expired
 *          RNP_ERROR_KEY_NOT_FOUND : public key to verify signature was not available
 *          RNP_ERROR_SIGNATURE_INVALID : data or signature was modified
 *          RNP_ERROR_SIGNATURE_UNKNOWN : signature has unknown format
 */
RNP_API rnp_result_t rnp_op_verify_signature_get_status(rnp_op_verify_signature_t sig);

/** Get the signature handle from the verified signature. This would allow to query extended
 * information on the signature.
 *
 * @param sig verified signature context, cannot be NULL.
 * @param handle signature handle will be stored here on success. You must free it after use
 *        with the rnp_signature_handle_destroy() function.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_verify_signature_get_handle(rnp_op_verify_signature_t sig,
                                                        rnp_signature_handle_t *  handle);

/** @brief Get hash function used to calculate signature
 *  @param sig opaque signature context obtained via rnp_op_verify_get_signature_at call.
 *  @param hash pointer to string with hash algorithm name will be put here on success.
 *              Caller is responsible for freeing it with rnp_buffer_destroy
 *  @return RNP_SUCCESS or error code otherwise
 */
RNP_API rnp_result_t rnp_op_verify_signature_get_hash(rnp_op_verify_signature_t sig,
                                                      char **                   hash);

/** @brief Get key used for signing
 *  @param sig opaque signature context obtained via rnp_op_verify_get_signature_at call.
 *  @param key pointer to opaque key handle structure.
 *  @return RNP_SUCCESS or error code otherwise
 */
RNP_API rnp_result_t rnp_op_verify_signature_get_key(rnp_op_verify_signature_t sig,
                                                     rnp_key_handle_t *        key);

/** @brief Get signature creation and expiration times
 *  @param sig opaque signature context obtained via rnp_op_verify_get_signature_at call.
 *  @param create signature creation time will be put here. It is number of seconds since
 *                Jan, 1 1970 UTC. May be NULL if called doesn't need this data.
 *  @param expires signature expiration time will be stored here. It is number of seconds since
 *                 the creation time or 0 if signature never expires. May be NULL.
 *  @return RNP_SUCCESS or error code otherwise
 */
RNP_API rnp_result_t rnp_op_verify_signature_get_times(rnp_op_verify_signature_t sig,
                                                       uint32_t *                create,
                                                       uint32_t *                expires);

/** Maximum number of signature inputs accepted by rnp_verify_detached_batch(). */
#define RNP_VERIFY_BATCH_MAX 1024U

/**
 * @brief Callback invoked once for each detached signature input passed to
 *        rnp_verify_detached_batch().
 *
 * The callback is invoked synchronously on the calling thread in input order,
 * after the individual verification operation has been destroyed. The
 * result_json pointer is valid only during the callback and must not be
 * freed by the caller.
 *
 * @param index zero-based index of the signature input.
 * @param status overall result for this input: RNP_SUCCESS only when every
 *        signature contained in the input verified; otherwise the first
 *        non-success per-signature status (for example
 *        RNP_ERROR_SIGNATURE_EXPIRED, RNP_ERROR_SIGNATURE_INVALID,
 *        RNP_ERROR_KEY_NOT_FOUND or RNP_ERROR_SIGNATURE_UNKNOWN), or the
 *        operation error (for example RNP_ERROR_BAD_FORMAT for a malformed
 *        signature input with no parsable signature).
 * @param result_json NUL-terminated JSON object with fields "index", "status",
 *        "result", "valid", optional "error", and "signatures": each with
 *        "status", "result", "hash", "key_type", "version", "creation",
 *        "expiration", "signer" and "errors".
 * @param userdata opaque caller pointer passed to rnp_verify_detached_batch().
 */
typedef void (*rnp_verify_batch_callback)(size_t       index,
                                          rnp_result_t status,
                                          const char  *result_json,
                                          void        *userdata);

/**
 * @brief Verify a batch of detached signatures over the same data buffer.
 *
 * Each signature input is verified independently with a fresh operation using
 * the supplied FFI context; a failure in one input (including a malformed
 * signature) does not stop verification of the remaining inputs.
 * Verification is performed sequentially on the calling thread. Applications
 * that want parallel verification should run concurrent calls with one
 * rnp_ffi_t per thread, following the thread-safety contract documented with
 * rnp_ffi_create().
 *
 * The data and signature buffers are borrowed for the duration of this call.
 * The callback is invoked once per input before this function returns.
 *
 * @param ffi initialized FFI context.
 * @param data signed data buffer; may be NULL only when data_len is 0.
 * @param data_len length of the signed data in bytes.
 * @param signatures array of signature_count detached signature buffers
 *        (binary or armored).
 * @param signature_lens array of signature_count signature lengths in bytes.
 * @param signature_count number of signature inputs; must be greater than 0
 *        and at most RNP_VERIFY_BATCH_MAX.
 * @param callback callback invoked once per input; must not be NULL.
 * @param userdata opaque pointer passed to the callback.
 * @return RNP_SUCCESS when the batch completed and the callback was invoked
 *         for every input (individual signature failures are reported through
 *         the callback), or RNP_ERROR_NULL_POINTER, RNP_ERROR_BAD_PARAMETERS or
 *         another error if the batch could not be run.
 */
RNP_API rnp_result_t rnp_verify_detached_batch(rnp_ffi_t                 ffi,
                                               const uint8_t            *data,
                                               size_t                    data_len,
                                               const uint8_t            *signatures[],
                                               const size_t              signature_lens[],
                                               size_t                    signature_count,
                                               rnp_verify_batch_callback callback,
                                               void                     *userdata);

/**
 * @brief Free buffer allocated by a function in this header.
 *
 * @param ptr previously allocated buffer. May be NULL, then nothing is done.
 */
RNP_API void rnp_buffer_destroy(void *ptr);

/**
 * @brief Securely clear buffer contents.
 *
 * @param ptr pointer to the buffer contents, may be NULL.
 * @param size number of bytes in buffer.
 */
RNP_API void rnp_buffer_clear(void *ptr, size_t size);

/**
 * @brief Initialize input struct to read from a path
 *
 * @param input pointer to the input opaque structure
 * @param path path of the file to read from
 * @return RNP_SUCCESS if operation succeeded and input struct is ready to read, or error code
 *         otherwise
 */
RNP_API rnp_result_t rnp_input_from_path(rnp_input_t *input, const char *path);

/**
 * @brief Initialize input struct to read from the stdin
 *
 * @param input pointer to the input opaque structure
 * @return RNP_SUCCESS if operation succeeded and input struct is ready to read, or error code
 *         otherwise
 */
RNP_API rnp_result_t rnp_input_from_stdin(rnp_input_t *input);

/**
 * @brief Initialize input struct to read from memory
 *
 * @param input pointer to the input opaque structure
 * @param buf memory buffer. Could not be NULL.
 * @param buf_len number of bytes available to read from buf, cannot be zero.
 * @param do_copy if true then the buffer will be copied internally. If
 *        false then the application should ensure that the buffer
 *        is valid and not modified during the lifetime of this object.
 * @return RNP_SUCCESS if operation succeeded or error code otherwise
 */
RNP_API rnp_result_t rnp_input_from_memory(rnp_input_t * input,
                                           const uint8_t buf[],
                                           size_t        buf_len,
                                           bool          do_copy);

/**
 * @brief Initialize input struct to read via callbacks
 *
 * @param input pointer to the input opaque structure
 * @param reader callback used for reading
 * @param closer callback used to close the stream
 * @param app_ctx context to pass as parameter to reader and closer
 * @return RNP_SUCCESS if operation succeeded or error code otherwise
 */
RNP_API rnp_result_t rnp_input_from_callback(rnp_input_t *       input,
                                             rnp_input_reader_t *reader,
                                             rnp_input_closer_t *closer,
                                             void *              app_ctx);

/**
 * @brief Close previously opened input and free all corresponding resources
 *
 * @param input previously opened input structure
 * @return RNP_SUCCESS if operation succeeded or error code otherwise
 */
RNP_API rnp_result_t rnp_input_destroy(rnp_input_t input);

/**
 * @brief Initialize output structure to write to a path. If path is a file
 * that already exists then it will be overwritten.
 *
 * @param output pointer to the opaque output structure.
 * @param path path to the file.
 * @return RNP_SUCCESS if file was opened successfully and ready for writing or error code
 *         otherwise.
 */
RNP_API rnp_result_t rnp_output_to_path(rnp_output_t *output, const char *path);

/**
 * @brief Initialize structure to write to a file.
 *        Note: it doesn't allow output to directory like rnp_output_to_path does, but
 *        allows additional options to be specified.
 *        When RNP_OUTPUT_FILE_RANDOM flag is included then you may want to call
 *        rnp_output_finish() to make sure that final rename succeeded.
 * @param output pointer to the opaque output structure. After use you must free it using the
 *               rnp_output_destroy() function.
 * @param path path to the file.
 * @param flags additional flags, see RNP_OUTPUT_* flags.
 * @return RNP_SUCCESS if file was opened successfully and ready for writing or error code
 *         otherwise.
 */
RNP_API rnp_result_t rnp_output_to_file(rnp_output_t *output,
                                        const char *  path,
                                        uint32_t      flags);

/**
 * @brief Initialize structure to write to the stdout.
 *
 * @param output pointer to the opaque output structure. After use you must free it using the
 *               rnp_output_destroy() function.
 * @return RNP_SUCCESS if output was initialized successfully or error code otherwise.
 */
RNP_API rnp_result_t rnp_output_to_stdout(rnp_output_t *output);

/**
 * @brief Initialize output structure to write to the memory.
 *
 * @param output pointer to the opaque output structure.
 * @param max_alloc maximum amount of memory to allocate. 0 value means unlimited.
 * @return RNP_SUCCESS if operation succeeded or error code otherwise.
 */
RNP_API rnp_result_t rnp_output_to_memory(rnp_output_t *output, size_t max_alloc);

/**
 * @brief Output data to armored stream (and then output to other destination), allowing
 *        streamed output.
 *
 * @param base initialized output structure, where armored data will be written to.
 * @param output pointer to the opaque output structure. You must free it later using the
 *               rnp_output_destroy() function.
 * @param type type of the armored stream. See rnp_enarmor() for possible values.
 * @return RNP_SUCCESS if operation succeeded or error code otherwise.
 */
RNP_API rnp_result_t rnp_output_to_armor(rnp_output_t  base,
                                         rnp_output_t *output,
                                         const char *  type);

/**
 * @brief Get the pointer to the buffer of output, initialized by rnp_output_to_memory
 *
 * @param output output structure, initialized by rnp_output_to_memory and populated with data
 * @param buf pointer to the buffer will be stored here, could not be NULL
 * @param len number of bytes in buffer will be stored here, could not be NULL
 * @param do_copy if true then a newly-allocated buffer will be returned and the application
 *        will be responsible for freeing it with rnp_buffer_destroy. If false
 *        then the internal buffer is returned and the application must not modify the
 *        buffer or access it after this object is destroyed.
 * @return RNP_SUCCESS if operation succeeded or error code otherwise.
 */
RNP_API rnp_result_t rnp_output_memory_get_buf(rnp_output_t output,
                                               uint8_t **   buf,
                                               size_t *     len,
                                               bool         do_copy);

/**
 * @brief Initialize output structure to write to callbacks.
 *
 * @param output pointer to the opaque output structure.
 * @param writer write callback.
 * @param closer close callback.
 * @param app_ctx context parameter which will be passed to writer and closer.
 * @return RNP_SUCCESS if operation succeeded or error code otherwise.
 */
RNP_API rnp_result_t rnp_output_to_callback(rnp_output_t *       output,
                                            rnp_output_writer_t *writer,
                                            rnp_output_closer_t *closer,
                                            void *               app_ctx);

/**
 * @brief Initialize output structure which will discard all data
 *
 * @param output pointer to the opaque output structure.
 * @return RNP_SUCCESS if operation succeeded or error code otherwise.
 */
RNP_API rnp_result_t rnp_output_to_null(rnp_output_t *output);

/**
 * @brief write some data to the output structure.
 *
 * @param output pointer to the initialized opaque output structure.
 * @param data pointer to data which should be written.
 * @param size number of bytes to write.
 * @param written on success will contain the number of bytes written. May be NULL.
 * @return rnp_result_t RNP_SUCCESS if operation succeeded or error code otherwise.
 */
RNP_API rnp_result_t rnp_output_write(rnp_output_t output,
                                      const void * data,
                                      size_t       size,
                                      size_t *     written);

/**
 * @brief Finish writing to the output.
 *        Note: on most output types you'll need just to call rnp_output_destroy().
 *        However, for file output with RNP_OUTPUT_FILE_RANDOM flag, you need to call this
 *        to make sure that rename from random to required name succeeded.
 *
 * @param output pointer to the opaque output structure.
 * @return RNP_SUCCESS if operation succeeded or error code otherwise.
 */
RNP_API rnp_result_t rnp_output_finish(rnp_output_t output);

/**
 * @brief Discard the output when it is destroyed.
 *
 * Marks the output as not to be kept: destroying it then closes and removes a
 * temporary output file instead of finalizing (for example, renaming it to the
 * target path). This can be used to reject an operation after its output has
 * been written. The output must not be used for further writes.
 *
 * @param output pointer to the initialized opaque output structure.
 * @return RNP_SUCCESS on success or error code on failure.
 */
RNP_API rnp_result_t rnp_output_discard(rnp_output_t output);

/**
 * @brief Close previously opened output and free all associated data.
 *
 * @param output previously opened output structure.
 * @return RNP_SUCCESS if operation succeeds or error code otherwise.
 */
RNP_API rnp_result_t rnp_output_destroy(rnp_output_t output);

/* encrypt */
RNP_API rnp_result_t rnp_op_encrypt_create(rnp_op_encrypt_t *op,
                                           rnp_ffi_t         ffi,
                                           rnp_input_t       input,
                                           rnp_output_t      output);

/**
 * @brief Add recipient's public key to encrypting context.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param key public key, used for encryption. The key and its subkeys are
 *        checked for validity and expiration, and for the active security
 *        profile.
 * @return RNP_SUCCESS if operation succeeds, RNP_ERROR_NULL_POINTER if op or
 *         key is NULL, RNP_ERROR_NO_SUITABLE_KEY if no encryption-capable key
 *         is available, RNP_ERROR_DEPRECATED_ALGORITHM if the only available
 *         encryption key is disabled by the security profile (for legacy
 *         PKCS#1 v1.5 RSA/ElGamal encryption, opt in with
 *         RNP_SECURITY_OVERRIDE | RNP_SECURITY_ENCRYPT), or another error
 *         code otherwise.
 */
RNP_API rnp_result_t rnp_op_encrypt_add_recipient(rnp_op_encrypt_t op, rnp_key_handle_t key);

#if defined(RNP_CRYPTO_REFRESH)
/**
 * @brief Enables the creation of PKESK v6 (instead of v3) which results in the use of SEIPDv2.
 *        The actually created version depends on the capabilities of the list of recipients.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @return RNP_SUCCESS or errorcode if failed.
 */
RNP_API rnp_result_t rnp_op_encrypt_enable_pkesk_v6(rnp_op_encrypt_t op);

/**
 * @brief Enables the creation of SKESK v6 (instead of v4) which results in the use of SEIPDv2.
 *        The actually created version depends on whether an AEAD algorithm has been chosen.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @return RNP_SUCCESS or errorcode if failed.
 */
RNP_API rnp_result_t rnp_op_encrypt_enable_skesk_v6(rnp_op_encrypt_t op);
#endif

#if defined(RNP_PQC)
/**
 * @brief Prefer using PQC subkeys over non-PQC subkeys when encrypting.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @return RNP_SUCCESS or errorcode if failed.
 */
RNP_API rnp_result_t rnp_op_encrypt_prefer_pqc_enc_subkey(rnp_op_encrypt_t op);

/**
 * @brief Disable the recipient-driven selection of the signer's PQC signing subkey for
 *        encrypt-and-sign operations. By default, when every recipient of the encrypted
 *        message signals support of post-quantum algorithms (PQC encryption subkey or a
 *        version 6 key as per RFC 9580), the signer's PQC signing subkey is preferred
 *        over the classical one, if available.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @return RNP_SUCCESS or errorcode if failed.
 */
RNP_API rnp_result_t rnp_op_encrypt_disable_pqc_sign_subkey(rnp_op_encrypt_t op);
#endif

/**
 * @brief Add signature to encrypting context, so data will be encrypted and signed.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param key private key, used for signing.
 * @param sig pointer to the newly added signature will be stored here. May be NULL.
 * @return RNP_SUCCESS if signature was added or error code otherwise.
 */
RNP_API rnp_result_t rnp_op_encrypt_add_signature(rnp_op_encrypt_t         op,
                                                  rnp_key_handle_t         key,
                                                  rnp_op_sign_signature_t *sig);

/**
 * @brief Set hash function used for signature calculation. Makes sense if encrypt-and-sign is
 *        used. To set hash function for each signature separately use
 *        rnp_op_sign_signature_set_hash.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param hash hash algorithm to be used as NULL-terminated string. Following values are
 *        supported: "MD5", "SHA1", "RIPEMD160", "SHA256", "SHA384", "SHA512", "SHA224", "SM3".
 *        However, some signature types may require specific hash function or hash function
 *        output length.
 * @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_encrypt_set_hash(rnp_op_encrypt_t op, const char *hash);

/**
 * @brief Set signature creation time. By default current time is used.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param create creation time in seconds since Jan, 1 1970 UTC
 * @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_encrypt_set_creation_time(rnp_op_encrypt_t op, uint32_t create);

/**
 * @brief Set signature expiration time. By default signatures do not expire.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param expire expiration time in seconds since the creation time. 0 value is used to mark
 *        signature as non-expiring
 * @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_encrypt_set_expiration_time(rnp_op_encrypt_t op, uint32_t expire);

/**
 * @brief Add password which is used to encrypt data. Multiple passwords can be added.
 *
 * The password is the NEW symmetric encryption password and must be supplied explicitly;
 * the FFI password provider is not used for it. Applications that want to prompt the user
 * may call rnp_request_password() and pass the returned string here.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param password NULL-terminated password string. Cannot be NULL (RNP_ERROR_NULL_POINTER
 *                 is returned) and must not be empty (RNP_ERROR_BAD_PARAMETERS is
 *                 returned).
 * @param s2k_hash hash algorithm, used in key-from-password derivation. Pass NULL for default
 *        value. See rnp_op_encrypt_set_hash for possible values.
 * @param iterations number of iterations, used in key derivation function.
 *        According to RFC 4880, chapter 3.7.1.3, only 256 distinct values within the range
 *        [1024..0x3e00000] can be encoded. Thus, the number will be increased to the closest
 *        encodable value. In case it exceeds the maximum encodable value, it will be decreased
 *        to the maximum encodable value.
 *        If 0 is passed, an optimal number (greater or equal to 1024) will be calculated based
 *        on performance measurement.
 * @param s2k_cipher symmetric cipher, used for key encryption. Pass NULL for default value.
 * See rnp_op_encrypt_set_cipher for possible values.
 * @return RNP_SUCCESS, RNP_ERROR_NULL_POINTER if op or password is NULL, or another error
 *         code if failed.
 */
RNP_API rnp_result_t rnp_op_encrypt_add_password(rnp_op_encrypt_t op,
                                                 const char *     password,
                                                 const char *     s2k_hash,
                                                 size_t           iterations,
                                                 const char *     s2k_cipher);

/**
 * @brief Set whether output should be ASCII-armored, or binary.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param armored true for armored, false for binary
 * @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_encrypt_set_armor(rnp_op_encrypt_t op, bool armored);

/**
 * @brief set the encryption algorithm
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param cipher NULL-terminated string with cipher's name. One of the "IDEA", "TRIPLEDES",
 *        "CAST5", "BLOWFISH", "AES128", "AES192", "AES256", "TWOFISH", "CAMELLIA128",
 *        "CAMELLIA192", "CAMELLIA256", "SM4".
 * @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_encrypt_set_cipher(rnp_op_encrypt_t op, const char *cipher);

/**
 * @brief set AEAD mode algorithm or disable AEAD usage. By default it is disabled.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param alg NULL-terminated AEAD algorithm name. Use "None" to disable AEAD, or "OCB"
 *            to use AEAD-OCB authenticated encryption.
 *            Note: there is "EAX" mode which is deprecated and should not be used.
 * @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_encrypt_set_aead(rnp_op_encrypt_t op, const char *alg);

/**
 * @brief set chunk length for AEAD mode via number of chunk size bits (refer to the OpenPGP
 *        specification for the details).
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param bits number of bits, currently it must be from 0 to 16.
 * @return RNP_SUCCESS or error code if failed
 */
RNP_API rnp_result_t rnp_op_encrypt_set_aead_bits(rnp_op_encrypt_t op, int bits);

/**
 * @brief set the compression algorithm and level for the inner raw data
 *
 * @param op opaque encrypted context. Must be allocated and initialized
 * @param compression compression algorithm name. Can be one of the "Uncompressed", "ZIP",
 *        "ZLIB", "BZip2". Please note that ZIP is not PkWare's ZIP file format but just a
 *        DEFLATE compressed data (RFC 1951).
 * @param level 0 - 9, where 0 is no compression and 9 is maximum compression level.
 * @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if op or compression is NULL, or
 *         RNP_ERROR_BAD_PARAMETERS if the compression algorithm name is not known.
 */
RNP_API rnp_result_t rnp_op_encrypt_set_compression(rnp_op_encrypt_t op,
                                                    const char *     compression,
                                                    int              level);

/**
 * @brief Set additional encryption flags.
 *
 * @param op opaque encrypting context. Must be allocated and initialized.
 * @param flags encryption flags. ORed combination of RNP_ENCRYPT_* values.
 *              Following flags are supported:
 *              RNP_ENCRYPT_NOWRAP - do not wrap the data in a literal data packet. This
 *              would allow to encrypt already signed data.
 *
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_encrypt_set_flags(rnp_op_encrypt_t op, uint32_t flags);

/**
 * @brief set the internally stored file name for the data being encrypted
 *
 * @param op opaque encrypted context. Must be allocated and initialized
 * @param filename file name as NULL-terminated string. May be empty string. Value "_CONSOLE"
 *                 may have specific processing (see RFC 4880 for the details), depending on
 *                 implementation.
 * @return RNP_SUCCESS on success (this call cannot fail apart from a NULL op), or
 *         RNP_ERROR_NULL_POINTER if op is NULL. If the resulting message
 *         uses v6 framing (e.g. SEIPDv2 encryption, or all-v6 signing keys), the value
 *         set here is silently omitted from the literal data packet at execute time
 *         (with a warning logged), since RFC 9580 says the filename SHOULD NOT be set
 *         on v6 literal data packets.
 */
RNP_API rnp_result_t rnp_op_encrypt_set_file_name(rnp_op_encrypt_t op, const char *filename);

/**
 * @brief set the internally stored file modification date for the data being encrypted
 *
 * @param op opaque encrypted context. Must be allocated and initialized
 * @param mtime time in seconds since Jan, 1 1970. 32 bit unsigned integer datatype is used
 *              here instead of 64 bit (like modern timestamps do) because in OpenPGP messages
 *              times are stored as 32-bit unsigned integers.
 * @return RNP_SUCCESS on success (this call cannot fail apart from a NULL op), or
 *         RNP_ERROR_NULL_POINTER if op is NULL. If the resulting message
 *         uses v6 framing (e.g. SEIPDv2 encryption, or all-v6 signing keys), the value
 *         set here is silently omitted from the literal data packet at execute time
 *         (with a warning logged), since RFC 9580 says the timestamp SHOULD NOT be set
 *         on v6 literal data packets.
 */
RNP_API rnp_result_t rnp_op_encrypt_set_file_mtime(rnp_op_encrypt_t op, uint32_t mtime);

/**
 * @brief Set whether the encrypted message uses text or binary format.
 *
 *  When text is true, the literal data packet format is 'u' (text) and signatures
 *  added via rnp_op_encrypt_add_signature() are canonical text signatures (type 0x01).
 *  LF and CRLF line endings are converted to CRLF for hashing; any other bytes,
 *  including extra CRs before LF and a trailing CR at end of file, are hashed as-is.
 *
 * @param op opaque encrypting context.
 * @param text whether to use text format.
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_op_encrypt_set_text(rnp_op_encrypt_t op, bool text);

RNP_API rnp_result_t rnp_op_encrypt_execute(rnp_op_encrypt_t op);
RNP_API rnp_result_t rnp_op_encrypt_destroy(rnp_op_encrypt_t op);

/**
 * @brief Get the canonical JSON operation receipt for this encryption
 *        operation.
 *
 * The receipt has the same schema and encoding as returned by
 * rnp_op_sign_get_receipt() (see docs/receipts.adoc). Its operation field is
 * "encrypt"; key_fingerprints lists recipient keys and, for encrypt-and-sign,
 * the signing keys.
 *
 * Must be called after rnp_op_encrypt_execute(). The receipt is available even
 * when execute() failed. The caller owns the returned string and must free it
 * with rnp_buffer_destroy().
 *
 * @param op encryption operation context.
 * @param receipt on success the allocated canonical JSON receipt string.
 * @return RNP_SUCCESS, RNP_ERROR_NULL_POINTER, RNP_ERROR_BAD_STATE, or
 *         RNP_ERROR_OUT_OF_MEMORY.
 */
RNP_API rnp_result_t rnp_op_encrypt_get_receipt(rnp_op_encrypt_t op, char **receipt);

/**
 * @brief Get the symmetric session key generated by the encryption operation.
 *
 *  On success, cipher and key are allocated for the caller and must be freed with
 *  rnp_buffer_destroy(). The key contents should be cleared with rnp_buffer_clear()
 *  before freeing.
 *
 * @param op opaque encrypting context, with execute() called successfully.
 * @param cipher on success the cipher name is stored here.
 * @param key on success the session key bytes are stored here.
 * @param key_len on success the session key length is stored here.
 * @return RNP_SUCCESS on success, RNP_ERROR_NOT_FOUND if no session key is available,
 *         or another error code.
 */
RNP_API rnp_result_t rnp_op_encrypt_get_session_key(rnp_op_encrypt_t op,
                                                    char **          cipher,
                                                    uint8_t **       key,
                                                    size_t *         key_len);

/**
 * @brief Process an OpenPGP message from input and write its payload to output.
 *        Success means the message was processed under the current integrity policy.
 *        It does not mean an encryption layer was present: literal data and compressed
 *        data succeed as well. When encryption integrity was validated, signatures on
 *        that data are ignored (RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT). A signature-only
 *        message is not covered by that flag.
 *
 *        This function does not return protection details. It creates an operation,
 *        sets only RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT, executes, and destroys that
 *        operation before returning, on both success and failure. The caller therefore
 *        cannot query it afterwards. To read mode, cipher, the integrity flag, or
 *        recipients, call rnp_op_verify_create(), rnp_op_verify_execute(), and
 *        rnp_op_verify_get_protection_info(), then rnp_op_verify_destroy(). The caller
 *        owns that operation. See rnp_op_verify_get_protection_info() for how to read
 *        valid together with the result code and the mode string. A refused
 *        Symmetrically Encrypted Data packet fails here with RNP_ERROR_DECRYPT_FAILED
 *        and does not write a payload.
 *
 * @param ffi initialized FFI object. Cannot be NULL.
 * @param input source message. Cannot be NULL.
 * @param output payload is written here when processing succeeds. Cannot be NULL.
 * @return RNP_SUCCESS if the message was processed and the payload was written, or any
 *         other value on error.
 */
RNP_API rnp_result_t rnp_decrypt(rnp_ffi_t ffi, rnp_input_t input, rnp_output_t output);

/**
 *  @brief retrieve the raw data for a public key
 *
 *  This will always be PGP packets and will never include ASCII armor.
 *
 *  @param handle the key handle
 *  @param buf
 *  @param buf_len
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if any of the parameters is NULL,
 *          RNP_ERROR_NO_SUITABLE_KEY if the key does not have a public part, or
 *          RNP_ERROR_OUT_OF_MEMORY if the buffer cannot be allocated.
 */
RNP_API rnp_result_t rnp_get_public_key_data(rnp_key_handle_t handle,
                                             uint8_t **       buf,
                                             size_t *         buf_len);

/**
 *  @brief retrieve the raw data for a secret key
 *
 *  If this is a G10 key, this will be the s-expr data. Otherwise, it will
 *  be PGP packets.
 *
 *  Note that this result will never include ASCII armor.
 *
 *  @param handle the key handle
 *  @param buf
 *  @param buf_len
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if any of the parameters is NULL,
 *          RNP_ERROR_NO_SUITABLE_KEY if the key does not have a secret part, or
 *          RNP_ERROR_OUT_OF_MEMORY if the buffer cannot be allocated.
 */
RNP_API rnp_result_t rnp_get_secret_key_data(rnp_key_handle_t handle,
                                             uint8_t **       buf,
                                             size_t *         buf_len);

/** output key information to JSON structure and serialize it to the string
 *
 * @param handle the key handle, could not be NULL
 * @param flags controls which key data is printed, see RNP_JSON_* constants.
 * @param result pointer to the resulting string will be stored here on success. You must
 *               release it afterwards via rnp_buffer_destroy() function call.\n
 *               JSON output will be a JSON object that contains the following members:\n
 * JSON member     | Description
 * ----------------|------------
 *  "type"         | string, key algorithm, see rnp_op_generate_create()
 *  "length"       | integer, key size in bits, see rnp_op_generate_set_bits()
 *  "curve"        | string, curve name, see rnp_op_generate_set_curve()
 *  "keyid"        | string, hexadecimal PGP key id
 *  "fingerprint"  | string, hexadecimal PGP key fingerprint
 *  "grip"         | string, hexadecimal PGP key grip
 *  "revoked"      | boolean, true if key is revoked
 *  "creation time"| integer, creation time in seconds since Jan, 1 1970 UTC
 *  "expiration"   | integer, see rnp_op_generate_set_expiration()
 *  "usage"        | array of strings, see rnp_op_generate_add_usage()
 *  "subkey grips" | array of strings, hexadecimal PGP key grips of subkeys
 *  "public key"   | object, describes public key, see description below
 *  "secret key"   | object, describes secret key, see description below
 *  "userids"      | array of strings, user ID-s
 *  "signatures"   | array of objects, each object represents a signature
 *               "public key" object can contain the following members:
 * JSON member     | Description
 * ----------------|------------
 *  "present"      | boolean, true of public key is present
 *  "mpis"         | object, contains MPI-s of the key
 *               "secret key" object can contain the following members:
 * JSON member     | Description
 * ----------------|------------
 *  "present"      | boolean, true of secret key is present
 *  "mpis"         | object, contains MPI-s of the key, can be null
 *  "locked"       | boolean, true if the key is locked
 *  "protected"    | boolean, true if the secret key is protected
 *               The "signatures" member is present only if the flag RNP_JSON_SIGNATURES
 *               is set. Each signature object can contain the following members:
 * JSON member     | Description
 * ----------------|------------
 *  "userid"       | integer, index of user id, primary key only
 *  "trust"        | object, trust level, see description below
 *  "usage"        | array of strings, see rnp_op_generate_add_usage()
 *  "preferences"  | object, see description of "preferences" in rnp_generate_key_json()
 *  "version"      | integer, version
 *  "type"         | string, signature type (textual)
 *  "key type"     | string, key algorithm used for signature
 *  "hash"         | string, hash algorithm used for signature
 *  "creation time"| integer, creation time in seconds since Jan, 1 1970 UTC
 *  "expiration"   | integer, see rnp_op_generate_set_expiration()
 *  "signer"       | object, describes signing key
 *  "mpis"         | object, MPI-s of the signature
 *               The "trust" object member in signature object contains two members:
 * JSON member     | Description
 * ----------------|------------
 *  "level"        | integer, trust level
 *  "amount"       | integer, trust amount. See OpenPGP RFC for details.
 *               The format of the "mpis" object in the "signatures", "public key" and
 *               "secret key" members may vary and depends on the key algorithm.
 *               But generally they contain hexadecimal strings representing
 *               MPI-s (multi-precision integers) of the key or signature.\n
 *               Algorithms which do not use MPI-s (Ed25519, X25519, Ed448, X448 and the
 *               post-quantum algorithms) provide hexadecimal strings "pub" (public key),
 *               "priv" (secret key) and "sig" (signature) instead.\n
 *               "mpis" objects are present if the flags argument contains
 *               RNP_JSON_SIGNATURE_MPIS,RNP_JSON_PUBLIC_MPIS and RNP_JSON_SECRET_MPIS
 *               flag respectively.\n
 *               Example of the JSON output string:\n
 *
 *                   {
 *                    "type":"ECDSA",
 *                    "length":256,
 *                    "curve":"NIST P-256",
 *                    "keyid":"014F7B24CD14F2A5",
 *                    "fingerprint":"9034431D2F803D20F9840833014F7B24CD14F2A5",
 *                    "grip":"B5331B92954B51C72904B97527EC85BEC4FF3154",
 *                    "revoked":false,
 *                    "creation time":1683104807,
 *                    "expiration":0,
 *                    "usage":[
 *                      "sign"
 *                    ],
 *                    "subkey grips":[
 *                      "E50D9738D779A587425248D3483DB8E1805B0174"
 *                    ],
 *                    "public key":{
 *                      "present":true
 *                    },
 *                    "secret key":{
 *                      "present":true,
 *                      "locked":true,
 *                      "protected":true
 *                    },
 *                    "userids":[
 *                      "test0"
 *                    ]
 *                  }
 *
 *
 * @return RNP_SUCCESS or error code if failed.
 */
RNP_API rnp_result_t rnp_key_to_json(rnp_key_handle_t handle, uint32_t flags, char **result);

/** create an identifier iterator
 *
 *  @param ffi
 *  @param it pointer that will be set to the created iterator
 *  @param identifier_type the type of identifier ("userid", "keyid", "grip", "fingerprint")
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if any of the parameters is NULL,
 *          or RNP_ERROR_BAD_PARAMETERS if identifier_type is not one of the known types.
 */
RNP_API rnp_result_t rnp_identifier_iterator_create(rnp_ffi_t                  ffi,
                                                    rnp_identifier_iterator_t *it,
                                                    const char *identifier_type);

/** retrieve the next item from an iterator
 *
 *  @param it the iterator
 *  @param identifier pointer that will be set to the identifier value.
 *         Must not be NULL. This buffer should not be freed by the application.
 *         It will be modified by subsequent calls to this function, and its
 *         life is tied to the iterator.
 *  @return RNP_SUCCESS on success (also at the end of the iterator, in which case
 *          *identifier is set to NULL), RNP_ERROR_NULL_POINTER if it or identifier is NULL,
 *          or RNP_ERROR_GENERIC if the next identifier could not be retrieved.
 */
RNP_API rnp_result_t rnp_identifier_iterator_next(rnp_identifier_iterator_t it,
                                                  const char **             identifier);

/** destroy an identifier iterator
 *
 *  @param it the iterator object
 *  @return RNP_SUCCESS (also when it is NULL, in which case nothing is done)
 */
RNP_API rnp_result_t rnp_identifier_iterator_destroy(rnp_identifier_iterator_t it);

/** Read from input and write to output
 *
 *  @param input stream to read data from
 *  @param output stream to write data to
 *  @return RNP_SUCCESS on success, RNP_ERROR_NULL_POINTER if input or output is NULL, or
 *          RNP_ERROR_READ or RNP_ERROR_WRITE if the data could not be read or written.
 */
RNP_API rnp_result_t rnp_output_pipe(rnp_input_t input, rnp_output_t output);

/** Set line length for armored output
 *
 *  @param output stream to configure
 *  @param llen line length in characters [16..76]
 *  @return RNP_SUCCESS on success, or RNP_ERROR_BAD_PARAMETERS if output is NULL, llen is
 *          0 or out of range, or the output is not an armored one.
 */
RNP_API rnp_result_t rnp_output_armor_set_line_length(rnp_output_t output, size_t llen);

/**
 * @brief Return cryptographic backend library name.
 *
 * May be called concurrently from multiple threads.
 *
 * @return Backend name string. Currently supported
 * backends are "Botan" and "OpenSSL".
 */
RNP_API const char *rnp_backend_string();

/**
 * @brief Return cryptographic backend library version.
 *
 * May be called concurrently from multiple threads.
 *
 * @return Version string.
 */
RNP_API const char *rnp_backend_version();

#if defined(__cplusplus)
}

#endif

/**
 * Feature strings.
 */
#ifndef RNP_FEATURE_SYMM_ALG

#define RNP_FEATURE_SYMM_ALG "symmetric algorithm"
#define RNP_FEATURE_AEAD_ALG "aead algorithm"
#define RNP_FEATURE_PROT_MODE "protection mode"
#define RNP_FEATURE_PK_ALG "public key algorithm"
#define RNP_FEATURE_HASH_ALG "hash algorithm"
#define RNP_FEATURE_COMP_ALG "compression algorithm"
#define RNP_FEATURE_CURVE "elliptic curve"

#endif

/**
 * Certification signature type strings.
 */
#define RNP_CERTIFICATION_GENERIC "generic"
#define RNP_CERTIFICATION_PERSONA "persona"
#define RNP_CERTIFICATION_CASUAL "casual"
#define RNP_CERTIFICATION_POSITIVE "positive"

/** Algorithm Strings
 */
#ifndef RNP_ALGNAME_PLAINTEXT

#define RNP_ALGNAME_PLAINTEXT "PLAINTEXT"
#define RNP_ALGNAME_RSA "RSA"
#define RNP_ALGNAME_ELGAMAL "ELGAMAL"
#define RNP_ALGNAME_DSA "DSA"
#define RNP_ALGNAME_ECDH "ECDH"
#define RNP_ALGNAME_ECDSA "ECDSA"
#define RNP_ALGNAME_EDDSA "EDDSA"
/* Persistent symmetric keys (draft-ietf-openpgp-persistent-symmetric-keys).
 * Always defined so that callers can compile against the name regardless of
 * the build; whether the algorithm is actually available is reported by
 * rnp_supports_feature(). */
#define RNP_ALGNAME_PERSISTENT_SYMMETRIC "Persistent Symmetric"
#if defined(RNP_CRYPTO_REFRESH)
#define RNP_ALGNAME_ED25519 "ED25519"
#define RNP_ALGNAME_X25519 "X25519"
#define RNP_ALGNAME_ED448 "ED448"
#define RNP_ALGNAME_X448 "X448"
#endif
/* PQC algorithm names are always defined so that callers can compile against them
 * regardless of the build. Whether the algorithms are actually available is reported
 * by rnp_supports_feature(). */
#define RNP_ALGNAME_KYBER768_X25519 "ML-KEM-768+X25519"
#define RNP_ALGNAME_KYBER1024_X448 "ML-KEM-1024+X448"
#define RNP_ALGNAME_KYBER768_P384 "ML-KEM-768+ECDH-P384"
#define RNP_ALGNAME_KYBER1024_P521 "ML-KEM-1024+ECDH-P521"
#define RNP_ALGNAME_KYBER768_BP384 "ML-KEM-768+ECDH-BP384"
#define RNP_ALGNAME_KYBER1024_BP512 "ML-KEM-1024+ECDH-BP512"
#define RNP_ALGNAME_DILITHIUM3_ED25519 "ML-DSA-65+ED25519"
#define RNP_ALGNAME_DILITHIUM5_ED448 "ML-DSA-87+ED448"
#define RNP_ALGNAME_DILITHIUM3_P384 "ML-DSA-65+ECDSA-P384"
#define RNP_ALGNAME_DILITHIUM5_P521 "ML-DSA-87+ECDSA-P521"
#define RNP_ALGNAME_DILITHIUM3_BP384 "ML-DSA-65+ECDSA-BP384"
#define RNP_ALGNAME_DILITHIUM5_BP512 "ML-DSA-87+ECDSA-BP512"
#define RNP_ALGNAME_SPHINCSPLUS_SHAKE_128f "SLH-DSA-SHAKE-128f"
#define RNP_ALGNAME_SPHINCSPLUS_SHAKE_128s "SLH-DSA-SHAKE-128s"
#define RNP_ALGNAME_SPHINCSPLUS_SHAKE_256s "SLH-DSA-SHAKE-256s"
#define RNP_ALGNAME_IDEA "IDEA"
#define RNP_ALGNAME_TRIPLEDES "TRIPLEDES"
#define RNP_ALGNAME_CAST5 "CAST5"
#define RNP_ALGNAME_BLOWFISH "BLOWFISH"
#define RNP_ALGNAME_TWOFISH "TWOFISH"
#define RNP_ALGNAME_AES_128 "AES128"
#define RNP_ALGNAME_AES_192 "AES192"
#define RNP_ALGNAME_AES_256 "AES256"
#define RNP_ALGNAME_CAMELLIA_128 "CAMELLIA128"
#define RNP_ALGNAME_CAMELLIA_192 "CAMELLIA192"
#define RNP_ALGNAME_CAMELLIA_256 "CAMELLIA256"
#define RNP_ALGNAME_SM2 "SM2"
#define RNP_ALGNAME_SM3 "SM3"
#define RNP_ALGNAME_SM4 "SM4"
#define RNP_ALGNAME_MD5 "MD5"
#define RNP_ALGNAME_SHA1 "SHA1"
#define RNP_ALGNAME_SHA256 "SHA256"
#define RNP_ALGNAME_SHA384 "SHA384"
#define RNP_ALGNAME_SHA512 "SHA512"
#define RNP_ALGNAME_SHA224 "SHA224"
#define RNP_ALGNAME_SHA3_256 "SHA3-256"
#define RNP_ALGNAME_SHA3_512 "SHA3-512"
#define RNP_ALGNAME_RIPEMD160 "RIPEMD160"
#define RNP_ALGNAME_CRC24 "CRC24"
#define RNP_ALGNAME_ZLIB "ZLib"
#define RNP_ALGNAME_BZIP2 "BZip2"
#define RNP_ALGNAME_ZIP "ZIP"

/* SHA1 is not considered secured anymore and SHOULD NOT be used to create messages (as per
 * Appendix C of RFC 4880-bis-02). SHA2 MUST be implemented.
 * Let's preempt this by specifying SHA256 - gpg interoperates just fine with SHA256 - agc,
 * 20090522
 */
#define DEFAULT_HASH_ALG RNP_ALGNAME_SHA256

/* Default symmetric algorithm */
#define DEFAULT_SYMM_ALG RNP_ALGNAME_AES_256

/* Keystore format: GPG, KBX (pub), G10 (sec), GPG21 ( KBX for pub, G10 for sec) */
#define RNP_KEYSTORE_GPG ("GPG")
#define RNP_KEYSTORE_KBX ("KBX")
#define RNP_KEYSTORE_G10 ("G10")
#define RNP_KEYSTORE_GPG21 ("GPG21")

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * @brief Parameters for the human-readable entropy encoding utility
 *        (rnp_entropy_encode_human_readable and friends).
 *
 *  This is a generic encoding for representing random entropy in a form
 *  that a human can transcribe accurately (e.g. from a printout). The
 *  caller chooses the alphabet, group size, and whether to include
 *  a checksum line and/or group identifiers for order-independent entry.
 *
 *  The flat form is just the entropy characters concatenated, suitable
 *  for use as a passphrase (e.g. for symmetric OpenPGP encryption).
 *  The structured form is the same characters split into groups with
 *  optional identifiers and checksum, suitable for display to the user.
 */
typedef struct rnp_entropy_encoding_params_t {
    /** Alphabet for the entropy characters. NULL = "0123456789ABCDEF" (hex).
     *  Must be a power of two in length and at most 256 entries. Each
     *  character must be unique. */
    const char *alphabet;
    /** Number of entropy bits to encode. 0 = 256. Must be an exact
     *  multiple of (log2(alphabet_size) * group_size). */
    size_t entropy_bits;
    /** Number of entropy characters per data group. 0 = 4. */
    size_t group_size;
    /** If true, OMIT group identifiers from the structured form. Default
     *  (false) includes identifiers so the user can enter groups in any
     *  order. The checksum line uses a separate identifier
     *  (see checksum_id). */
    bool disable_group_ids;
    /** If true, OMIT the checksum line. Default (false) includes a
     *  checksum line consisting of the first checksum_bits bits of
     *  SHA-256(entropy), encoded as one data group. */
    bool disable_checksum;
    /** Number of bits in the checksum. 0 = 16. Must produce an integer
     *  number of alphabet characters when divided by log2(alphabet_size). */
    size_t checksum_bits;
    /** Identifier for the checksum line. Must NOT be a character in the
     *  alphabet. 0 (NUL) = auto-pick the first printable ASCII character
     *  not in the alphabet. */
    char checksum_id;
    /** Separator between groups in the structured form. NULL = " "
     *  (single space). */
    const char *separator;
} rnp_entropy_encoding_params_t;

/**
 * @brief Generate fresh entropy and encode it as a human-readable string.
 *
 *  Generates `entropy_bits` worth of cryptographically random bytes via
 *  the FFI's RNG, encodes them according to `params`, and returns two
 *  strings:
 *
 *  - `structured_form`: the human-readable form with groups, identifiers,
 *    and checksum (for display).
 *  - `flat_form`: the entropy characters concatenated without structure
 *    (for use as a passphrase, e.g. for `rnp_op_encrypt_add_password`).
 *
 *  Either output pointer may be NULL if the caller only needs one form.
 *  Non-NULL output pointers must be freed via `rnp_buffer_destroy()`.
 *
 * @param ffi populated FFI structure, cannot be NULL.
 * @param params encoding parameters. May be NULL for all-defaults.
 * @param structured_form on success, the structured human-readable form.
 *        May be NULL.
 * @param flat_form on success, the flat passphrase form. May be NULL.
 * @return RNP_SUCCESS on success, RNP_ERROR_BAD_PARAMETERS for invalid params.
 */
RNP_API rnp_result_t
rnp_entropy_encode_human_readable(rnp_ffi_t                            ffi,
                                  const rnp_entropy_encoding_params_t *params,
                                  char **                              structured_form,
                                  char **                              flat_form);

/**
 * @brief Parse a structured human-readable entropy encoding and return
 *        the flat passphrase form.
 *
 *  Validates the checksum (if `params->include_checksum` is true), then
 *  returns the flat form suitable for use as a passphrase.
 *
 *  Groups may appear in any order if `params->include_group_ids` is true.
 *  The checksum line is identified by its `checksum_id` character.
 *
 * @param structured_form the structured form, cannot be NULL.
 * @param params encoding parameters. May be NULL for all-defaults.
 * @param flat_form on success, the flat passphrase form. Caller must
 *        free via `rnp_buffer_destroy()`.
 * @return RNP_SUCCESS on success. RNP_ERROR_SIGNATURE_INVALID if the
 *         checksum does not match. RNP_ERROR_BAD_PARAMETERS for malformed
 *         input or invalid params.
 */
RNP_API rnp_result_t rnp_entropy_decode_human_readable(
  const char *structured_form, const rnp_entropy_encoding_params_t *params, char **flat_form);

/**
 * @brief Validate the checksum of a structured human-readable entropy
 *        encoding without extracting the flat form.
 *
 * @param structured_form the structured form, cannot be NULL.
 * @param params encoding parameters. May be NULL for all-defaults.
 * @return RNP_SUCCESS if valid. RNP_ERROR_SIGNATURE_INVALID if the
 *         checksum does not match. RNP_ERROR_BAD_PARAMETERS for malformed
 *         input or invalid params.
 */
RNP_API rnp_result_t rnp_entropy_encoding_validate(
  const char *structured_form, const rnp_entropy_encoding_params_t *params);

/**
 * @brief Parameters for backup archive creation/loading.
 */
typedef struct rnp_backup_archive_params_t {
    /** Hash algorithm for the signature, e.g. "SHA256". NULL = default. */
    const char *hash;
    /** Cipher for encryption, e.g. "AES256". NULL = default. */
    const char *cipher;
    /** AEAD algorithm, e.g. "OCB". NULL = no AEAD preference. */
    const char *aead;
} rnp_backup_archive_params_t;

/**
 * @brief Create a signed and encrypted backup archive of one or more
 *        secret keys.
 *
 *  Each key in `keys_to_backup` is exported as a transferable secret key
 *  (with subkeys) and concatenated into a single literal data block.
 *  The block is signed with `signing_key`, then encrypted to
 *  `encryption_key`. The result is a standard OpenPGP message that can
 *  be stored anywhere (file, blob, message attachment).
 *
 *  See `docs/develop/backup-format.adoc` for the wire format.
 *
 * @param ffi populated FFI structure, cannot be NULL.
 * @param keys_to_backup array of secret key handles to include.
 * @param key_count number of entries in keys_to_backup.
 * @param signing_key secret key to sign the archive. Must have sign flag.
 * @param encryption_key public key to encrypt the archive to.
 * @param params optional parameters (cipher, hash, AEAD). May be NULL.
 * @param output destination for the encrypted archive.
 * @return RNP_SUCCESS on success, error code otherwise.
 */
RNP_API rnp_result_t rnp_backup_archive_create(rnp_ffi_t         ffi,
                                               rnp_key_handle_t *keys_to_backup,
                                               size_t            key_count,
                                               rnp_key_handle_t  signing_key,
                                               rnp_key_handle_t  encryption_key,
                                               const rnp_backup_archive_params_t *params,
                                               rnp_output_t                       output);

/**
 * @brief Decrypt and verify a backup archive, importing all recovered
 *        secret keys into the FFI.
 *
 *  Decrypts the archive using `decryption_key` (the secret pair of the
 *  encryption_key used at create time), verifies the signature against
 *  the public component of `signing_key_public`, and imports all
 *  recovered transferable secret keys into the FFI's secret keyring.
 *
 *  If the signature does not verify, no keys are imported and the
 *  function returns RNP_ERROR_SIGNATURE_INVALID.
 *
 * @param ffi populated FFI structure, cannot be NULL.
 * @param input source containing the encrypted archive.
 * @param decryption_key secret key matching the encryption_key used at
 *        create time.
 * @param signing_key_public public component of the signing_key used at
 *        create time.
 * @return RNP_SUCCESS on success, RNP_ERROR_SIGNATURE_INVALID if the
 *         signature does not verify.
 */
RNP_API rnp_result_t rnp_backup_archive_load(rnp_ffi_t        ffi,
                                             rnp_input_t      input,
                                             rnp_key_handle_t decryption_key,
                                             rnp_key_handle_t signing_key_public);

#if defined(__cplusplus)
}

#endif

#endif
