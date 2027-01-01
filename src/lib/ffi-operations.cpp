/*-
 * Copyright (c) 2026, Ribose Inc.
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
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <rnp/rnp.h>
#include <cinttypes>
#include "ffi-operations.h"
#include "ffi-priv-types.h"
#include "crypto/alg_registry.h"
#include "logging.h"
#include "key_material.hpp"
#include "utils.h"

#define FFI_LOG(ffi, ...)                       \
    do {                                        \
        if (ffi && ffi->errs) {                 \
            RNP_LOG_FD(ffi->errs, __VA_ARGS__); \
        } else {                                \
            RNP_LOG(__VA_ARGS__);               \
        }                                       \
    } while (0)

namespace rnp {
namespace ffi {

/* -------------------------------------------------------------------------
 * Shared request validation/defaulting
 * ------------------------------------------------------------------------- */

rnp_result_t
SignConfig::set_flags(rnp_ffi_t ffi, uint32_t flags)
{
    no_wrap = extract_flag(flags, RNP_ENCRYPT_NOWRAP);
    if (flags) {
        FFI_LOG(ffi, "Unknown operation flags: %x", flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}

void
SignConfig::apply(rnp_ctx_t &ctx) const noexcept
{
    ctx.filename = filename;
    ctx.filemtime = filemtime;
    ctx.sigcreate = sigcreate;
    ctx.sigexpire = sigexpire;
    ctx.halg = halg;
    ctx.zalg = zalg;
    ctx.zlevel = zlevel;
    ctx.armor = armor;
    ctx.no_wrap = no_wrap;
    ctx.sig_text = sig_text;
    ctx.literal_format = literal_format;
}

/* Validate and default the per-signature requests, then append the resolved
 * signer info to ctx.signers. Shared by SignRequest::prepare() and
 * EncryptRequest::prepare() so signing validation has a single location. */
static rnp_result_t
resolve_signers(rnp_ffi_t                                  ffi,
                const std::list<rnp_op_sign_signature_st> &requests,
                const SignConfig &                         config,
                std::list<rnp_signer_info_t> &             signers)
{
    signers.clear();
    for (const auto &sig : requests) {
        if (!sig.key) {
            return RNP_ERROR_NO_SUITABLE_KEY;
        }
        rnp_signer_info_t sinfo{};
        sinfo.key = sig.key;
        sinfo.halg = sig.hash_set ? sig.halg : config.halg;
        sinfo.sigexpire = sig.expiry_set ? sig.sigexpire : config.sigexpire;
        sinfo.sigcreate = sig.create_set ? sig.sigcreate : config.sigcreate;
        rnp_ffi_t sigffi = sig.ffi ? sig.ffi : ffi;
        if (sinfo.key->external() && !ffi->external_signer_cb) {
            FFI_LOG(sigffi, "External signer callback is not set");
            return RNP_ERROR_SIGNING_FAILED;
        }
        /* Re-check the signer key algorithm at execute time so rules added
         * after add_signature cannot bypass the active profile. Creation
         * actions refuse both warn and deny unless an override allows the
         * subject (RFC 9580: do not emit weak output because a peer asked). */
        const uint64_t now = ffi->context.time();
        uint32_t       bits = 0;
        if (sinfo.key->material()) {
            bits = static_cast<uint32_t>(sinfo.key->material()->bits());
        }
        rnp::SecurityVerdict pk_verdict =
          rnp::check_public_key_subject(ffi->context.profile,
                                        sinfo.key->alg(),
                                        bits,
                                        sinfo.key->curve(),
                                        static_cast<uint8_t>(sinfo.key->version()),
                                        rnp::SecurityAction::SignData,
                                        now,
                                        rnp::KeyUsage::Sign);
        if (pk_verdict != rnp::SecurityVerdict::Allow) {
            const char *alg_name = rnp::registry::pk_name_by_id(sinfo.key->alg());
            FFI_LOG(
              sigffi,
              "Refusing to sign with key algorithm '%s' disallowed by the security profile",
              alg_name ? alg_name : "unknown");
            return RNP_ERROR_DEPRECATED_ALGORITHM;
        }
        /* Refuse weak hash algorithms unless enabled by the security profile. */
        rnp::SecurityDecision hd = rnp::check_hash_subject(ffi->context.profile,
                                                           sinfo.halg,
                                                           rnp::SecurityAction::SignData,
                                                           rnp::SecurityUsage::SignatureData,
                                                           now);
        if (hd.verdict != rnp::SecurityVerdict::Allow) {
            const char *hash_name =
              rnp::registry::display_name(rnp::registry::AlgType::Hash, (unsigned) sinfo.halg);
            FFI_LOG(sigffi,
                    "Refusing to sign with weak hash algorithm '%s'",
                    hash_name ? hash_name : "unknown");
            return RNP_ERROR_SIG_WEAK_HASH;
        }
        signers.push_back(sinfo);
    }
    return RNP_SUCCESS;
}

void
SignRequest::apply(rnp_ctx_t &ctx) const noexcept
{
    config.apply(ctx);
    ctx.clearsign = clearsign;
    ctx.detached = detached;
    ctx.timestamp = timestamp;
}

rnp_result_t
SignRequest::prepare(rnp_ffi_t ffi, rnp_ctx_t &ctx)
{
    /* Default the hash algorithm if none was specified. */
    if (!config.halg) {
        config.halg = DEFAULT_PGP_HASH_ALG;
    }
    if (timestamp) {
        /* A timestamp signature hashes no document bytes: text canonicalization and the
         * cleartext framework do not apply, and a target signature must be supplied. */
        if (clearsign || config.sig_text) {
            FFI_LOG(ffi,
                    "Timestamp signatures cannot be combined with text or cleartext mode");
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    apply(ctx);
    ctx.external_signer.cb = ffi->external_signer_cb;
    ctx.external_signer.app_ctx = ffi->external_signer_ctx;
    rnp_result_t ret = resolve_signers(ffi, signers, config, ctx.signers);
    if (!ret && timestamp && ctx.signers.empty()) {
        FFI_LOG(ffi, "Timestamp signing requires at least one signer");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return ret;
}

rnp_result_t
EncryptRequest::add_password(rnp_ffi_t          ffi,
                             const std::string &password,
                             pgp_hash_alg_t     halg,
                             pgp_symm_alg_t     symm_alg,
                             size_t             iterations)
{
    /* Reuse the engine context password derivation so S2K defaults and key
     * derivation happen once, at the same point as before. */
    rnp_ctx_t    ctx(ffi->context, ffi->key_provider, ffi->pass_provider);
    rnp_result_t ret = ctx.add_encryption_password(password, halg, symm_alg, iterations);
    if (ret) {
        return ret;
    }
    passwords.splice(passwords.end(), ctx.passwords);
    return RNP_SUCCESS;
}

void
EncryptRequest::apply(rnp_ctx_t &ctx) const noexcept
{
    config.apply(ctx);
    ctx.ealg = ealg;
    ctx.ealg_explicit = ealg_explicit;
    ctx.aalg = aalg;
    ctx.abits = abits;
#if defined(ENABLE_CRYPTO_REFRESH)
    ctx.enable_pkesk_v6 = enable_pkesk_v6;
    ctx.enable_skesk_v6 = enable_skesk_v6;
#endif
#if defined(ENABLE_PQC)
    ctx.pref_pqc_enc_subkey = pref_pqc_enc_subkey;
    ctx.pref_pqc_sign_subkey = pref_pqc_sign_subkey;
#endif
    ctx.recipients = recipients;
    ctx.passwords = passwords;
}

rnp_result_t
EncryptRequest::prepare(rnp_ffi_t ffi, rnp_ctx_t &ctx)
{
    /* Default the hash algorithm if none was specified. */
    if (!config.halg) {
        config.halg = DEFAULT_PGP_HASH_ALG;
    }
    apply(ctx);
    /* Derive the symmetric algorithm from the recipients' preferred
     * algorithms, unless it was explicitly set by the caller. */
    if (!ealg_explicit) {
        ctx.derive_ealg();
    }
    const uint64_t now = ffi->context.time();
    if (rnp::check_cipher_subject(
          ffi->context.profile, ctx.ealg, rnp::SecurityAction::Encrypt, now)
          .verdict != rnp::SecurityVerdict::Allow) {
        FFI_LOG(ffi, "Refusing to encrypt with deprecated/disallowed cipher");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    for (const auto &pass : ctx.passwords) {
        if (rnp::check_cipher_subject(
              ffi->context.profile, pass.s2k_cipher, rnp::SecurityAction::Encrypt, now)
              .verdict != rnp::SecurityVerdict::Allow) {
            FFI_LOG(ffi, "Refusing to encrypt SKESK with deprecated/disallowed cipher");
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (rnp::check_hash_subject(ffi->context.profile,
                                    pass.s2k.hash_alg,
                                    rnp::SecurityAction::Encrypt,
                                    rnp::SecurityUsage::S2kKdf,
                                    now)
              .verdict != rnp::SecurityVerdict::Allow) {
            FFI_LOG(ffi, "Refusing to encrypt SKESK with deprecated/disallowed hash");
            return RNP_ERROR_BAD_PARAMETERS;
        }
        /* Evaluate the S2K parameters as a subject too (type, iterations). */
        rnp::SecuritySubject s2k_subject;
        s2k_subject.type = rnp::FeatureType::S2k;
        s2k_subject.action = rnp::SecurityAction::Encrypt;
        s2k_subject.s2k_type = static_cast<uint8_t>(pass.s2k.specifier);
        if (pass.s2k.specifier == PGP_S2KS_ITERATED_AND_SALTED) {
            s2k_subject.s2k_iterations = pgp_s2k_decode_iterations(pass.s2k.iterations);
        }
        if (ffi->context.profile.check(s2k_subject, now).verdict !=
            rnp::SecurityVerdict::Allow) {
            FFI_LOG(ffi, "Refusing to encrypt SKESK with disallowed S2K parameters");
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    /* Validate all recipients before any output is produced. */
    for (auto *recipient : ctx.recipients) {
        uint32_t bits = 0;
        if (recipient->material()) {
            bits = static_cast<uint32_t>(recipient->material()->bits());
        }
        rnp::SecurityVerdict rv =
          rnp::check_public_key_subject(ffi->context.profile,
                                        recipient->alg(),
                                        bits,
                                        recipient->curve(),
                                        static_cast<uint8_t>(recipient->version()),
                                        rnp::SecurityAction::Encrypt,
                                        now,
                                        rnp::KeyUsage::Encrypt);
        if (rv != rnp::SecurityVerdict::Allow) {
            FFI_LOG(ffi, "Refusing to encrypt to deprecated/disallowed recipient key");
            return RNP_ERROR_DEPRECATED_ALGORITHM;
        }
        /* ECDH KDF hash use. */
        if (recipient->alg() == PGP_PKA_ECDH) {
            auto *ecdh = dynamic_cast<pgp::ECDHKeyMaterial *>(recipient->material());
            if (ecdh && ecdh->kdf_hash_alg()) {
                rnp::SecuritySubject kdf_subject;
                kdf_subject.type = rnp::FeatureType::Hash;
                kdf_subject.feature = static_cast<int>(ecdh->kdf_hash_alg());
                kdf_subject.usage = rnp::SecurityUsage::EcdhKdf;
                kdf_subject.action = rnp::SecurityAction::Encrypt;
                if (ffi->context.profile.check(kdf_subject, now).verdict !=
                    rnp::SecurityVerdict::Allow) {
                    FFI_LOG(ffi, "Refusing to encrypt with a disallowed ECDH KDF hash");
                    return RNP_ERROR_DEPRECATED_ALGORITHM;
                }
            }
        }
    }
    /* Container/integrity subjects for creation. */
    {
        rnp::SecuritySubject integrity_subject;
        integrity_subject.type = rnp::FeatureType::Integrity;
        integrity_subject.action = rnp::SecurityAction::Encrypt;
        if (ctx.aalg != PGP_AEAD_NONE) {
            rnp::SecuritySubject aead_subject;
            aead_subject.type = rnp::FeatureType::Aead;
            aead_subject.feature = static_cast<int>(ctx.aalg);
            aead_subject.action = rnp::SecurityAction::Encrypt;
            if (ffi->context.profile.check(aead_subject, now).verdict !=
                rnp::SecurityVerdict::Allow) {
                FFI_LOG(ffi, "Refusing to encrypt with a disallowed AEAD mode");
                return RNP_ERROR_BAD_PARAMETERS;
            }
            integrity_subject.integrity = rnp::IntegrityMode::Aead;
            integrity_subject.seipd_version = ctx.seipdv2_capable() ? 2 : 1;
        } else {
            integrity_subject.integrity = rnp::IntegrityMode::Mdc;
            integrity_subject.seipd_version = 1;
        }
        if (ffi->context.profile.check(integrity_subject, now).verdict !=
            rnp::SecurityVerdict::Allow) {
            FFI_LOG(ffi, "Refusing to encrypt with a disallowed integrity mode");
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    ctx.external_signer.cb = ffi->external_signer_cb;
    ctx.external_signer.app_ctx = ffi->external_signer_ctx;
    return resolve_signers(ffi, signers, config, ctx.signers);
}

#if defined(ENABLE_PQC)
bool
EncryptRequest::prefers_pqc_signing_subkey() const
{
    return pref_pqc_sign_subkey && rnp::recipients_signal_pqc(recipients);
}
#endif

rnp_result_t
VerifyRequest::set_flags(rnp_ffi_t ffi, uint32_t flags)
{
    /* Allow to decrypt without valid signatures */
    ignore_sigs = extract_flag(flags, RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT);
    /* Strict mode: require all signatures to be valid */
    require_all_sigs = extract_flag(flags, RNP_VERIFY_REQUIRE_ALL_SIGS);
    /* Allow hidden recipients if any */
    allow_hidden = extract_flag(flags, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT);
    /* Allow obsolete SED packets without integrity protection */
    allow_unprotected = extract_flag(flags, RNP_VERIFY_ALLOW_UNPROTECTED);
    /* Hold decrypted plaintext until the authentication of the encryption layer */
    authenticated_output = extract_flag(flags, RNP_VERIFY_AUTHENTICATED_OUTPUT);
    /* Process only the outermost OpenPGP stream layer */
    unwrap = extract_flag(flags, RNP_VERIFY_UNWRAP);

    if (flags) {
        FFI_LOG(ffi, "Unknown operation flags: %x", flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}

void
VerifyRequest::apply(rnp_ctx_t &ctx) const
{
    /* Timestamp signature verification has no detached source: the signature file is the
     * complete input and only type 0x40 signatures are accepted. */
    ctx.detached = detached || timestamp;
    ctx.timestamp_only = timestamp;
    ctx.allow_unprotected = allow_unprotected;
    if (allow_unprotected) {
        /* Compile the allow_unprotected flag into an operation-scoped
         * override rule so the same policy engine decides. */
        rnp::SecurityRule rule(rnp::FeatureType::Integrity,
                               -1,
                               rnp::SecurityLevel::Default,
                               0,
                               rnp::SecurityAction::Decrypt);
        rule.verdict = rnp::SecurityVerdict::Allow;
        rule.override = true;
        rule.integrity = rnp::IntegrityMode::None;
        rule.origin = rnp::RuleOrigin::Environment;
        rule.source = "RNP_VERIFY_ALLOW_UNPROTECTED";
        ctx.security_extra_rules.push_back(rule);
    }
    ctx.authenticated_output = authenticated_output;
    ctx.unwrap = unwrap;
    ctx.max_decompressed = max_decompressed;
    ctx.max_auth_output = max_auth_output;
    ctx.max_input = max_input;
    ctx.max_packets = max_packets;
    ctx.max_nesting = max_nesting;
    ctx.max_signatures = max_signatures;
    ctx.max_keys = max_keys;
    ctx.max_time_ms = max_time_ms;
    ctx.decrypt_session_keys = session_keys;
}

VerifyResult::~VerifyResult()
{
    delete used_recipient;
    delete used_symenc;
}

VerifyRequest
DecryptRequest::verify_request() const noexcept
{
    VerifyRequest req;
    req.ignore_sigs = true;
    return req;
}

/* -------------------------------------------------------------------------
 * Key generation
 * ------------------------------------------------------------------------- */

pgp_key_flags_t
KeygenRequest::default_key_flags(pgp_pubkey_alg_t alg, bool subkey)
{
    unsigned id = static_cast<unsigned>(alg);
    int      flags = subkey ? rnp::registry::keygen_subkey_flags(id) :
                              rnp::registry::keygen_primary_flags(id);
    return static_cast<pgp_key_flags_t>(flags);
}

/* -------------------------------------------------------------------------
 * Import/export request decoding
 * ------------------------------------------------------------------------- */

bool
parse_ks_format(rnp::KeyFormat *key_store_format,
                const char *    format,
                bool            is_pub,
                bool            allow_combined)
{
    if (!strcmp(format, RNP_KEYSTORE_GPG)) {
        *key_store_format = rnp::KeyFormat::GPG;
    } else if (!strcmp(format, RNP_KEYSTORE_KBX)) {
        *key_store_format = rnp::KeyFormat::KBX;
    } else if (!strcmp(format, RNP_KEYSTORE_G10)) {
        *key_store_format = rnp::KeyFormat::G10;
    } else if (!strcmp(format, RNP_KEYSTORE_GPG21)) {
        if (!allow_combined) {
            /* GPG21 addresses both keyrings at once and cannot be used for
             * an operation on a single key store. */
            return false;
        }
        /* The combined GPG21 format: KBX for the public keyring and G10 for
         * the secret one, so the resolved format depends on the position. */
        *key_store_format = is_pub ? rnp::KeyFormat::KBX : rnp::KeyFormat::G10;
    } else {
        return false;
    }
    return true;
}

bool
ks_format_supported(rnp::KeyFormat format)
{
#if defined(ENABLE_G10)
    return true;
#else
    return format != rnp::KeyFormat::G10;
#endif
}

key_type_t
flags_to_key_type(uint32_t *flags)
{
    key_type_t type = KEY_TYPE_NONE;
    /* figure out what type of keys to operate on, based on flags */
    if ((*flags & RNP_LOAD_SAVE_PUBLIC_KEYS) && (*flags & RNP_LOAD_SAVE_SECRET_KEYS)) {
        type = KEY_TYPE_ANY;
        extract_flag(*flags, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
    } else if (*flags & RNP_LOAD_SAVE_PUBLIC_KEYS) {
        type = KEY_TYPE_PUBLIC;
        extract_flag(*flags, RNP_LOAD_SAVE_PUBLIC_KEYS);
    } else if (*flags & RNP_LOAD_SAVE_SECRET_KEYS) {
        type = KEY_TYPE_SECRET;
        extract_flag(*flags, RNP_LOAD_SAVE_SECRET_KEYS);
    }
    return type;
}

rnp_result_t
load_keys_request(rnp_ffi_t ffi, const char *format, uint32_t flags, LoadKeysRequest &request)
{
    key_type_t type = flags_to_key_type(&flags);
    if (!type) {
        FFI_LOG(ffi, "invalid flags - must have public and/or secret keys");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto ks_format = rnp::KeyFormat::Unknown;
    if (!parse_ks_format(&ks_format, format, false)) {
        FFI_LOG(ffi, "invalid key store format: %s", format);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!ks_format_supported(ks_format)) {
        FFI_LOG(ffi, "G10 key store support is disabled in this build");
        return RNP_ERROR_NOT_SUPPORTED;
    }
    bool skipbad = extract_flag(flags, RNP_LOAD_SAVE_PERMISSIVE);
    bool no_cache = extract_flag(flags, RNP_LOAD_SAVE_NO_CACHE);
    bool rebuild_cache = extract_flag(flags, RNP_LOAD_SAVE_REBUILD_CACHE);

    /* check for any unrecognized flags (not forward-compat, but maybe still a good idea) */
    if (flags) {
        FFI_LOG(ffi, "unexpected flags remaining: 0x%X", flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    request.format = ks_format;
    request.key_type = type;
    request.permissive = skipbad;
    request.no_cache = no_cache;
    request.rebuild_cache = rebuild_cache;
    return RNP_SUCCESS;
}

rnp_result_t
save_keys_request(rnp_ffi_t ffi, const char *format, uint32_t flags, SaveKeysRequest &request)
{
    key_type_t type = flags_to_key_type(&flags);
    if (!type) {
        FFI_LOG(ffi, "invalid flags - must have public and/or secret keys");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* check for any unrecognized flags (not forward-compat, but maybe still a good idea) */
    if (flags) {
        FFI_LOG(ffi, "unexpected flags remaining: 0x%X", flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto ks_format = rnp::KeyFormat::Unknown;
    if (!parse_ks_format(&ks_format, format, false)) {
        FFI_LOG(ffi, "unknown key store format: %s", format);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!ks_format_supported(ks_format)) {
        FFI_LOG(ffi, "G10 key store support is disabled in this build");
        return RNP_ERROR_NOT_SUPPORTED;
    }
    request.format = ks_format;
    request.key_type = type;
    return RNP_SUCCESS;
}

rnp_result_t
import_keys_request(rnp_ffi_t ffi, uint32_t flags, ImportKeysRequest &request)
{
    bool sec = extract_flag(flags, RNP_LOAD_SAVE_SECRET_KEYS);
    bool pub = extract_flag(flags, RNP_LOAD_SAVE_PUBLIC_KEYS);
    if (!pub && !sec) {
        FFI_LOG(ffi, "bad flags: need to specify public and/or secret keys");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    bool skipbad = extract_flag(flags, RNP_LOAD_SAVE_PERMISSIVE);
    bool single = extract_flag(flags, RNP_LOAD_SAVE_SINGLE);
    bool base64 = extract_flag(flags, RNP_LOAD_SAVE_BASE64);
    if (flags) {
        FFI_LOG(ffi, "unexpected flags remaining: 0x%X", flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    request.public_keys = pub;
    request.secret_keys = sec;
    request.permissive = skipbad;
    request.single = single;
    request.base64 = base64;
    return RNP_SUCCESS;
}

rnp_result_t
import_signatures_request(rnp_ffi_t ffi, uint32_t flags, ImportSignaturesRequest &request)
{
    (void) request;
    if (flags) {
        FFI_LOG(ffi, "wrong flags: %d", (int) flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}

rnp_result_t
export_key_request(rnp_ffi_t ffi, uint32_t flags, ExportKeyRequest &request)
{
    if ((flags & RNP_KEY_EXPORT_PUBLIC) && (flags & RNP_KEY_EXPORT_SECRET)) {
        FFI_LOG(ffi, "Invalid export flags, select only public or secret, not both.");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    request.armored = extract_flag(flags, RNP_KEY_EXPORT_ARMORED);
    if (flags & RNP_KEY_EXPORT_PUBLIC) {
        request.public_key = true;
        extract_flag(flags, RNP_KEY_EXPORT_PUBLIC);
    } else if (flags & RNP_KEY_EXPORT_SECRET) {
        request.secret_key = true;
        extract_flag(flags, RNP_KEY_EXPORT_SECRET);
    } else {
        FFI_LOG(ffi, "must specify public or secret key for export");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    request.subkeys = extract_flag(flags, RNP_KEY_EXPORT_SUBKEYS);
    request.public_primary = extract_flag(flags, RNP_KEY_EXPORT_PUBLIC_PRIMARY);
    if (request.public_primary && !request.secret_key) {
        FFI_LOG(ffi, "RNP_KEY_EXPORT_PUBLIC_PRIMARY requires RNP_KEY_EXPORT_SECRET");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    request.unknown_flags = flags;
    return RNP_SUCCESS;
}

rnp_result_t
ExportKeyRequest::validate_remaining(rnp_ffi_t ffi) const
{
    if (unknown_flags) {
        FFI_LOG(ffi, "unrecognized flags remaining: 0x%X", unknown_flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}

rnp_result_t
export_signature_request(rnp_ffi_t ffi, uint32_t flags, ExportSignatureRequest &request)
{
    request.armored = extract_flag(flags, RNP_KEY_EXPORT_ARMORED);
    if (flags) {
        FFI_LOG(ffi, "Invalid flags: %" PRIu32, flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}

rnp_result_t
export_autocrypt_request(rnp_ffi_t ffi, uint32_t flags, ExportAutocryptRequest &request)
{
    request.base64 = extract_flag(flags, RNP_KEY_EXPORT_BASE64);
    if (flags) {
        FFI_LOG(ffi, "Unknown flags remaining: 0x%X", flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}

rnp_result_t
export_revocation_request(rnp_ffi_t ffi, uint32_t flags, ExportRevocationRequest &request)
{
    (void) ffi;
    request.armored = extract_flag(flags, RNP_KEY_EXPORT_ARMORED);
    if (flags) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}

} // namespace ffi
} // namespace rnp

rnp_op_generate_st::rnp_op_generate_st(rnp_ffi_t affi, pgp_pubkey_alg_t alg)
    : Operation(rnp::ffi::KeygenRequest(alg, affi->context, true)), ffi(affi)
{
}

rnp_op_generate_st::rnp_op_generate_st(rnp_ffi_t        affi,
                                       pgp_pubkey_alg_t alg,
                                       rnp_key_handle_t primary)
    : Operation(rnp::ffi::KeygenRequest(alg, affi->context, false)), ffi(affi),
      primary_sec(primary->sec), primary_pub(primary->pub)
{
}
