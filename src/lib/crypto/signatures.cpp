/*
 * Copyright (c) 2018-2022, [Ribose Inc](https://www.ribose.com).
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

#include <stdlib.h>
#include <string.h>
#include "crypto/signatures.h"
#include "librepgp/stream-packet.h"
#include "librepgp/stream-sig.h"
#include "librepgp/stream-key.h"
#include "utils.h"
#include "sec_profile.hpp"
#include "sec_strength.hpp"
#include "crypto/alg_registry.h"

/**
 * @brief Add signature fields to the hash context and finish it.
 * @param hash initialized hash context fed with signed data (document, key, etc).
 *             It is finalized in this function.
 * @param sig populated or loaded signature
 * @param hbuf buffer to store the resulting hash. Must be large enough for hash output.
 * @param hlen on success will be filled with the hash size, otherwise zeroed
 * @param hdr literal packet header for attached signatures or NULL otherwise.
 * @return RNP_SUCCESS on success or some error otherwise
 */
static rnp::secure_bytes
signature_hash_finish(const pgp::pkt::Signature &sig,
                      rnp::Hash &                hash,
                      const pgp_literal_hdr_t *  hdr)
{
    hash.add(sig.hashed_data);
    switch (sig.version) {
    case PGP_V4:
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_V6:
#endif
    {
        uint8_t trailer[6] = {0x00, 0xff, 0x00, 0x00, 0x00, 0x00};
        trailer[0] = sig.version;
        write_uint32(&trailer[2], sig.hashed_data.size());
        hash.add(trailer, 6);
        break;
    }
    case PGP_V5: {
        uint64_t hash_len = sig.hashed_data.size();
        if (sig.is_document()) {
            uint8_t doc_trailer[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
            /* This data is not added to the hash_len as per spec */
            if (hdr) {
                doc_trailer[0] = hdr->format;
                doc_trailer[1] = hdr->fname_len;
                write_uint32(&doc_trailer[2], hdr->timestamp);
                hash.add(doc_trailer, 2);
                hash.add(hdr->fname, hdr->fname_len);
                hash.add(&doc_trailer[2], 4);
            } else {
                hash.add(doc_trailer, 6);
            }
        }
        uint8_t trailer[10] = {0x05, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        write_uint64(&trailer[2], hash_len);
        hash.add(trailer, 10);
        break;
    }
    default:
        break;
    }
    rnp::secure_bytes res(hash.size());
    hash.finish(res.data());
    return res;
}

std::unique_ptr<rnp::Hash>
signature_init(const pgp_key_pkt_t &key, const pgp::pkt::Signature &sig)
{
    auto hash = rnp::Hash::create(sig.halg);

#if defined(ENABLE_CRYPTO_REFRESH)
    if (key.version == PGP_V6) {
        hash->add(sig.salt);
    }
#endif

    if (key.material->alg() == PGP_PKA_SM2) {
        auto &sm2 = dynamic_cast<pgp::SM2KeyMaterial &>(*key.material);
        sm2.compute_za(*hash);
    }
    return hash;
}

void
signature_calculate(pgp::pkt::Signature &    sig,
                    pgp::KeyMaterial &       seckey,
                    rnp::Hash &              hash,
                    rnp::SecurityContext &   ctx,
                    const pgp_literal_hdr_t *hdr)
{
    /* Finalize hash first, since function is required to do this */
    auto hval = signature_hash_finish(sig, hash, hdr);
    if (!seckey.secret()) {
        RNP_LOG("Secret key is required.");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    if (sig.palg != seckey.alg()) {
        RNP_LOG("Signature and secret key do not agree on algorithm type.");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    /* Validate key material if didn't before */
    seckey.validate(ctx, false);
    if (!seckey.valid()) {
        RNP_LOG("Attempt to sign with invalid key material.");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }

    /* Copy left 16 bits to signature */
    std::copy(hval.begin(), hval.begin() + 2, sig.lbits.begin());

    /* Some algos require used hash algorithm for signing */
    auto material = pgp::SigMaterial::create(sig.palg, sig.halg);
    if (!material) {
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    /* Sign */
    auto ret = seckey.sign(ctx, *material, hval);
    if (ret) {
        throw rnp::rnp_exception(ret);
    }
    sig.write_material(*material);
}

static rnp_result_t
parse_external_material(pgp::KeyMaterial &pubkey,
                        pgp_pubkey_alg_t  palg,
                        pgp::SigMaterial &material,
                        const uint8_t *   data,
                        size_t            len)
{
    switch (palg) {
    case PGP_PKA_RSA:
    case PGP_PKA_RSA_SIGN_ONLY: {
        auto rsa = dynamic_cast<pgp::RSASigMaterial *>(&material);
        auto key = dynamic_cast<pgp::RSAKeyMaterial *>(&pubkey);
        if (!rsa || !key || !key->n().size() || !len) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        size_t modlen = key->n().size();
        if (len > modlen) {
            RNP_LOG("Invalid RSA signature size: %zu (modulus is %zu octets)", len, modlen);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        rsa->sig.s.assign(data, len);
        return RNP_SUCCESS;
    }
    case PGP_PKA_ECDSA: {
        auto ec = dynamic_cast<pgp::ECSigMaterial *>(&material);
        auto curve = pgp::ec::Curve::get(pubkey.curve());
        if (!ec || !curve) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        size_t half = curve->bytes();
        if (len != 2 * half) {
            RNP_LOG("Invalid ECDSA signature size: %zu (expected %zu)", len, 2 * half);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        ec->sig.r.assign(data, half);
        ec->sig.s.assign(data + half, half);
        return RNP_SUCCESS;
    }
    case PGP_PKA_EDDSA: {
        auto ec = dynamic_cast<pgp::ECSigMaterial *>(&material);
        if (!ec || (len != 2 * 32)) {
            RNP_LOG("Invalid EdDSA signature size: %zu (expected 64)", len);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        ec->sig.r.assign(data, 32);
        ec->sig.s.assign(data + 32, 32);
        return RNP_SUCCESS;
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_ED25519: {
        auto ed = dynamic_cast<pgp::Ed25519SigMaterial *>(&material);
        if (!ed || (len != 64)) {
            RNP_LOG("Invalid Ed25519 signature size: %zu (expected 64)", len);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        ed->sig.sig.assign(data, data + len);
        return RNP_SUCCESS;
    }
    case PGP_PKA_ED448: {
        auto ed = dynamic_cast<pgp::Ed448SigMaterial *>(&material);
        if (!ed || (len != 114)) {
            RNP_LOG("Invalid Ed448 signature size: %zu (expected 114)", len);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        ed->sig.sig.assign(data, data + len);
        return RNP_SUCCESS;
    }
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_DILITHIUM3_ED25519:
    case PGP_PKA_DILITHIUM5_ED448:
    case PGP_PKA_DILITHIUM3_P384:
    case PGP_PKA_DILITHIUM5_P521:
    case PGP_PKA_DILITHIUM3_BP384:
    case PGP_PKA_DILITHIUM5_BP512: {
        auto   dilithium = dynamic_cast<pgp::DilithiumSigMaterial *>(&material);
        size_t expected = pgp_dilithium_exdsa_signature_t::composite_signature_size(palg);
        if (!dilithium || (len != expected)) {
            RNP_LOG(
              "Invalid ML-DSA composite signature size: %zu (expected %zu)", len, expected);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        dilithium->sig.sig.assign(data, data + len);
        return RNP_SUCCESS;
    }
    case PGP_PKA_SPHINCSPLUS_SHAKE_128f:
    case PGP_PKA_SPHINCSPLUS_SHAKE_128s:
    case PGP_PKA_SPHINCSPLUS_SHAKE_256s: {
        auto   slhdsa = dynamic_cast<pgp::SlhdsaSigMaterial *>(&material);
        size_t expected = sphincsplus_signature_size(palg);
        if (!slhdsa || !expected || (len != expected)) {
            RNP_LOG("Invalid SLH-DSA signature size: %zu (expected %zu)", len, expected);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        slhdsa->sig.sig.assign(data, data + len);
        return RNP_SUCCESS;
    }
#endif
    default:
        RNP_LOG("External signing is not supported for algorithm %d", (int) palg);
        return RNP_ERROR_NOT_SUPPORTED;
    }
}

static bool
external_signing_supported(pgp_pubkey_alg_t palg)
{
    switch (palg) {
    case PGP_PKA_RSA:
    case PGP_PKA_RSA_SIGN_ONLY:
    case PGP_PKA_ECDSA:
    case PGP_PKA_EDDSA:
        return true;
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_ED25519:
    case PGP_PKA_ED448:
        return true;
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_DILITHIUM3_ED25519:
    case PGP_PKA_DILITHIUM5_ED448:
    case PGP_PKA_DILITHIUM3_P384:
    case PGP_PKA_DILITHIUM5_P521:
    case PGP_PKA_DILITHIUM3_BP384:
    case PGP_PKA_DILITHIUM5_BP512:
    case PGP_PKA_SPHINCSPLUS_SHAKE_128f:
    case PGP_PKA_SPHINCSPLUS_SHAKE_128s:
    case PGP_PKA_SPHINCSPLUS_SHAKE_256s:
        return true;
#endif
    default:
        return false;
    }
}

void
signature_calculate_external(pgp::pkt::Signature &        sig,
                             const pgp::Fingerprint &     keyfp,
                             pgp::KeyMaterial &           pubkey,
                             const rnp_external_signer_t &signer,
                             rnp::Hash &                  hash,
                             rnp::SecurityContext &       ctx,
                             const pgp_literal_hdr_t *    hdr)
{
    /* Finalize hash first, since function is required to do this */
    auto hval = signature_hash_finish(sig, hash, hdr);
    if (!signer.cb) {
        RNP_LOG("External signer callback is not set.");
        throw rnp::rnp_exception(RNP_ERROR_SIGNING_FAILED);
    }
    if (sig.palg != pubkey.alg()) {
        RNP_LOG("Signature and key do not agree on algorithm type.");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    if (!external_signing_supported(sig.palg)) {
        RNP_LOG("External signing is not supported for algorithm %d", (int) sig.palg);
        throw rnp::rnp_exception(RNP_ERROR_NOT_SUPPORTED);
    }
    /* Validate key material if didn't before */
    pubkey.validate(ctx, false);
    if (!pubkey.valid()) {
        RNP_LOG("Attempt to sign with invalid key material.");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }

    /* Copy left 16 bits to signature */
    std::copy(hval.begin(), hval.begin() + 2, sig.lbits.begin());

    uint8_t *raw = NULL;
    size_t   rawlen = 0;
    auto     ret = signer.cb(signer.app_ctx,
                         keyfp.data(),
                         keyfp.size(),
                         (uint8_t) sig.palg,
                         (uint8_t) sig.halg,
                         hval.data(),
                         hval.size(),
                         &raw,
                         &rawlen);
    if (ret) {
        free(raw);
        throw rnp::rnp_exception(ret);
    }
    if (!raw || !rawlen) {
        free(raw);
        RNP_LOG("External signer returned no signature.");
        throw rnp::rnp_exception(RNP_ERROR_SIGNING_FAILED);
    }

    /* Some algos require used hash algorithm for signing */
    auto material = pgp::SigMaterial::create(sig.palg, sig.halg);
    if (!material) {
        free(raw);
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    ret = parse_external_material(pubkey, sig.palg, *material, raw, rawlen);
    free(raw);
    if (ret) {
        throw rnp::rnp_exception(ret);
    }
    sig.write_material(*material);
}

rnp::SigValidity
signature_validate(const pgp::pkt::Signature & sig,
                   const pgp::KeyMaterial &    key,
                   rnp::Hash &                 hash,
                   const rnp::SecurityContext &ctx,
                   const pgp_literal_hdr_t *   hdr,
                   uint8_t                     key_version)
{
    rnp::SigValidity res;
    if (sig.palg != key.alg()) {
        RNP_LOG(
          "Signature and key do not agree on algorithm type: %d vs %d", sig.palg, key.alg());
        res.add_error(RNP_ERROR_SIG_PUB_ALG_MISMATCH);
    }

    /* Signature with an unknown critical subpacket must be treated as invalid */
    if (sig.has_unknown_critical()) {
        RNP_LOG("Unknown critical subpacket, marking signature as invalid.");
        res.add_error(RNP_ERROR_SIG_UNHANDLED_CRITICAL);
    }

    /* Check signature security. Every subject evaluated during the operation is
     * evaluated: the signature hash, the public-key algorithm and the key
     * strength (including both components of a composite algorithm). The
     * operation verdict is the weakest element. Revocation signatures are
     * never rejected by policy: rejecting a revocation would leave a revoked
     * key usable. */
    /* Timestamp signatures (0x40) are data signatures for policy purposes even though
     * their hash covers no document data; see Signature::is_timestamp(). */
    const bool signs_data = sig.is_data_signature();
    auto       action =
      signs_data ? rnp::SecurityAction::VerifyData : rnp::SecurityAction::VerifyKey;
    const bool revocation = (sig.type() == PGP_SIG_REV_KEY) ||
                            (sig.type() == PGP_SIG_REV_SUBKEY) ||
                            (sig.type() == PGP_SIG_REV_CERT);
    rnp::SecurityUsage hash_usage =
      signs_data ? rnp::SecurityUsage::SignatureData : rnp::SecurityUsage::SignatureKey;
#if defined(ENABLE_CRYPTO_REFRESH)
    if ((sig.version == PGP_V6) && rnp::public_key_pqc_category(sig.palg)) {
        hash_usage = rnp::SecurityUsage::SignatureV6;
    }
#endif
    const uint64_t at = ctx.profile.evaluation_time(ctx.time(), sig.creation());
    auto           evaluate = [&](rnp::SecuritySubject subject) -> rnp::SecurityDecision {
        subject.action = action;
        subject.created = sig.creation();
        subject.operation_subject = true;
        if (revocation) {
            subject.revocation = true;
        }
        rnp::normalize_security_subject(subject);
        rnp::SecurityDecision decision = ctx.profile.check(subject, at);
        if (decision.verdict != rnp::SecurityVerdict::Allow) {
            rnp::SecurityDecision reported = decision;
            if (revocation && (reported.verdict == rnp::SecurityVerdict::Deny)) {
                /* revocation leniency: accept with a warn finding */
                reported.verdict = rnp::SecurityVerdict::Warn;
                reported.level = rnp::SecurityLevel::Default;
            }
            res.add_finding(rnp::make_security_finding(subject, reported));
        }
        return decision;
    };

    rnp::SecuritySubject hash_subject;
    hash_subject.type = rnp::FeatureType::Hash;
    hash_subject.feature = static_cast<int>(sig.halg);
    hash_subject.usage = hash_usage;
    rnp::SecurityDecision hash_decision = evaluate(hash_subject);
    if (!revocation && (hash_decision.verdict == rnp::SecurityVerdict::Deny)) {
        RNP_LOG("Insecure hash algorithm %d, marking signature as invalid.", sig.halg);
        res.add_error(RNP_ERROR_SIG_WEAK_HASH);
    }

    rnp::SecuritySubject pk_subject;
    pk_subject.type = rnp::FeatureType::PublicKey;
    pk_subject.feature = static_cast<int>(sig.palg);
    pk_subject.bits = static_cast<uint32_t>(key.bits());
    pk_subject.curve = static_cast<int16_t>(key.curve());
    pk_subject.key_version = key_version;
    pk_subject.key_usage = rnp::key_usage_for_action(action);
    rnp::SecurityDecision pk_decision = evaluate(pk_subject);
    if (!revocation && (pk_decision.verdict == rnp::SecurityVerdict::Deny)) {
        RNP_LOG("Deprecated/disallowed public-key algorithm %d, marking signature as invalid.",
                (int) sig.palg);
        res.add_error(RNP_ERROR_DEPRECATED_ALGORITHM);
    }

    /* Composite/hybrid algorithms: evaluate both components as well. */
    const char *                   pk_name = rnp::registry::pk_name_by_id(sig.palg);
    const rnp::CompositeComponent *components = nullptr;
    size_t                         comp_count = rnp::composite_components(pk_name, components);
    for (size_t i = 0; i < comp_count; i++) {
        const auto &         comp = components[i];
        rnp::SecuritySubject comp_subject;
        comp_subject.type = rnp::FeatureType::PublicKey;
        comp_subject.feature = comp.feature;
        comp_subject.bits = comp.bits;
        comp_subject.curve = static_cast<int16_t>(comp.curve);
        comp_subject.key_version = key_version;
        comp_subject.key_usage = rnp::key_usage_for_action(action);
        comp_subject.algorithm_name = comp.name;
        rnp::SecurityDecision comp_decision = evaluate(comp_subject);
        if (!revocation && (comp_decision.verdict == rnp::SecurityVerdict::Deny)) {
            RNP_LOG("Disallowed composite component %s in signature.", comp.name);
            res.add_error(RNP_ERROR_DEPRECATED_ALGORITHM);
        }
    }

    /* check that hash matches minimum requirements */
    if (!key.sig_hash_allowed(hash.alg())) {
        RNP_LOG("The signature's digest size is below the minimum digest size required for "
                "that key.");
        res.add_error(RNP_ERROR_SIG_HASH_ALG_MISMATCH);
    }

    /* Finalize hash */
    auto hval = signature_hash_finish(sig, hash, hdr);
    /* compare lbits */
    bool lbits_ok = !memcmp(hval.data(), sig.lbits.data(), sig.lbits.size());

    /* validate signature */
    /* Signature material parsing was checked during the signature parsing,
     * but the signature could also be constructed in-process */
    auto material = sig.parse_material();
    if (!material) {
        RNP_LOG("failed to parse signature material.");
        res.add_error(RNP_ERROR_BAD_FORMAT);
        return res;
    }
    auto ret = key.verify(ctx, *material, hval);
    /* RFC 9580, 5.2.4: v6 signatures with wrong left 16 bits MUST be rejected. For older
     * versions behaviour is not defined, and some real-world keys have broken lbits
     * (see #2191), so do not fail a cryptographically valid signature because of them. */
    bool lbits_strict = false;
#if defined(ENABLE_CRYPTO_REFRESH)
    lbits_strict = sig.version == PGP_V6;
#endif
    if (!lbits_ok) {
        if (ret || lbits_strict) {
            RNP_LOG("wrong lbits");
            res.add_error(RNP_ERROR_SIG_LBITS_MISMATCH);
        } else {
            RNP_LOG("Warning: wrong lbits in v%d signature, ignoring.", (int) sig.version);
        }
    }
    if (ret) {
        res.add_error(ret);
    }
    return res;
}
