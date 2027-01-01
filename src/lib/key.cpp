/*
 * Copyright (c) 2017-2024 [Ribose Inc](https://www.ribose.com).
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1.  Redistributions of source code must retain the above copyright notice,
 *     this list of conditions and the following disclaimer.
 *
 * 2.  Redistributions in binary form must reproduce the above copyright notice,
 *     this list of conditions and the following disclaimer in the documentation
 *     and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "key.hpp"
#include "utils.h"
#include <librekey/key_store_g10.h>
#include "crypto/s2k.h"
#include "crypto/mem.h"
#include "crypto/signatures.h"
#include "crypto/hash.hpp"
#include "keygen.hpp"
#include "crypto/alg_registry.h"
#include "key_capability_policy.hpp"
#include "smartcard.hpp"
#include "pkcs11.hpp"
#if defined(ENABLE_TPM)
#include "tpm.hpp"
#endif

#include <librepgp/stream-packet.h>
#include <librepgp/stream-key.h>
#include <librepgp/stream-sig.h>
#include <librepgp/stream-armor.h>
#include "packet_metadata.hpp"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <cassert>
#include <time.h>
#include <algorithm>
#include <stdexcept>
#include "defaults.h"

void
pgp_validity_t::mark_valid()
{
    validated = true;
    valid = true;
    expired = false;
}

void
pgp_validity_t::reset()
{
    validated = false;
    valid = false;
    expired = false;
}

namespace rnp {

void
Key::Projections::invalidate_revocations()
{
    revoked = false;
    revocation = {};
}

void
Key::Projections::invalidate_signatures()
{
    flags = 0;
    expiration = 0;
    uid0 = 0;
    uid0_set = false;
    invalidate_revocations();
    revokers.clear();
    valid_till = 0;
}

void
Key::refresh_packet_projections()
{
    pgp::Fingerprint fp;
    pgp::KeyGrip     grip{};
    if (pkt_.material && pkt_.alg) {
        try {
            fp = pgp::Fingerprint(pkt_);
            grip = pkt_.material->grip();
        } catch (const std::exception &e) {
            RNP_LOG("%s", e.what());
            fp = pgp::Fingerprint();
            grip = {};
        }
    }
    bool identity_changed = fp != proj_.fingerprint;
    proj_.fingerprint = std::move(fp);
    proj_.grip = grip;
    if (identity_changed) {
        invalidate_signature_projections();
        proj_.validity.reset();
    }
}

void
Key::invalidate_signature_projections()
{
    proj_.invalidate_signatures();
    for (auto &uid : uids_) {
        uid.reset_projections();
    }
}

pgp_key_pkt_t *
pgp_decrypt_seckey_pgp(const RawPacket &raw, const pgp_key_pkt_t &pubkey, const char *password)
{
    try {
        MemorySource src(raw.data().data(), raw.data().size(), false);
        auto         res = std::unique_ptr<pgp_key_pkt_t>(new pgp_key_pkt_t());
        if (res->parse(src.src()) || decrypt_secret_key(res.get(), password)) {
            return NULL;
        }
        return res.release();
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return NULL;
    }
}

rnp_result_t
check_key_protection_policy(const SecurityProfile &     profile,
                            const pgp_key_protection_t &protection,
                            SecurityAction              action,
                            uint64_t                    time)
{
    const pgp_s2k_t &s2k = protection.s2k;
    if (s2k.usage == PGP_S2KU_NONE) {
        return RNP_SUCCESS;
    }
    uint64_t iterations = 0;
    if (s2k.specifier == PGP_S2KS_ITERATED_AND_SALTED) {
        /* in-memory packets may carry either the encoded wire byte (as parsed)
         * or the decoded count (as set when protecting a key) */
        iterations = s2k.iterations < 256 ?
                       pgp_s2k_decode_iterations(static_cast<uint8_t>(s2k.iterations)) :
                       s2k.iterations;
    }
    SecurityVerdict verdict =
      check_s2k_subject(profile, static_cast<int>(s2k.specifier), iterations, action, time)
        .verdict;
    /* Argon2 and the experimental GNU S2K do not derive the key with a
     * registry hash; hash_alg is unused there (and may be unknown). */
    const bool uses_hash = (s2k.specifier != PGP_S2KS_EXPERIMENTAL) &&
                           (static_cast<unsigned>(s2k.specifier) != S2K_TYPE_ARGON2) &&
                           (s2k.hash_alg != PGP_HASH_UNKNOWN);
    if (uses_hash) {
        SecurityVerdict hverdict =
          check_hash_subject(profile, s2k.hash_alg, action, SecurityUsage::S2kKdf, time)
            .verdict;
        if (security_verdict_rank(hverdict) > security_verdict_rank(verdict)) {
            verdict = hverdict;
        }
    }
    /* Creation refuses warn and deny; consumption accepts warn findings and
     * refuses only deny. */
    const bool refused = (action == SecurityAction::Encrypt) ?
                           (verdict != SecurityVerdict::Allow) :
                           (verdict == SecurityVerdict::Deny);
    return refused ? RNP_ERROR_DEPRECATED_ALGORITHM : RNP_SUCCESS;
}

SecurityVerdict
check_hardware_key_strength(const SecurityProfile &       profile,
                            const Key &                   key,
                            uint64_t                      time,
                            std::vector<SecurityFinding> *findings)
{
    if (!key.is_hardware_backed()) {
        return SecurityVerdict::Allow;
    }
    uint32_t bits = 0;
    if (key.material()) {
        bits = static_cast<uint32_t>(key.material()->bits());
    }
    return check_public_key_subject(profile,
                                    key.alg(),
                                    bits,
                                    key.curve(),
                                    static_cast<uint8_t>(key.version()),
                                    SecurityAction::GenerateKey,
                                    time,
                                    findings);
}

SecurityVerdict
check_key_use_policy(const SecurityProfile &       profile,
                     const Key &                   key,
                     SecurityAction                action,
                     uint64_t                      time,
                     std::vector<SecurityFinding> *findings)
{
    uint32_t bits = 0;
    if (key.material()) {
        bits = static_cast<uint32_t>(key.material()->bits());
    }
    SecurityVerdict verdict = check_public_key_subject(profile,
                                                       key.alg(),
                                                       bits,
                                                       key.curve(),
                                                       static_cast<uint8_t>(key.version()),
                                                       action,
                                                       time,
                                                       findings);
    if ((action != SecurityAction::GenerateKey) && key.is_hardware_backed()) {
        SecurityVerdict floor = check_hardware_key_strength(profile, key, time, findings);
        if (security_verdict_rank(floor) > security_verdict_rank(verdict)) {
            verdict = floor;
        }
    }
    return verdict;
}

/* Note that this function essentially serves two purposes.
 * - In the case of a protected key, it requests a password and
 *   uses it to decrypt the key and fill in key->key.seckey.
 * - In the case of an unprotected key, it simply re-loads
 *   key->key.seckey by parsing the key data in packets[0].
 */
pgp_key_pkt_t *
pgp_decrypt_seckey(const Key &                    key,
                   const pgp_password_provider_t &provider,
                   const pgp_password_ctx_t &     ctx,
                   const SecurityContext *        sec_ctx)
{
    // sanity checks
    if (!key.is_secret()) {
        RNP_LOG("invalid args");
        return NULL;
    }
    if (sec_ctx && check_key_protection_policy(sec_ctx->profile,
                                               key.pkt().sec_protection,
                                               SecurityAction::Decrypt,
                                               sec_ctx->time())) {
        RNP_LOG("Key protection parameters are disallowed by the security profile");
        return NULL;
    }
    int tries = provider.max_tries;
    if (!tries) {
        tries = 1;
    }
    while (true) {
        // ask the provider for a password
        secure_array<char, MAX_PASSWORD_LENGTH> password;
        if (key.is_protected() &&
            !pgp_request_password(&provider, &ctx, password.data(), password.size())) {
            return NULL;
        }
        // attempt to decrypt with the provided password
        pgp_key_pkt_t *res = nullptr;
        switch (key.format) {
        case KeyFormat::GPG:
        case KeyFormat::KBX:
            res = pgp_decrypt_seckey_pgp(key.rawpkt(), key.pkt(), password.data());
            break;
        case KeyFormat::G10:
            res = g10_decrypt_seckey(key.rawpkt(), key.pkt(), password.data());
            break;
        default:
            RNP_LOG("unexpected format: %d", static_cast<int>(key.format));
            return NULL;
        }
        if (res || !key.is_protected() || (tries == INFINITE_ATTEMPTS)) {
            if (!res && key.is_protected() && (tries == INFINITE_ATTEMPTS)) {
                continue;
            }
            return res;
        }
        if (--tries <= 0) {
            return NULL;
        }
    }
}

bool
Key::write_sec_pgp(pgp_dest_t &       dst,
                   pgp_key_pkt_t &    seckey,
                   const std::string &password,
                   RNG &              rng)
{
    bool           res = false;
    pgp_pkt_type_t oldtag = seckey.tag;

    seckey.tag = type();
    if (encrypt_secret_key(&seckey, password.c_str(), rng)) {
        goto done;
    }
    try {
        seckey.write(dst);
        res = !dst.werr;
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
    }
done:
    seckey.tag = oldtag;
    return res;
}

bool
Key::write_sec_rawpkt(const std::string &password, SecurityContext &ctx)
{
    return write_sec_rawpkt(pkt_, password, ctx);
}

bool
Key::write_sec_rawpkt(pgp_key_pkt_t &seckey, const std::string &password, SecurityContext &ctx)
{
    if (check_key_protection_policy(
          ctx.profile, seckey.sec_protection, SecurityAction::Encrypt, ctx.time())) {
        RNP_LOG("Refusing to protect key: S2K parameters are disallowed by the security "
                "profile");
        return false;
    }
    // encrypt+write the key in the appropriate format
    try {
        /* the packet is being rewritten, so any raw bytes captured when reading it are no
         * longer valid */
        seckey.clear_raw();
        pkt_.clear_raw();
        /* with an empty password the secret key fields are written in the clear, so the
         * buffer must be wiped on release */
        MemoryDest memdst;
        memdst.set_secure(true);
        switch (format) {
        case KeyFormat::GPG:
        case KeyFormat::KBX:
            if (!write_sec_pgp(memdst.dst(), seckey, password, ctx.rng)) {
                RNP_LOG("failed to write secret key");
                return false;
            }
            break;
        case KeyFormat::G10:
            if (!g10_write_seckey(&memdst.dst(), &seckey, password.c_str(), ctx)) {
                RNP_LOG("failed to write g10 secret key");
                return false;
            }
            break;
        default:
            RNP_LOG("invalid format");
            return false;
        }

        rawpkt_ = RawPacket((uint8_t *) memdst.memory(), memdst.writeb(), type());
        if ((format == KeyFormat::GPG) || (format == KeyFormat::KBX)) {
            /* keep the parsed packet and the key's raw packet in sync */
            pkt_.set_raw_packet((uint8_t *) memdst.memory(), memdst.writeb());
            seckey.set_raw_packet((uint8_t *) memdst.memory(), memdst.writeb());
        } else {
            pkt_.clear_raw();
        }
        return true;
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return false;
    }
}

static bool
hash_needs_upgrade(pgp_hash_alg_t halg, const SecurityContext &ctx)
{
    if (halg == PGP_HASH_RIPEMD) {
        return true;
    }
    return ctx.profile.evaluate(FeatureType::Hash, halg, ctx.time(), SecurityAction::Any)
             .verdict != SecurityVerdict::Allow;
}

static std::vector<uint8_t>
filter_alg_preferences(registry::AlgType type, const std::vector<uint8_t> &algs)
{
    std::vector<uint8_t> out;
    for (uint8_t alg : algs) {
        if (key_capability::algorithm_supported(type, alg)) {
            out.push_back(alg);
        }
    }
    return out;
}

static std::vector<uint8_t>
filter_aead_preferences(const std::vector<uint8_t> &algs)
{
    std::vector<uint8_t> out;
    for (uint8_t alg : algs) {
        if (key_capability::aead_algorithm_supported(alg)) {
            out.push_back(alg);
        }
    }
    return out;
}

static std::vector<uint8_t>
filter_compression_preferences(const std::vector<uint8_t> &algs)
{
    std::vector<uint8_t> out;
    for (uint8_t alg : algs) {
        if (key_capability::compression_algorithm_supported(alg)) {
            out.push_back(alg);
        }
    }
    return out;
}

#if defined(ENABLE_CRYPTO_REFRESH)
static std::vector<uint8_t>
filter_aead_ciphersuites(const std::vector<uint8_t> &algs)
{
    std::vector<uint8_t> out;
    for (size_t i = 0; (i + 1) < algs.size(); i += 2) {
        if (key_capability::algorithm_supported(registry::AlgType::SymmetricCipher, algs[i]) &&
            key_capability::aead_algorithm_supported(algs[i + 1])) {
            out.push_back(algs[i]);
            out.push_back(algs[i + 1]);
        }
    }
    return out;
}
#endif

/* Whether a self-signature advertises any capability the implementation does
 * not support or considers weak/deprecated (draft 5.2.5). */
static bool
signature_capabilities_need_update(const pgp::pkt::Signature &sig)
{
    namespace sigsub = pgp::pkt::sigsub;
    const uint8_t feature_mask = key_capability::supported_features_mask();

    for (const auto &sub : sig.subpkts) {
        const uint8_t type = sub->raw_type();
        if (type == static_cast<uint8_t>(sigsub::Type::Features)) {
            const auto *feat = dynamic_cast<const sigsub::Features *>(sub.get());
            if (feat && (feat->features() & static_cast<uint8_t>(~feature_mask))) {
                return true;
            }
            continue;
        }
        const auto *pref = dynamic_cast<const sigsub::Preferred *>(sub.get());
        if (!pref) {
            continue;
        }
        const auto &algs = pref->algs();
        if (type == static_cast<uint8_t>(sigsub::Type::PreferredSymmetric)) {
            if (filter_alg_preferences(registry::AlgType::SymmetricCipher, algs) != algs) {
                return true;
            }
        } else if (type == static_cast<uint8_t>(sigsub::Type::PreferredHash)) {
            if (filter_alg_preferences(registry::AlgType::Hash, algs) != algs) {
                return true;
            }
        } else if (type == static_cast<uint8_t>(sigsub::Type::PreferredCompress)) {
            if (filter_compression_preferences(algs) != algs) {
                return true;
            }
        } else if (type == static_cast<uint8_t>(sigsub::Type::PreferredAEAD)) {
            if (filter_aead_preferences(algs) != algs) {
                return true;
            }
#if defined(ENABLE_CRYPTO_REFRESH)
        } else if (type == static_cast<uint8_t>(sigsub::Type::PreferredAEADv6)) {
            if (filter_aead_ciphersuites(algs) != algs) {
                return true;
            }
#endif
        }
    }
    return false;
}

/* Remove unsupported, weak and deprecated capability advertisements from a
 * self-signature being rewritten, preserving unrelated subpackets. */
static void
sanitize_signature_capabilities(pgp::pkt::Signature &sig)
{
    namespace sigsub = pgp::pkt::sigsub;
    const uint8_t feature_mask = key_capability::supported_features_mask();

    for (size_t i = 0; i < sig.subpkts.size();) {
        auto &        sub = sig.subpkts.items[i];
        const uint8_t type = sub->raw_type();
        if (type == static_cast<uint8_t>(sigsub::Type::Features)) {
            auto *feat = dynamic_cast<sigsub::Features *>(sub.get());
            if (feat) {
                const uint8_t cleaned = static_cast<uint8_t>(feat->features() & feature_mask);
                if (cleaned != feat->features()) {
                    if (!cleaned) {
                        sig.remove_subpkt(i);
                        continue;
                    }
                    feat->set_features(cleaned);
                    feat->write();
                }
            }
            i++;
            continue;
        }
        auto *pref = dynamic_cast<sigsub::Preferred *>(sub.get());
        if (!pref) {
            i++;
            continue;
        }
        const auto &         algs = pref->algs();
        std::vector<uint8_t> cleaned;
        bool                 handled = true;
        if (type == static_cast<uint8_t>(sigsub::Type::PreferredSymmetric)) {
            cleaned = filter_alg_preferences(registry::AlgType::SymmetricCipher, algs);
        } else if (type == static_cast<uint8_t>(sigsub::Type::PreferredHash)) {
            cleaned = filter_alg_preferences(registry::AlgType::Hash, algs);
        } else if (type == static_cast<uint8_t>(sigsub::Type::PreferredCompress)) {
            cleaned = filter_compression_preferences(algs);
        } else if (type == static_cast<uint8_t>(sigsub::Type::PreferredAEAD)) {
            cleaned = filter_aead_preferences(algs);
#if defined(ENABLE_CRYPTO_REFRESH)
        } else if (type == static_cast<uint8_t>(sigsub::Type::PreferredAEADv6)) {
            cleaned = filter_aead_ciphersuites(algs);
#endif
        } else {
            handled = false;
        }
        if (handled && (cleaned != algs)) {
            if (cleaned.empty()) {
                sig.remove_subpkt(i);
                continue;
            }
            pref->set_algs(cleaned);
            pref->write();
        }
        i++;
    }
}

static bool
update_sig_expiration(pgp::pkt::Signature *      dst,
                      const pgp::pkt::Signature *src,
                      uint64_t                   create,
                      uint32_t                   expiry,
                      SecurityContext &          ctx)
{
    try {
        *dst = *src;
        // Upgrade old hashes to the more secure one
        if (hash_needs_upgrade(dst->halg, ctx)) {
            RNP_LOG("Warning: Weak hash algorithm, authomatically upgrading to SHA256");
            dst->halg = PGP_HASH_SHA256;
        }
        sanitize_signature_capabilities(*dst);
        if (!expiry) {
            dst->remove_subpkt(dst->find_subpkt(pgp::pkt::sigsub::Type::KeyExpirationTime));
            ;
        } else {
            dst->set_key_expiration(expiry);
        }
        dst->set_creation(create);
        return true;
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return false;
    }
}

rnp_result_t
pgp_key_set_expiration(Key *                          key,
                       Key *                          seckey,
                       uint32_t                       expiry,
                       const pgp_password_provider_t &prov,
                       SecurityContext &              ctx)
{
    if (!key->is_primary()) {
        RNP_LOG("Not a primary key");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    pgp::SigIDs sigs;
    /* update expiration for the latest direct-key signature and self-signature for each userid
     */
    auto sig = key->latest_selfsig(UserID::None, false);
    if (sig) {
        sigs.push_back(sig->sigid);
    }
    for (size_t uid = 0; uid < key->uid_count(); uid++) {
        sig = key->latest_selfsig(uid, false);
        if (sig) {
            sigs.push_back(sig->sigid);
        }
    }
    if (sigs.empty()) {
        RNP_LOG("No valid self-signature(s)");
        return RNP_ERROR_GENERIC;
    }

    KeyLocker seclock(*seckey);
    for (const auto &sigid : sigs) {
        auto &sig = key->get_sig(sigid);
        /* update signature and re-sign it, including upgrading weak digests
         * and removing unsupported or weak capability advertisements */
        const bool expiry_update = expiry || sig.sig.has_subpkt(PGP_SIG_SUBPKT_KEY_EXPIRY);
        const bool hash_update = hash_needs_upgrade(sig.sig.halg, ctx);
        if (!expiry_update && !hash_update) {
            if (!signature_capabilities_need_update(sig.sig)) {
                continue;
            }
            /* A capability-only refresh must not turn a no-op expiration reset
             * into a password prompt for a locked key: skip if the signing key
             * is locked. Callers that unlocked it (or supplied a password via
             * the provider path below) get the cleanup. */
            if (!seckey->is_on_token() && !seckey->has_tpm() && seckey->is_locked()) {
                continue;
            }
        }

        /* unlock secret key if needed; token keys are unlocked by the card */
        if (!seckey->is_on_token() && !seckey->has_tpm() && seckey->is_locked()) {
            if (const rnp_result_t policy =
                  seckey->check_protection_policy(ctx, SecurityAction::Decrypt)) {
                RNP_LOG("Key protection parameters are disallowed by the security profile");
                return policy;
            }
            if (!seckey->unlock(prov, PGP_OP_UNLOCK, &ctx)) {
                RNP_LOG("Failed to unlock secret key");
                return RNP_ERROR_BAD_PASSWORD;
            }
        }

        pgp::pkt::Signature newsig;
        auto                oldsigid = sigid;
        if (!update_sig_expiration(&newsig, &sig.sig, ctx.time(), expiry, ctx)) {
            return RNP_ERROR_GENERIC;
        }
        try {
            if (sig.is_cert()) {
                if (sig.uid >= key->uid_count()) {
                    RNP_LOG("uid not found");
                    return RNP_ERROR_BAD_STATE;
                }
                seckey->sign_cert(key->pkt(), key->get_uid(sig.uid).pkt, newsig, ctx, &prov);
            } else {
                /* direct-key signature case */
                seckey->sign_direct(key->pkt(), newsig, ctx, &prov);
            }
            /* replace signature, first for secret key since it may be replaced in public */
            if (seckey->has_sig(oldsigid)) {
                seckey->replace_sig(oldsigid, newsig);
            }
            if (key != seckey) {
                key->replace_sig(oldsigid, newsig);
            }
        } catch (const rnp::rnp_exception &e) {
            RNP_LOG("failed to calculate or add signature: %s", e.what());
            return e.code();
        } catch (const std::exception &e) {
            RNP_LOG("failed to calculate or add signature: %s", e.what());
            return RNP_ERROR_GENERIC;
        }
    }

    if (!seckey->refresh_data(ctx)) {
        RNP_LOG("Failed to refresh seckey data.");
        return RNP_ERROR_GENERIC;
    }
    if ((key != seckey) && !key->refresh_data(ctx)) {
        RNP_LOG("Failed to refresh key data.");
        return RNP_ERROR_GENERIC;
    }
    return RNP_SUCCESS;
}

rnp_result_t
pgp_subkey_set_expiration(Key *                          sub,
                          Key *                          primsec,
                          Key *                          secsub,
                          uint32_t                       expiry,
                          const pgp_password_provider_t &prov,
                          SecurityContext &              ctx)
{
    if (!sub->is_subkey()) {
        RNP_LOG("Not a subkey");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    /* find the latest valid subkey binding */
    auto subsig = sub->latest_binding(false);
    if (!subsig) {
        RNP_LOG("No valid subkey binding");
        return RNP_ERROR_GENERIC;
    }
    const bool expiry_update = expiry || subsig->sig.has_subpkt(PGP_SIG_SUBPKT_KEY_EXPIRY);
    const bool hash_update = hash_needs_upgrade(subsig->sig.halg, ctx);
    if (!expiry_update && !hash_update) {
        if (!signature_capabilities_need_update(subsig->sig)) {
            return RNP_SUCCESS;
        }
        /* Preserve the no-op behavior for a locked-key expiration reset. */
        bool primary_locked =
          !primsec->is_on_token() && !primsec->has_tpm() && primsec->is_locked();
        bool sub_locked = secsub->can_sign() && !secsub->is_on_token() && !secsub->has_tpm() &&
                          secsub->is_locked();
        if (primary_locked || sub_locked) {
            return RNP_SUCCESS;
        }
    }

    KeyLocker primlock(*primsec);
    if (!primsec->is_on_token() && !primsec->has_tpm() && primsec->is_locked()) {
        if (const rnp_result_t policy =
              primsec->check_protection_policy(ctx, SecurityAction::Decrypt)) {
            RNP_LOG("Key protection parameters are disallowed by the security profile");
            return policy;
        }
        if (!primsec->unlock(prov, PGP_OP_UNLOCK, &ctx)) {
            RNP_LOG("Failed to unlock primary key");
            return RNP_ERROR_BAD_PASSWORD;
        }
    }
    bool      subsign = secsub->can_sign();
    KeyLocker sublock(*secsub);
    if (subsign && !secsub->is_on_token() && !secsub->has_tpm() && secsub->is_locked()) {
        if (const rnp_result_t policy =
              secsub->check_protection_policy(ctx, SecurityAction::Decrypt)) {
            RNP_LOG("Key protection parameters are disallowed by the security profile");
            return policy;
        }
        if (!secsub->unlock(prov, PGP_OP_UNLOCK, &ctx)) {
            RNP_LOG("Failed to unlock subkey");
            return RNP_ERROR_BAD_PASSWORD;
        }
    }

    try {
        /* update signature and re-sign */
        pgp::pkt::Signature newsig;
        auto                oldsigid = subsig->sigid;
        if (!update_sig_expiration(&newsig, &subsig->sig, ctx.time(), expiry, ctx)) {
            return RNP_ERROR_GENERIC;
        }
        primsec->sign_subkey_binding(*secsub, newsig, ctx, false, &prov);
        /* replace signature, first for the secret key since it may be replaced in public */
        if (secsub->has_sig(oldsigid)) {
            secsub->replace_sig(oldsigid, newsig);
            if (!secsub->refresh_data(primsec, ctx)) {
                return RNP_ERROR_GENERIC;
            }
        }
        if (sub == secsub) {
            return RNP_SUCCESS;
        }
        sub->replace_sig(oldsigid, newsig);
        return sub->refresh_data(primsec, ctx) ? RNP_SUCCESS : RNP_ERROR_GENERIC;
    } catch (const rnp::rnp_exception &e) {
        RNP_LOG("%s", e.what());
        return e.code();
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return RNP_ERROR_GENERIC;
    }
}

/* Request a key to be used for signing. Secret keys are preferred. When
 * external signing is allowed and no secret key is available, fall back to
 * the public key if it is marked as external, so that external signing works
 * with a public-only keyring (including external signing subkeys). */
static Key *
request_signing_key(KeyProvider *           key_provider,
                    const pgp::Fingerprint &fp,
                    pgp_op_t                op,
                    bool                    secret,
                    bool                    allow_external)
{
    KeyFingerprintSearch search(fp);
    Key *                cur = key_provider->request_key(search, op, secret);
    if (!cur && allow_external && secret && (op == PGP_OP_SIGN)) {
        cur = key_provider->request_key(search, op, false);
        if (cur && !cur->external()) {
            return nullptr;
        }
    }
    return cur;
}

static bool
key_allowed_for_op(const SecurityContext *sec_ctx, pgp_op_t op, const Key *key) noexcept
{
    if (!sec_ctx) {
        return true;
    }
    auto allowed = [&](SecurityAction action) {
        return check_key_use_policy(sec_ctx->profile, *key, action, sec_ctx->time()) ==
               SecurityVerdict::Allow;
    };
    if (op == PGP_OP_ENCRYPT) {
        return allowed(SecurityAction::Encrypt);
    }
    if (op == PGP_OP_SIGN) {
        return allowed(SecurityAction::SignData);
    }
    if (op == PGP_OP_CERTIFY) {
        return allowed(SecurityAction::SignKey);
    }
    return true;
}

static bool
key_usable_for_op(const Key *key, pgp_op_t op, bool secret)
{
    if (key->usable_for(op)) {
        return true;
    }
    if (!secret || !key->is_on_token()) {
        return false;
    }
    return key->usable_for(op, true) && smartcard::key_available(*key, op);
}

Key *
find_suitable_key(pgp_op_t               op,
                  Key *                  key,
                  KeyProvider *          key_provider,
                  bool                   no_primary,
                  bool                   pref_pqc_sub,
                  bool                   allow_external,
                  const SecurityContext *sec_ctx)
{
    if (!key || !key_provider) {
        return NULL;
    }
    bool secret = false;
    switch (op) {
    case PGP_OP_ENCRYPT:
        break;
    case PGP_OP_SIGN:
    case PGP_OP_CERTIFY:
        secret = true;
        break;
    default:
        RNP_LOG("Unsupported operation: %d", (int) op);
        return NULL;
    }
    /* Return if specified primary key fits our needs */
    if (!no_primary && key_usable_for_op(key, op, secret) &&
        key_allowed_for_op(sec_ctx, op, key)) {
#if defined(ENABLE_PQC)
        if (pref_pqc_sub && (op == PGP_OP_SIGN) && !key->is_pqc()) {
            /* prefer the signer's PQC (composite) signing subkey over the classical
             * primary key. Assume the classical key is only there for backwards
             * compatibility. Only ML-DSA-65+Ed25519 (alg ID 30) is a MUST for signing
             * in RFC 9980, so only a subkey of this algorithm guarantees that an
             * RFC 9980-conformant recipient is able to verify the signature, and only
             * such a subkey is automatically preferred. Other PQC signing subkeys (ML-
             * DSA-87+Ed448 is a SHOULD, SLH-DSA is a MAY) are still usable, but are
             * only selected when they are the only signing-capable key. */
            Key *pqcsub = NULL;
            for (auto &fp : key->subkey_fps()) {
                Key *cur = request_signing_key(key_provider, fp, op, secret, allow_external);
                if (!cur || !key_usable_for_op(cur, op, secret) || !cur->is_pqc()) {
                    continue;
                }
#if defined(ENABLE_CRYPTO_REFRESH)
                if (cur->alg() != PGP_PKA_DILITHIUM3_ED25519) {
                    continue;
                }
#endif
                if (!pqcsub || (cur->creation() > pqcsub->creation())) {
                    pqcsub = cur;
                }
            }
            if (pqcsub) {
                return pqcsub;
            }
        }
#endif
        return key;
    }
    /* Check for the case when we need to look up for a secret key */
    if (!no_primary && secret && key->is_public() && key->usable_for(op, true)) {
        KeyFingerprintSearch search(key->fp());
        Key *                sec = key_provider->request_key(search, op, secret);
        if (sec && key_usable_for_op(sec, op, secret) &&
            key_allowed_for_op(sec_ctx, op, sec)) {
            return sec;
        }
    }
    /* Now look up for subkeys */
    Key *subkey = NULL;
    for (auto &fp : key->subkey_fps()) {
        Key *cur = request_signing_key(key_provider, fp, op, secret, allow_external);
        if (!cur || !key_usable_for_op(cur, op, secret) ||
            !key_allowed_for_op(sec_ctx, op, cur)) {
            continue;
        }
#if defined(ENABLE_PQC)
        if (pref_pqc_sub && ((op == PGP_OP_ENCRYPT) || (op == PGP_OP_SIGN))) {
            /* prefer PQC over non-PQC key. Assume non-PQC key is only there for backwards
             * compatibility. */
            if (subkey && subkey->is_pqc() && !cur->is_pqc()) {
                /* do not override already found PQC key with non-PQC key */
                continue;
            }
            if (subkey && cur->is_pqc() && !subkey->is_pqc()) {
                /* override non-PQC key with PQC key */
                subkey = cur;
                continue;
            }
        }
#endif
        if (!subkey || (cur->creation() > subkey->creation())) {
            subkey = cur;
        }
    }
    return subkey;
}

static bool
key_is_token_for_op(pgp_op_t op, const Key *key)
{
    return key && key->is_on_token() && key->usable_for(op, true);
}

bool
key_on_token_for_op(pgp_op_t op, Key *key, KeyProvider *key_provider, bool no_primary)
{
    if (!key || !key_provider) {
        return false;
    }
    if (!no_primary) {
        if (key_is_token_for_op(op, key)) {
            return true;
        }
        if (!key->is_secret()) {
            KeyFingerprintSearch search(key->fp());
            if (key_is_token_for_op(op, key_provider->request_key(search, op, true))) {
                return true;
            }
        }
    }
    for (auto &fp : key->subkey_fps()) {
        KeyFingerprintSearch search(fp);
        if (key_is_token_for_op(op, key_provider->request_key(search, op, true))) {
            return true;
        }
    }
    return false;
}

Key::Key(const pgp_key_pkt_t &keypkt) : pkt_(keypkt)
{
    if (!is_key_pkt(pkt_.tag) || !pkt_.material->alg()) {
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    proj_.fingerprint = pgp::Fingerprint(pkt_);
    proj_.grip = pkt_.material->grip();

    /* parse secret key if not encrypted */
    if (is_secret_key_pkt(pkt_.tag)) {
        bool cleartext = pkt_.sec_protection.s2k.usage == PGP_S2KU_NONE;
        if (cleartext && decrypt_secret_key(&pkt_, NULL)) {
            RNP_LOG("failed to setup key fields");
            throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
        }
        /* decryption resets validity */
        pkt_.material->set_validity(keypkt.material->validity());
    }
    /* add rawpacket */
    rawpkt_ = RawPacket(pkt_);
    format = KeyFormat::GPG;
}

Key::Key(const pgp_key_pkt_t &pkt, Key &primary) : Key(pkt)
{
    primary.link_subkey_fp(*this);
}

Key::Key(const Key &src, bool pubonly)
{
    /* Do some checks for g10 keys */
    if (src.format == KeyFormat::G10) {
        if (pubonly) {
            RNP_LOG("attempt to copy public part from g10 key");
            throw std::invalid_argument("pubonly");
        }
    }

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    /* A persistent symmetric key has no public representation: a Transferable
     * Public Key must not contain a PSK packet
     * (draft-ietf-openpgp-persistent-symmetric-keys, section 6). */
    if (pubonly && (src.alg() == PGP_PKA_PERSISTENT_SYMMETRIC)) {
        RNP_LOG("attempt to export the public part of a persistent symmetric key");
        throw std::invalid_argument("pubonly");
    }
#endif

    if (pubonly) {
        pkt_ = pgp_key_pkt_t(src.pkt_, true);
        rawpkt_ = RawPacket(pkt_);
    } else {
        pkt_ = src.pkt_;
        rawpkt_ = src.rawpkt_;
    }
    for (const auto &rp : src.raw_extra_) {
        if (pubonly && is_secret_key_pkt(rp.tag())) {
            continue;
        }
        raw_extra_.push_back(rp);
    }

    uids_ = src.uids_;
    sigs_ = src.sigs_;
    sigs_map_ = src.sigs_map_;
    keysigs_ = src.keysigs_;
    subkey_fps_ = src.subkey_fps_;
    primary_fp_set_ = src.primary_fp_set_;
    primary_fp_ = src.primary_fp_;
    proj_ = src.proj_;
    format = src.format;
    external_ = src.external_;
    pkcs11_uri_ = src.pkcs11_uri_;
}

Key::Key(const pgp_transferable_key_t &src) : Key(src.key)
{
    /* add direct-key signatures */
    for (auto &sig : src.signatures) {
        add_sig(sig);
    }

    /* add userids and their signatures */
    for (auto &uid : src.userids) {
        add_uid(uid);
    }

    /* keep the raw packets that could not be parsed */
    for (const auto &rp : src.raw_packets) {
        raw_extra_.emplace_back(rp.data.data(), rp.data.size(), rp.tag);
    }
}

Key::Key(const pgp_transferable_subkey_t &src, Key *primary) : Key(src.subkey)
{
    /* add subkey binding signatures */
    for (auto &sig : src.signatures) {
        add_sig(sig);
    }

    /* keep the raw packets that could not be parsed */
    for (const auto &rp : src.raw_packets) {
        raw_extra_.emplace_back(rp.data.data(), rp.data.size(), rp.tag);
    }

    /* setup key grips if primary is available */
    if (primary) {
        primary->link_subkey_fp(*this);
    }
}

size_t
Key::sig_count() const
{
    return sigs_.size();
}

Signature &
Key::get_sig(size_t idx)
{
    return get_sig(sigs_.at(idx));
}

const Signature &
Key::get_sig(size_t idx) const
{
    return get_sig(sigs_.at(idx));
}

bool
Key::has_sig(const pgp::SigID &id) const
{
    return sigs_map_.count(id);
}

Signature &
Key::get_sig(const pgp::SigID &id)
{
    if (!has_sig(id)) {
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    return sigs_map_.at(id);
}

const Signature &
Key::get_sig(const pgp::SigID &id) const
{
    if (!has_sig(id)) {
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    return sigs_map_.at(id);
}

Signature &
Key::replace_sig(const pgp::SigID &id, const pgp::pkt::Signature &newsig)
{
    /* save oldsig's uid */
    size_t uid = get_sig(id).uid;
    /* delete first old sig since we may have theoretically the same sigid */
    auto oldid = id;
    sigs_map_.erase(oldid);
    auto &res = sigs_map_.emplace(std::make_pair(newsig.get_id(), newsig)).first->second;
    res.uid = uid;
    auto it = std::find(sigs_.begin(), sigs_.end(), oldid);
    if (it == sigs_.end()) {
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }
    *it = res.sigid;
    if (uid == UserID::None) {
        auto it = std::find(keysigs_.begin(), keysigs_.end(), oldid);
        if (it == keysigs_.end()) {
            throw rnp_exception(RNP_ERROR_BAD_STATE);
        }
        *it = res.sigid;
    } else {
        uids_[uid].replace_sig(oldid, res.sigid);
    }
    invalidate_signature_projections();
    proj_.validity.reset();
    return res;
}

Signature &
Key::add_sig(const pgp::pkt::Signature &sig, size_t uid, bool begin)
{
    auto sigid = sig.get_id();
    /* signature id doesn't cover the userid, so drop any earlier copy from its old place */
    del_sig(sigid);
    auto &res = sigs_map_.emplace(std::make_pair(sigid, sig)).first->second;
    res.uid = uid;
    if (uid == UserID::None) {
        size_t idx = begin ? 0 : keysigs_.size();
        sigs_.insert(sigs_.begin() + idx, sigid);
        keysigs_.insert(keysigs_.begin() + idx, sigid);
        invalidate_signature_projections();
        return res;
    }

    /* Calculate correct position in sigs_ */
    size_t idx = keysigs_.size();
    for (size_t u = 0; u < uid; u++) {
        idx += uids_[u].sig_count();
    }
    if (!begin) {
        idx += uids_[uid].sig_count();
    }
    sigs_.insert(sigs_.begin() + idx, sigid);
    uids_[uid].add_sig(sigid, begin);
    invalidate_signature_projections();
    return res;
}

bool
Key::del_sig(const pgp::SigID &sigid)
{
    if (!has_sig(sigid)) {
        return false;
    }
    uint32_t uid = get_sig(sigid).uid;
    if (uid == UserID::None) {
        /* signature over the key itself */
        auto it = std::find(keysigs_.begin(), keysigs_.end(), sigid);
        if (it != keysigs_.end()) {
            keysigs_.erase(it);
        }
    } else if (uid < uids_.size()) {
        /* userid-related signature */
        uids_[uid].del_sig(sigid);
    }
    auto it = std::find(sigs_.begin(), sigs_.end(), sigid);
    if (it != sigs_.end()) {
        sigs_.erase(it);
    }
    bool removed = sigs_map_.erase(sigid);
    if (removed) {
        invalidate_signature_projections();
        proj_.validity.reset();
    }
    return removed;
}

size_t
Key::del_sigs(const pgp::SigIDs &sigs)
{
    /* delete actual signatures */
    size_t res = 0;
    for (auto &sig : sigs) {
        res += sigs_map_.erase(sig);
    }
    /* rebuild vectors with signatures order */
    keysigs_.clear();
    for (auto &uid : uids_) {
        uid.clear_sigs();
    }
    pgp::SigIDs newsigs;
    newsigs.reserve(sigs_map_.size());
    for (auto &sigid : sigs_) {
        if (!sigs_map_.count(sigid)) {
            continue;
        }
        newsigs.push_back(sigid);
        uint32_t uid = get_sig(sigid).uid;
        if (uid == UserID::None) {
            keysigs_.push_back(sigid);
        } else {
            uids_[uid].add_sig(sigid);
        }
    }
    sigs_ = std::move(newsigs);
    if (res) {
        invalidate_signature_projections();
        proj_.validity.reset();
    }
    return res;
}

size_t
Key::keysig_count() const
{
    return keysigs_.size();
}

Signature &
Key::get_keysig(size_t idx)
{
    return get_sig(keysigs_.at(idx));
}

size_t
Key::uid_count() const
{
    return uids_.size();
}

UserID &
Key::get_uid(size_t idx)
{
    return uids_.at(idx);
}

const UserID &
Key::get_uid(size_t idx) const
{
    return uids_.at(idx);
}

bool
Key::has_uid(const std::string &uidstr) const
{
    for (auto &userid : uids_) {
        if (!userid.valid) {
            continue;
        }
        if (userid.str == uidstr) {
            return true;
        }
    }
    return false;
}

uint32_t
Key::uid_idx(const pgp_userid_pkt_t &uid) const
{
    for (uint32_t idx = 0; idx < uids_.size(); idx++) {
        if (uids_[idx].pkt == uid) {
            return idx;
        }
    }
    return UserID::None;
}

void
Key::del_uid(size_t idx)
{
    if (idx >= uids_.size()) {
        throw std::out_of_range("idx");
    }

    pgp::SigIDs newsigs;
    /* copy sigs which do not belong to uid */
    newsigs.reserve(sigs_.size());
    for (auto &id : sigs_) {
        if (get_sig(id).uid == idx) {
            sigs_map_.erase(id);
            continue;
        }
        newsigs.push_back(id);
    }
    sigs_ = std::move(newsigs);
    uids_.erase(uids_.begin() + idx);
    /* update uids */
    if (idx != uids_.size()) {
        for (auto &sig : sigs_map_) {
            if ((sig.second.uid == UserID::None) || (sig.second.uid <= idx)) {
                continue;
            }
            sig.second.uid--;
        }
    }
    invalidate_signature_projections();
    proj_.validity.reset();
}

bool
Key::has_primary_uid() const
{
    return proj_.uid0_set;
}

uint32_t
Key::get_primary_uid() const
{
    if (!proj_.uid0_set) {
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    return proj_.uid0;
}

UserID &
Key::add_uid(const pgp_transferable_userid_t &uid)
{
    /* construct userid */
    uids_.emplace_back(uid.uid);
    /* add certifications */
    for (auto &sig : uid.signatures) {
        add_sig(sig, uid_count() - 1);
    }
    invalidate_signature_projections();
    return uids_.back();
}

bool
Key::revoked() const
{
    return proj_.revoked;
}

const Revocation &
Key::revocation() const
{
    if (!proj_.revoked) {
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    return proj_.revocation;
}

void
Key::clear_revokes()
{
    proj_.invalidate_revocations();
    for (auto &uid : uids_) {
        uid.clear_revocation();
    }
}

void
Key::add_revoker(const pgp::Fingerprint &revoker)
{
    if (std::find(proj_.revokers.begin(), proj_.revokers.end(), revoker) ==
        proj_.revokers.end()) {
        proj_.revokers.push_back(revoker);
    }
}

bool
Key::has_revoker(const pgp::Fingerprint &revoker) const
{
    return std::find(proj_.revokers.begin(), proj_.revokers.end(), revoker) !=
           proj_.revokers.end();
}

size_t
Key::revoker_count() const
{
    return proj_.revokers.size();
}

const pgp::Fingerprint &
Key::get_revoker(size_t idx) const
{
    return proj_.revokers.at(idx);
}

/* Replacement key signature subpacket support
 * (draft-ietf-openpgp-replacementkey-09). */

static const pgp::pkt::sigsub::ReplacementKey *
signature_replacement_key(const pgp::pkt::Signature &sig)
{
    /* Section 3: "The Replacement Key subpacket MUST only be used in the
     * hashed subpackets area of a Primary Key Revocation ... or Direct Key
     * signature ... A receiving implementation MUST ignore any Replacement
     * Key subpacket found elsewhere."
     * Section 4.2: "A given signature MUST contain at most one Replacement
     * Key subpacket in its hashed subpacket area. If a signature contains
     * more than one such subpacket, even if malformed, a receiving
     * implementation MUST disregard them all." A single malformed subpacket
     * is also ignored (draft section 4). */
    const auto &spec = pgp::subpacket_spec(pgp::pkt::sigsub::Type::Private_100);
    const pgp::pkt::sigsub::ReplacementKey *res = nullptr;
    size_t                                  count = 0;
    for (const auto &sub : sig.subpkts.items) {
        if (!spec.area_allowed(sub->hashed()) || (sub->raw_type() != spec.raw_type)) {
            continue;
        }
        count++;
        res = dynamic_cast<const pgp::pkt::sigsub::ReplacementKey *>(sub.get());
    }
    if ((count != 1) || !res || res->malformed()) {
        return nullptr;
    }
    return res;
}

const Signature *
Key::current_replacement_key_sig() const
{
    if (!is_primary()) {
        return nullptr;
    }
    /* Section 4.2: "If the primary key is revoked with a Reason for Revocation
     * of 'Key is superseded' ... the current Replacement Key subpacket (if
     * any) is found in the most recent valid Key Revocation signature. If it
     * is not revoked, the current Replacement Key subpacket (if any) is found
     * in the most recent valid Direct Key signature. ... If the most recent
     * valid Key Revocation or Direct Key signature does not contain a
     * Replacement Key subpacket, or the primary key is revoked with any other
     * Reason for Revocation, then there is no current Replacement Key
     * subpacket."
     *
     * Revocation signature expiration is ignored, consistent with rnp's
     * validation of revocation signatures (validate_sig sets
     * ignore_sig_expiry for revocations), so an expired revocation still
     * provides the current subpacket. Direct Key signature expiration is
     * enforced by the normal signature validity check. Equivalence binding
     * expiry is handled separately in replacement_key_bound(), as required
     * by section 5.1. */
    bool revocation = false;
    if (revoked()) {
        if (proj_.revocation.code != PGP_REVOCATION_SUPERSEDED) {
            return nullptr;
        }
        revocation = true;
    }

    const Signature *latest = nullptr;
    uint32_t         latest_creation = 0;
    for (const auto &sigid : sigs_) {
        const auto &sig = get_sig(sigid);
        if (!sig.validity.valid()) {
            continue;
        }
        if (revocation) {
            if (!is_revocation(sig) || !is_authorized(sig)) {
                continue;
            }
        } else if (!is_direct_self(sig)) {
            continue;
        }
        uint32_t creation = sig.sig.creation();
        if (!latest || (creation > latest_creation)) {
            latest = &sig;
            latest_creation = creation;
        } else if (creation == latest_creation) {
            /* Equal creation times are a tie in the draft. Stay deterministic
             * independently of packet order: prefer a signature carrying a
             * usable Replacement Key subpacket, then the lexicographically
             * greater signature ID. */
            bool latest_rk = signature_replacement_key(latest->sig) != nullptr;
            bool sig_rk = signature_replacement_key(sig.sig) != nullptr;
            if ((sig_rk != latest_rk && sig_rk) ||
                (sig_rk == latest_rk && sig.sigid > latest->sigid)) {
                latest = &sig;
                latest_creation = creation;
            }
        }
    }
    if (!latest) {
        return nullptr;
    }
    /* Section 5.3: "A receiving implementation MUST ignore any Replacement Key
     * subpacket present in a Key Revocation signature with a Reason for
     * Revocation that is not 'Key is superseded'." */
    if (revocation && (latest->sig.revocation_code() != PGP_REVOCATION_SUPERSEDED)) {
        return nullptr;
    }
    if (!signature_replacement_key(latest->sig)) {
        return nullptr;
    }
    return latest;
}

const pgp::pkt::sigsub::ReplacementKey *
Key::current_replacement_key() const
{
    auto *sig = current_replacement_key_sig();
    return sig ? signature_replacement_key(sig->sig) : nullptr;
}

std::vector<uint8_t>
replacement_key_imprint(const Key &key)
{
    /* Section 4.1: an imprint is calculated over the same normalized octet
     * sequence as the fingerprint, with a digest algorithm other than the
     * fingerprint's. Section 4.1.1 fixes it to SHA3-256 for all target keys
     * of version 6 or less. */
    auto hash = rnp::Hash::create(PGP_HASH_SHA3_256);
    if (!hash) {
        throw rnp_exception(RNP_ERROR_NOT_SUPPORTED);
    }
    signature_hash_key(key.pkt(), *hash, key.version());
    return hash->finish();
}

bool
replacement_key_target_matches(const Key &                                     candidate,
                               const pgp::pkt::sigsub::ReplacementKey::Target &target)
{
    if (!candidate.is_primary() || !target.understood()) {
        return false;
    }
    if (static_cast<uint8_t>(candidate.version()) != target.version) {
        return false;
    }
    if (target.fingerprint != candidate.fp().vec()) {
        return false;
    }
    /* Section 4.1.1: "A receiving implementation MAY use the fingerprint to
     * locate a target key, but MUST verify that the imprint matches."
     * replacement_key_imprint() throws rnp_exception when SHA3-256 is
     * unavailable or the key packet cannot be hashed; let that propagate so
     * callers can report an error rather than mistaking it for a mismatch.
     * FFI callers are wrapped in FFI_GUARD, which maps the exception. */
    return replacement_key_imprint(candidate) == target.imprint;
}

bool
Key::replacement_key_refers_to(const Key &candidate) const
{
    if (!is_primary() || !candidate.is_primary()) {
        return false;
    }
    auto *rk = current_replacement_key();
    if (!rk) {
        return false;
    }
    for (const auto &target : rk->targets()) {
        if (replacement_key_target_matches(candidate, target)) {
            return true;
        }
    }
    return false;
}

bool
Key::replacement_key_bound(const Key &other, uint64_t now) const
{
    /* Pairwise identity equivalence binding only. Draft section 5.1 makes
     * Identity Equivalence transitive through an Identity Equivalence Set,
     * but this predicate checks only the direct forward/backward pair;
     * callers may follow chains of pairwise bindings. */
    if ((this == &other) || !is_primary() || !other.is_primary()) {
        return false;
    }
    /* Section 5.1: "The equivalence binding is invalidated ... if either
     * primary key is revoked with a Reason for Revocation other than 'Key is
     * superseded'." */
    if ((revoked() && (proj_.revocation.code != PGP_REVOCATION_SUPERSEDED)) ||
        (other.revoked() && (other.proj_.revocation.code != PGP_REVOCATION_SUPERSEDED))) {
        return false;
    }
    auto *sig = current_replacement_key_sig();
    auto *osig = other.current_replacement_key_sig();
    if (!sig || !osig) {
        return false;
    }
    /* Section 5.1: "if either signature that forms the equivalence binding
     * has expired." */
    if (now && (sig->expired(now) || osig->expired(now))) {
        return false;
    }
    const auto *rk = signature_replacement_key(sig->sig);
    const auto *ork = signature_replacement_key(osig->sig);
    if (!rk || !ork) {
        return false;
    }
    /* Section 5.1: "The existence of a matching pair of forward- and
     * backward-reference Replacement Key subpackets on the most recent direct
     * self-signatures or key revocations over two primary keys, with each
     * referring to the other primary key, forms an Identity Equivalence
     * Binding." */
    if (rk->backward_references() == ork->backward_references()) {
        return false;
    }
    const Key & fwd_key = rk->backward_references() ? other : *this;
    const Key & bwd_key = rk->backward_references() ? *this : other;
    const auto *fwd_rk = rk->backward_references() ? ork : rk;
    const auto *bwd_rk = rk->backward_references() ? rk : ork;
    bool        fwd_match = false;
    for (const auto &target : fwd_rk->targets()) {
        if (replacement_key_target_matches(bwd_key, target)) {
            fwd_match = true;
            break;
        }
    }
    if (!fwd_match) {
        return false;
    }
    for (const auto &target : bwd_rk->targets()) {
        if (replacement_key_target_matches(fwd_key, target)) {
            return true;
        }
    }
    return false;
}

std::vector<const Key *>
resolve_replacement_keys(const KeyStore &keyring, const Key &key)
{
    std::vector<const Key *> res;
    auto *                   rk = key.current_replacement_key();
    if (!rk) {
        return res;
    }
    for (const auto &target : rk->targets()) {
        if (!target.understood()) {
            continue;
        }
        pgp::Fingerprint fp(target.fingerprint.data(), target.fingerprint.size());
        const Key *      candidate = keyring.get_key(fp);
        if (!candidate || !replacement_key_target_matches(*candidate, target)) {
            continue;
        }
        if (std::find(res.begin(), res.end(), candidate) == res.end()) {
            res.push_back(candidate);
        }
    }
    return res;
}

const pgp_key_pkt_t &
Key::pkt() const noexcept
{
    return pkt_;
}

pgp_key_pkt_t &
Key::pkt() noexcept
{
    return pkt_;
}

void
Key::set_pkt(const pgp_key_pkt_t &pkt)
{
    pkt_ = pkt;
    refresh_packet_projections();
}

void
Key::set_pkt(pgp_key_pkt_t &&pkt)
{
    pkt_ = std::move(pkt);
    refresh_packet_projections();
}

const pgp::KeyMaterial *
Key::material() const noexcept
{
    return pkt_.material.get();
}

pgp::KeyMaterial *
Key::material() noexcept
{
    return pkt_.material.get();
}

pgp_pubkey_alg_t
Key::alg() const noexcept
{
    return pkt_.alg;
}

pgp_curve_t
Key::curve() const
{
    return material() ? material()->curve() : PGP_CURVE_UNKNOWN;
}

pgp_version_t
Key::version() const noexcept
{
    return pkt().version;
}

pgp_pkt_type_t
Key::type() const noexcept
{
    return pkt().tag;
}

bool
Key::encrypted() const noexcept
{
    return is_secret() && material() && !material()->secret();
}

uint32_t
Key::flags() const noexcept
{
    return proj_.flags;
}

bool
Key::can_sign() const noexcept
{
    return proj_.flags & PGP_KF_SIGN;
}

bool
Key::can_certify() const noexcept
{
    return proj_.flags & PGP_KF_CERTIFY;
}

bool
Key::can_encrypt() const noexcept
{
    return proj_.flags & PGP_KF_ENCRYPT;
}

bool
Key::external() const noexcept
{
    return external_;
}

void
Key::set_external(bool value) noexcept
{
    external_ = value;
}

bool
Key::has_pkcs11() const noexcept
{
    return !pkcs11_uri_.empty();
}

const std::string &
Key::pkcs11_uri() const noexcept
{
    return pkcs11_uri_;
}

void
Key::set_pkcs11_uri(const std::string &uri) noexcept
{
    pkcs11_uri_ = uri;
}

bool
Key::has_tpm() const noexcept
{
#if defined(ENABLE_TPM)
    if (!is_secret()) {
        return false;
    }
    rnp::tpm::KeyInfo info;
    return rnp::tpm::parse_stub(pkt_, info);
#else
    return false;
#endif
}

bool
Key::is_hardware_backed() const noexcept
{
    return external() || has_pkcs11() || has_tpm() || is_on_token();
}

bool
Key::has_secret() const noexcept
{
    if (!is_secret()) {
        return false;
    }
    if ((format == KeyFormat::GPG) && pkt_.sec_data.empty()) {
        return false;
    }
    if (pkt_.sec_protection.s2k.usage == PGP_S2KU_NONE) {
        return true;
    }
    switch (pkt_.sec_protection.s2k.specifier) {
    case PGP_S2KS_SIMPLE:
    case PGP_S2KS_SALTED:
    case PGP_S2KS_ITERATED_AND_SALTED:
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_S2KS_ARGON2:
#endif
        return true;
    default:
        return false;
    }
}

bool
Key::is_on_token() const noexcept
{
    if (!is_secret()) {
        return false;
    }
    const pgp_s2k_t &s2k = pkt_.sec_protection.s2k;
    return (s2k.usage == PGP_S2KU_ENCRYPTED) && (s2k.specifier == PGP_S2KS_EXPERIMENTAL) &&
           (s2k.gpg_ext_num == PGP_S2K_GPG_SMARTCARD);
}

#if defined(ENABLE_PQC)
bool
Key::is_pqc_alg(pgp_pubkey_alg_t alg)
{
    const registry::AlgInfo *info = registry::find_pk_by_id(static_cast<unsigned>(alg));
    if (!info || !(info->gates & registry::GatePQC)) {
        return false;
    }
    /* Some PQC rows require RFC 9580 support; preserve the older build-gate
     * behavior when ENABLE_PQC is on without ENABLE_CRYPTO_REFRESH. */
    return !(info->gates & registry::GateCryptoRefresh) ||
           ((registry::enabled_gates() & registry::GateCryptoRefresh) != 0);
}

bool
Key::is_pqc() const noexcept
{
    return Key::is_pqc_alg(alg());
}
#if defined(ENABLE_CRYPTO_REFRESH)
bool
Key::is_pqc_v6_only_alg(pgp_pubkey_alg_t alg)
{
    return Key::is_pqc_alg(alg) && (alg != PGP_PKA_KYBER768_X25519);
}
#endif
#endif

bool
Key::usable_for(pgp_op_t op, bool if_secret) const
{
    switch (op) {
    case PGP_OP_ADD_SUBKEY:
        return is_primary() && (can_certify() || can_sign()) && (if_secret || has_secret());
    case PGP_OP_SIGN:
        return can_sign() && valid() &&
               (if_secret || has_secret() || external_ || has_pkcs11() || has_tpm());
    case PGP_OP_CERTIFY:
        /* A primary key can always certify, regardless of the certified
         * key flags -- matching GnuPG's behavior (issue #751). */
        return (is_primary() || can_certify()) && valid() &&
               (if_secret || has_secret() || has_tpm());
    case PGP_OP_DECRYPT:
        return can_encrypt() && valid() &&
               (if_secret || has_secret() || has_pkcs11() || has_tpm());
    case PGP_OP_UNLOCK:
    case PGP_OP_PROTECT:
    case PGP_OP_UNPROTECT:
        return has_secret();
    case PGP_OP_VERIFY:
        return can_sign() && valid();
    case PGP_OP_ADD_USERID:
        return is_primary() && (can_certify() || can_sign()) &&
               (if_secret || has_secret() || has_tpm());
    case PGP_OP_ENCRYPT:
        return can_encrypt() && valid();
    default:
        return false;
    }
}

uint32_t
Key::expiration() const noexcept
{
    if (pkt_.version >= 4) {
        return proj_.expiration;
    }
    /* too large value for pkt.v3_days may overflow uint32_t */
    if (pkt_.v3_days > (0xffffffffu / 86400)) {
        return 0xffffffffu;
    }
    return (uint32_t) pkt_.v3_days * 86400;
}

bool
Key::expired() const noexcept
{
    return proj_.validity.expired;
}

uint32_t
Key::creation() const noexcept
{
    return pkt_.creation_time;
}

bool
Key::is_public() const noexcept
{
    return is_public_key_pkt(pkt_.tag);
}

bool
Key::is_secret() const noexcept
{
    return is_secret_key_pkt(pkt_.tag);
}

bool
Key::is_primary() const noexcept
{
    return is_primary_key_pkt(pkt_.tag);
}

bool
Key::is_subkey() const noexcept
{
    return is_subkey_pkt(pkt_.tag);
}

bool
Key::is_locked() const noexcept
{
    if (!is_secret()) {
        RNP_LOG("key is not a secret key");
        return false;
    }
    return encrypted();
}

bool
Key::is_protected() const noexcept
{
    // sanity check
    if (!is_secret()) {
        RNP_LOG("Warning: this is not a secret key");
    }
    return pkt_.sec_protection.s2k.usage != PGP_S2KU_NONE;
}

bool
Key::valid() const noexcept
{
    return proj_.validity.validated && proj_.validity.valid && !proj_.validity.expired;
}

bool
Key::validated() const noexcept
{
    return proj_.validity.validated;
}

uint64_t
Key::valid_till_common(bool expiry) const
{
    if (!validated()) {
        return 0;
    }
    uint64_t till = expiration() ? (uint64_t) creation() + expiration() : UINT64_MAX;
    if (valid()) {
        return till;
    }
    if (revoked()) {
        /* we should not believe to the compromised key at all */
        if (proj_.revocation.code == PGP_REVOCATION_COMPROMISED) {
            return 0;
        }
        auto &revsig = get_sig(proj_.revocation.sigid);
        if (revsig.sig.creation() > creation()) {
            /* pick less time from revocation time and expiration time */
            return std::min((uint64_t) revsig.sig.creation(), till);
        }
        return 0;
    }
    /* if key is not marked as expired then it wasn't valid at all */
    return expiry ? till : 0;
}

uint64_t
Key::valid_till() const noexcept
{
    return proj_.valid_till;
}

bool
Key::valid_at(uint64_t timestamp) const noexcept
{
    /* TODO: consider implementing more sophisticated checks, as key validity time could
     * possibly be non-continuous */
    return (timestamp >= creation()) && timestamp && (timestamp <= valid_till());
}

const pgp::KeyID &
Key::keyid() const noexcept
{
    return proj_.fingerprint.keyid();
}

void
log_key(const char *func,
        const char *filename,
        int         line_num,
        const char *format,
        const Key * key) noexcept
{
    if (!key) {
        log_write(func, filename, line_num, format, "(null)");
        return;
    }
    auto              keyid = key->keyid();
    char              idhex[PGP_KEY_ID_SIZE * 2 + 1];
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < keyid.size(); i++) {
        idhex[2 * i] = digits[keyid[i] >> 4];
        idhex[2 * i + 1] = digits[keyid[i] & 0x0F];
    }
    idhex[keyid.size() * 2] = '\0';
    log_write(func, filename, line_num, format, idhex);
}

const pgp::Fingerprint &
Key::fp() const noexcept
{
    return proj_.fingerprint;
}

const pgp::KeyGrip &
Key::grip() const noexcept
{
    return proj_.grip;
}

const pgp::Fingerprint &
Key::primary_fp() const
{
    if (!primary_fp_set_) {
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    return primary_fp_;
}

bool
Key::has_primary_fp() const noexcept
{
    return primary_fp_set_;
}

void
Key::unset_primary_fp() noexcept
{
    primary_fp_set_ = false;
    primary_fp_ = {};
}

void
Key::link_subkey_fp(Key &subkey)
{
    if (!is_primary() || !subkey.is_subkey()) {
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    subkey.primary_fp_ = fp();
    subkey.primary_fp_set_ = true;
    add_subkey_fp(subkey.fp());
}

void
Key::add_subkey_fp(const pgp::Fingerprint &fp)
{
    if (std::find(subkey_fps_.begin(), subkey_fps_.end(), fp) == subkey_fps_.end()) {
        subkey_fps_.push_back(fp);
    }
}

size_t
Key::subkey_count() const noexcept
{
    return subkey_fps_.size();
}

void
Key::remove_subkey_fp(const pgp::Fingerprint &fp)
{
    auto it = std::find(subkey_fps_.begin(), subkey_fps_.end(), fp);
    if (it != subkey_fps_.end()) {
        subkey_fps_.erase(it);
    }
}

const pgp::Fingerprint &
Key::get_subkey_fp(size_t idx) const
{
    return subkey_fps_[idx];
}

const pgp::Fingerprints &
Key::subkey_fps() const
{
    return subkey_fps_;
}

size_t
Key::rawpkt_count() const
{
    if (format == KeyFormat::G10) {
        return 1;
    }
    return 1 + uid_count() + sig_count() + raw_extra_.size();
}

RawPacket &
Key::rawpkt()
{
    return rawpkt_;
}

const RawPacket &
Key::rawpkt() const
{
    return rawpkt_;
}

void
Key::set_rawpkt(const RawPacket &src)
{
    rawpkt_ = src;
}

void
Key::add_raw_extra(const RawPacket &pkt)
{
    raw_extra_.push_back(pkt);
}

bool
Key::unlock(const pgp_password_provider_t &provider,
            pgp_op_t                       op,
            const SecurityContext *        sec_ctx)
{
    // sanity checks
    if (!usable_for(PGP_OP_UNLOCK)) {
        return false;
    }
    // see if it's already unlocked
    if (!is_locked()) {
        return true;
    }
    if (sec_ctx && check_protection_policy(*sec_ctx, SecurityAction::Decrypt)) {
        RNP_LOG("Key protection parameters are disallowed by the security profile");
        return false;
    }

    pgp_password_ctx_t ctx(op, this);
    pgp_key_pkt_t *    decrypted_seckey = pgp_decrypt_seckey(*this, provider, ctx, sec_ctx);
    if (!decrypted_seckey) {
        return false;
    }

    // move the decrypted mpis into the Key
    pkt_.material = std::move(decrypted_seckey->material);
    delete decrypted_seckey;
    return true;
}

rnp_result_t
Key::check_protection_policy(const SecurityContext &ctx, SecurityAction action) const
{
    return check_key_protection_policy(ctx.profile, pkt_.sec_protection, action, ctx.time());
}

bool
Key::lock() noexcept
{
    // sanity checks
    if (!is_secret()) {
        RNP_LOG("invalid args");
        return false;
    }

    // see if it's already locked
    if (is_locked()) {
        return true;
    }

    assert(material());
    if (material()) {
        material()->clear_secret();
    }
    return true;
}

bool
Key::protect(const rnp_key_protection_params_t &protection,
             const std::string &                new_password,
             SecurityContext &                  ctx,
             rnp_result_t *                     error)
{
    return protect(pkt_, protection, new_password, ctx, error);
}

bool
Key::protect(pgp_key_pkt_t &                    decrypted,
             const rnp_key_protection_params_t &protection,
             const std::string &                new_password,
             SecurityContext &                  ctx,
             rnp_result_t *                     error)
{
    if (error) {
        *error = RNP_SUCCESS;
    }
    if (!is_secret()) {
        RNP_LOG("Warning: this is not a secret key");
        return false;
    }
    bool ownpkt = &decrypted == &pkt_;
    if (!decrypted.material->secret()) {
        RNP_LOG("Decrypted secret key must be provided");
        return false;
    }
    const pgp_key_protection_t old_protection = pkt_.sec_protection;

#if defined(ENABLE_CRYPTO_REFRESH)
    /* v6 keys are protected with AEAD encryption and Argon2 (RFC 9580) */
    if (decrypted.version == PGP_V6) {
        pkt_.sec_protection.s2k.usage = PGP_S2KU_AEAD;
        pkt_.sec_protection.s2k.specifier = PGP_S2KS_ARGON2;
        /* use default values where needed */
        pkt_.sec_protection.symm_alg = PGP_SA_AES_256;
        pkt_.sec_protection.aead_alg = pgp_cipher_aead_default();
        pkt_.sec_protection.cipher_mode = PGP_CIPHER_MODE_NONE;
        pkt_.sec_protection.s2k.hash_alg = PGP_HASH_UNKNOWN;
        /* respect the caller-supplied Argon2 parameters, defaulting to the
         * second recommended Argon2id parameter set (RFC 9106, section 4):
         * t=3, p=4, m=2^16 (64 MiB). Unlike the first recommended set
         * (t=1, p=4, m=2^21), it is fast to run and does not require
         * large amounts of memory, which matters for applications that
         * unlock keys frequently and interactively. */
        const uint8_t argon2_t =
          protection.argon2_t ? protection.argon2_t : PGP_S2K_ARGON2_DEFAULT_T;
        const uint8_t argon2_p =
          protection.argon2_p ? protection.argon2_p : PGP_S2K_ARGON2_DEFAULT_P;
        const uint8_t argon2_m = protection.argon2_m_kib ?
                                   pgp_s2k_argon2_encode_m(protection.argon2_m_kib) :
                                   PGP_S2K_ARGON2_DEFAULT_M;
        /* reject parameters which would silently truncate or produce a key which
         * cannot be unlocked later, see pgp_s2k_argon2_params_valid() */
        if (!pgp_s2k_argon2_params_valid(argon2_t, argon2_p, argon2_m)) {
            pkt_.sec_protection = old_protection;
            return false;
        }
        auto &s2k = pkt_.sec_protection.s2k;
        s2k.argon2_t = argon2_t;
        s2k.argon2_p = argon2_p;
        s2k.argon2_encoded_m = argon2_m;
        s2k.iterations = 0;
    } else
#endif
    {
        /* force encrypted-and-hashed and iterated-and-salted as it's the only method we
         * support*/
        pkt_.sec_protection.s2k.usage = PGP_S2KU_ENCRYPTED_AND_HASHED;
        pkt_.sec_protection.s2k.specifier = PGP_S2KS_ITERATED_AND_SALTED;
        /* use default values where needed */
        pkt_.sec_protection.symm_alg =
          protection.symm_alg ? protection.symm_alg : DEFAULT_PGP_SYMM_ALG;
        pkt_.sec_protection.cipher_mode =
          protection.cipher_mode ? protection.cipher_mode : DEFAULT_PGP_CIPHER_MODE;
        pkt_.sec_protection.s2k.hash_alg =
          protection.hash_alg ? protection.hash_alg : DEFAULT_PGP_HASH_ALG;
        auto iter = protection.iterations;
        if (!iter) {
            iter = ctx.s2k_iterations(pkt_.sec_protection.s2k.hash_alg);
        }
        pkt_.sec_protection.s2k.iterations = pgp_s2k_round_iterations(iter);
    }
    if (const rnp_result_t policy = check_key_protection_policy(
          ctx.profile, pkt_.sec_protection, SecurityAction::Encrypt, ctx.time())) {
        RNP_LOG("Refusing to protect key: S2K parameters are disallowed by the security "
                "profile");
        pkt_.sec_protection = old_protection;
        if (error) {
            *error = policy;
        }
        return false;
    }
    if (!ownpkt) {
        /* decrypted is assumed to be temporary variable so we may modify it */
        decrypted.sec_protection = pkt_.sec_protection;
    }

    /* write the protected key to raw packet */
    return write_sec_rawpkt(decrypted, new_password, ctx);
}

bool
Key::unprotect(const pgp_password_provider_t &password_provider, SecurityContext &secctx)
{
    /* sanity check */
    if (!is_secret()) {
        RNP_LOG("Warning: this is not a secret key");
        return false;
    }
    /* already unprotected */
    if (!is_protected()) {
        return true;
    }
    /* simple case */
    if (!encrypted()) {
        pkt_.sec_protection.s2k.usage = PGP_S2KU_NONE;
        return write_sec_rawpkt(pkt_, "", secctx);
    }
    if (check_protection_policy(secctx, SecurityAction::Decrypt)) {
        RNP_LOG("Key protection parameters are disallowed by the security profile");
        return false;
    }

    pgp_password_ctx_t ctx(PGP_OP_UNPROTECT, this);

    pgp_key_pkt_t *decrypted_seckey =
      pgp_decrypt_seckey(*this, password_provider, ctx, &secctx);
    if (!decrypted_seckey) {
        return false;
    }
    decrypted_seckey->sec_protection.s2k.usage = PGP_S2KU_NONE;
    if (!write_sec_rawpkt(*decrypted_seckey, "", secctx)) {
        delete decrypted_seckey;
        return false;
    }
    pkt_ = std::move(*decrypted_seckey);
    /* current logic is that unprotected key should be additionally unlocked */
    assert(material());
    if (material()) {
        material()->clear_secret();
    }
    delete decrypted_seckey;
    return true;
}

void
Key::write(pgp_dest_t &dst, bool public_primary) const
{
    /* write key rawpacket */
    if (public_primary && is_secret()) {
        pgp_key_pkt_t pub(pkt_, true);
        pub.write(dst);
    } else {
        rawpkt_.write(dst);
    }

    if (format == KeyFormat::G10) {
        return;
    }

    /* write signatures on key */
    for (auto &sigid : keysigs_) {
        get_sig(sigid).raw.write(dst);
    }

    /* write uids and their signatures */
    for (const auto &uid : uids_) {
        uid.rawpkt.write(dst);
        for (size_t idx = 0; idx < uid.sig_count(); idx++) {
            get_sig(uid.get_sig(idx)).raw.write(dst);
        }
    }

    /* write preserved raw packets which could not be parsed */
    for (const auto &pkt : raw_extra_) {
        if (public_primary && is_secret_key_pkt(pkt.tag())) {
            continue;
        }
        pkt.write(dst);
    }
}

void
Key::write_xfer(pgp_dest_t &dst, const KeyStore *keyring, bool public_primary) const
{
    write(dst, public_primary);
    if (dst.werr) {
        RNP_LOG("Failed to export primary key");
        return;
    }

    if (!keyring) {
        return;
    }

    // Export subkeys
    for (auto &fp : subkey_fps_) {
        const Key *subkey = keyring->get_key(fp);
        if (!subkey) {
            std::string fphex = bin_to_hex(fp.data(), fp.size(), HexFormat::Lowercase);
            RNP_LOG("Warning! Subkey %s not found.", fphex.c_str());
            continue;
        }
        subkey->write(dst);
        if (dst.werr) {
            RNP_LOG("Error occurred when exporting a subkey");
            return;
        }
    }
}

bool
Key::write_autocrypt(pgp_dest_t &dst, Key &sub, uint32_t uid, Key *pqc_sub)
{
    auto cert = latest_uid_selfcert(uid);
    if (!cert) {
        RNP_LOG("No valid uid certification");
        return false;
    }
    auto binding = sub.latest_binding();
    if (!binding) {
        RNP_LOG("No valid binding for subkey");
        return false;
    }
    if (is_secret() || sub.is_secret()) {
        RNP_LOG("Public key required");
        return false;
    }
#if defined(ENABLE_PQC)
    Signature *pqc_binding = nullptr;
    if (pqc_sub) {
        if (pqc_sub->is_secret()) {
            RNP_LOG("Public key required for PQC subkey");
            return false;
        }
        pqc_binding = pqc_sub->latest_binding();
        if (!pqc_binding) {
            RNP_LOG("No valid binding for PQC subkey");
            return false;
        }
    }
#endif

    try {
        /* write all or nothing */
        MemoryDest memdst;
        pkt().write(memdst.dst());
        get_uid(uid).pkt.write(memdst.dst());
        cert->sig.write(memdst.dst());
        sub.pkt().write(memdst.dst());
        binding->sig.write(memdst.dst());
#if defined(ENABLE_PQC)
        if (pqc_sub) {
            pqc_sub->pkt().write(memdst.dst());
            pqc_binding->sig.write(memdst.dst());
        }
#endif
        dst_write(&dst, memdst.memory(), memdst.writeb());
        return !dst.werr;
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return false;
    }
}

std::vector<uint8_t>
Key::write_vec() const
{
    MemoryDest dst;
    write(dst.dst());
    return dst.to_vector();
}

Signature *
Key::latest_selfsig(uint32_t uid, bool validated)
{
    uint32_t   latest = 0;
    Signature *res = nullptr;

    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        if (validated ? !sig.validity.valid() : sig.validity.rejected()) {
            continue;
        }
        bool skip = false;
        switch (uid) {
        case UserID::None:
            skip = (sig.uid != UserID::None) || !is_direct_self(sig);
            break;
        case UserID::Primary: {
            skip = !is_self_cert(sig) ||
                   !sig.sig.get_subpkt(pgp::pkt::sigsub::Type::PrimaryUserID) ||
                   !sig.sig.primary_uid() || (sig.uid == UserID::None);
            break;
        }
        case UserID::Any:
            skip = !is_self_cert(sig) || (sig.uid == UserID::None);
            break;
        default:
            skip = (sig.uid != uid) || !is_self_cert(sig);
            break;
        }
        if (skip) {
            continue;
        }

        uint32_t creation = sig.sig.creation();
        if (creation >= latest) {
            latest = creation;
            res = &sig;
        }
    }

    /* if there is later self-sig for the same uid without primary flag, then drop res */
    if ((uid == UserID::Primary) && res) {
        auto overres = latest_selfsig(res->uid, validated);
        if (overres && (overres->sig.creation() > res->sig.creation())) {
            res = nullptr;
        }
    }
    return res;
}

Signature *
Key::latest_binding(bool validated)
{
    uint32_t   latest = 0;
    Signature *res = nullptr;

    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        if (validated ? !sig.validity.valid() : sig.validity.rejected()) {
            continue;
        }
        if (!is_binding(sig) || !is_authorized(sig)) {
            continue;
        }

        uint32_t creation = sig.sig.creation();
        if (creation >= latest) {
            latest = creation;
            res = &sig;
        }
    }
    return res;
}

Signature *
Key::latest_uid_selfcert(uint32_t uid)
{
    uint32_t   latest = 0;
    Signature *res = nullptr;

    if (uid >= uids_.size()) {
        return NULL;
    }

    for (size_t idx = 0; idx < uids_[uid].sig_count(); idx++) {
        auto &sig = get_sig(uids_[uid].get_sig(idx));
        if (!sig.validity.valid() || (sig.uid != uid)) {
            continue;
        }
        if (!is_self_cert(sig)) {
            continue;
        }

        uint32_t creation = sig.sig.creation();
        if (creation >= latest) {
            latest = creation;
            res = &sig;
        }
    }
    return res;
}

static bool
is_issuer(const pgp::pkt::Signature &sig, const pgp::Fingerprint &fp)
{
    if (sig.unparsed()) {
        return false;
    }
    /* A present issuer fingerprint is authoritative. A bad version octet must not
     * fall through to the key id, which is weaker and, for a parsed v5/v6 fingerprint,
     * may be all zeros. */
    if (sig.has_keyfp()) {
        return sig.issuer_fp_version_matches() && (sig.keyfp() == fp);
    }
    if (!sig.has_keyid()) {
        return false;
    }
    return fp.keyid() == sig.keyid();
}

bool
Key::is_signer(const Signature &sig) const
{
    return is_issuer(sig.sig, fp());
}

bool
Key::is_authorized(const Signature &sig) const
{
    /* subkey binding and revocation must be issued by the primary key. Without known primary
     * key subkey is not valid anyway. */
    if (is_subkey()) {
        return !has_primary_fp() || is_issuer(sig.sig, primary_fp());
    }
    if (is_signer(sig)) {
        return true;
    }
    /* key revocation may be issued by the designated revoker as well */
    return (sig.sig.type() == PGP_SIG_REV_KEY) && sig.sig.has_keyfp() &&
           has_revoker(sig.sig.keyfp());
}

bool
Key::expired_with(const Signature &sig, uint64_t at) const
{
    /* key expiration: absence of subpkt or 0 means it never expires */
    uint64_t expiration = sig.sig.key_expiration();
    if (!expiration) {
        return false;
    }
    return expiration + creation() < at;
}

bool
Key::is_self_cert(const Signature &sig) const
{
    return is_primary() && sig.is_cert() && is_signer(sig);
}

bool
Key::is_direct_self(const Signature &sig) const
{
    return is_primary() && (sig.sig.type() == PGP_SIG_DIRECT) && is_signer(sig);
}

bool
Key::is_revocation(const Signature &sig) const
{
    return is_primary() ? (sig.sig.type() == PGP_SIG_REV_KEY) :
                          (sig.sig.type() == PGP_SIG_REV_SUBKEY);
}

bool
Key::is_uid_revocation(const Signature &sig) const
{
    return is_primary() && (sig.sig.type() == PGP_SIG_REV_CERT);
}

bool
Key::is_binding(const Signature &sig) const
{
    return is_subkey() && (sig.sig.type() == PGP_SIG_SUBKEY);
}

void
Key::validate_sig(const Key &key, Signature &sig, const SecurityContext &ctx) const noexcept
{
    sig.validity.reset();
    if (sig.sig.unparsed()) {
        sig.validity.add_error(RNP_ERROR_SIG_PARSE_ERROR);
        sig.validity.mark_validated();
        return;
    }

    SignatureInfo sinfo;
    sinfo.sig = &sig.sig;
    sinfo.signer_valid = true;
    sinfo.ignore_expiry = key.is_self_cert(sig) || key.is_binding(sig);
    sinfo.ignore_sig_expiry = sig.is_revocation();

    pgp_sig_type_t stype = sig.sig.type();
    try {
        switch (stype) {
        case PGP_SIG_BINARY:
        case PGP_SIG_TEXT:
        case PGP_SIG_STANDALONE:
        case PGP_SIG_PRIMARY:
            RNP_LOG("Invalid key signature type: %d", (int) stype);
            sinfo.validity.add_error(RNP_ERROR_SIG_WRONG_KEY_SIG);
            break;
        case PGP_SIG_REV_CERT:
        case PGP_CERT_POSITIVE:
        case PGP_CERT_CASUAL:
        case PGP_CERT_PERSONA:
        case PGP_CERT_GENERIC: {
            /* A certification is only to be validated against its issuer's key: check
             * that the invoking key is the signer via the issuer id/fingerprint. */
            if (!is_signer(sig)) {
                RNP_LOG("Invalid certification's signer.");
                sinfo.validity.add_error(RNP_ERROR_SIG_WRONG_SIGNER);
                break;
            }
            if (sig.uid >= key.uid_count()) {
                RNP_LOG("Userid not found");
                sinfo.validity.add_error(RNP_ERROR_SIG_UID_MISSING);
                break;
            }
            validate_cert(sinfo, key.pkt(), key.get_uid(sig.uid).pkt, ctx);
            break;
        }
        case PGP_SIG_SUBKEY:
            if (!is_signer(sig)) {
                RNP_LOG("Invalid subkey binding's signer.");
                sinfo.validity.add_error(RNP_ERROR_SIG_WRONG_BINDING);
                break;
            }
            validate_binding(sinfo, key, ctx);
            break;
        case PGP_SIG_DIRECT:
            if (!is_signer(sig)) {
                RNP_LOG("Invalid direct key signer.");
                sinfo.validity.add_error(RNP_ERROR_SIG_WRONG_DIRECT);
                break;
            }
            validate_direct(sinfo, ctx);
            break;
        case PGP_SIG_REV_KEY:
            if (!is_signer(sig)) {
                RNP_LOG("Invalid key revocation signer.");
                sinfo.validity.add_error(RNP_ERROR_SIG_WRONG_REV);
                break;
            }
            validate_key_rev(sinfo, key.pkt(), ctx);
            break;
        case PGP_SIG_REV_SUBKEY:
            if (!is_signer(sig)) {
                RNP_LOG("Invalid subkey revocation's signer.");
                sinfo.validity.add_error(RNP_ERROR_SIG_WRONG_REV);
                break;
            }
            validate_sub_rev(sinfo, key.pkt(), ctx);
            break;
        default:
            RNP_LOG("Unsupported key signature type: %d", (int) stype);
            sinfo.validity.add_error(RNP_ERROR_SIG_UNSUPPORTED);
            break;
        }
    } catch (const std::exception &e) {
        RNP_LOG("Key signature validation failed: %s", e.what());
        sinfo.validity.add_error(RNP_ERROR_SIG_ERROR);
    }

    sinfo.validity.mark_validated();
    sig.validity = std::move(sinfo.validity);
}

void
Key::validate_sig(SignatureInfo &          sinfo,
                  Hash &                   hash,
                  const SecurityContext &  ctx,
                  const pgp_literal_hdr_t *hdr) const noexcept
{
    /* Validate signature itself */
    auto res = signature_validate(
      *sinfo.sig, *pkt_.material, hash, ctx, hdr, static_cast<uint8_t>(pkt_.version));
    const bool revocation = (sinfo.sig->type() == PGP_SIG_REV_KEY) ||
                            (sinfo.sig->type() == PGP_SIG_REV_SUBKEY) ||
                            (sinfo.sig->type() == PGP_SIG_REV_CERT);
    if (is_hardware_backed() && !revocation) {
        std::vector<SecurityFinding> hw_findings;
        SecurityVerdict              hw_verdict =
          check_hardware_key_strength(ctx.profile, *this, ctx.time(), &hw_findings);
        for (const auto &finding : hw_findings) {
            res.add_finding(finding);
        }
        if (hw_verdict == SecurityVerdict::Deny) {
            RNP_LOG("signing key strength is disallowed by the security profile");
            res.add_error(RNP_ERROR_DEPRECATED_ALGORITHM);
        }
    }
    if (!sinfo.signer_valid && !valid_at(sinfo.sig->creation())) {
        RNP_LOG("invalid or untrusted key");
        res.add_error(RNP_ERROR_SIG_SIGNER_UNTRUSTED);
    }

    /* Check signature's expiration time */
    uint32_t now = ctx.time();
    uint32_t create = sinfo.sig->creation();
    uint32_t expiry = sinfo.sig->expiration();
    if (create > now) {
        /* signature created later then now */
        RNP_LOG("signature created %d seconds in future", (int) (create - now));
        if (!sinfo.ignore_sig_expiry) {
            res.add_error(RNP_ERROR_SIG_FROM_FUTURE);
        }
    }
    if (create && expiry && (create + expiry < now)) {
        /* signature expired */
        RNP_LOG("signature expired");
        if (!sinfo.ignore_sig_expiry) {
            res.add_error(RNP_ERROR_SIG_EXPIRED);
        }
    }

    /* check key creation time vs signature creation */
    if (creation() > create) {
        RNP_LOG("key is newer than signature");
        res.add_error(RNP_ERROR_SIG_OLDER_KEY);
    }

    /* check whether key was not expired when sig created */
    if (!sinfo.ignore_expiry && expiration() && (creation() + expiration() < create)) {
        RNP_LOG("signature made after key expiration");
        res.add_error(RNP_ERROR_SIG_EXPIRED_KEY);
    }

    /* Check signer's fingerprint. RNP_ERROR_SIG_FP_MISMATCH stays "bytes differ".
     * A v4/v6 version-octet mismatch is a malformed issuer fingerprint (RFC 9580
     * §5.2.3.35) and is reported as a general signature error, without a new code. */
    if (sinfo.sig->has_keyfp()) {
        if (!sinfo.sig->issuer_fp_version_matches()) {
            RNP_LOG("issuer fingerprint version does not match signature version");
            res.add_error(RNP_ERROR_SIG_ERROR);
        } else if (sinfo.sig->keyfp() != fp()) {
            RNP_LOG("issuer fingerprint doesn't match signer's one");
            res.add_error(RNP_ERROR_SIG_FP_MISMATCH);
        }
    }

    /* Check for unknown critical notations, unhashed ones may be added by anyone */
    for (auto &subpkt : sinfo.sig->subpkts) {
        if (!subpkt->hashed() || !subpkt->critical()) {
            continue;
        }
        const auto &spec = pgp::subpacket_spec(subpkt->raw_type());
        if ((spec.criticality != pgp::SubpacketCriticality::RejectCriticalNotation) ||
            (subpkt->type() != spec.type)) {
            continue;
        }
        auto &notation = dynamic_cast<pgp::pkt::sigsub::NotationData &>(*subpkt);
        RNP_LOG("unknown critical notation: %s", notation.name().c_str());
        res.add_error(RNP_ERROR_SIG_UNKNOWN_NOTATION);
    }

    for (auto &err : res.errors()) {
        sinfo.validity.add_error(err);
    }
    for (auto &finding : res.findings()) {
        sinfo.validity.add_finding(finding);
    }
    sinfo.validity.mark_validated();
}

void
Key::validate_cert(SignatureInfo &         sinfo,
                   const pgp_key_pkt_t &   key,
                   const pgp_userid_pkt_t &uid,
                   const SecurityContext & ctx) const
{
    auto hash = signature_hash_certification(*sinfo.sig, key, uid);
    validate_sig(sinfo, *hash, ctx);
}

void
Key::validate_binding(SignatureInfo &        sinfo,
                      const Key &            subkey,
                      const SecurityContext &ctx) const
{
    if (!is_primary() || !subkey.is_subkey()) {
        RNP_LOG("Invalid binding signature key type(s)");
        sinfo.validity.add_error(RNP_ERROR_SIG_ERROR);
        sinfo.validity.mark_validated();
        return;
    }
    /* RFC 9980 §7.2: Subkey binding signatures (Signature Type 0x18) over
     * PQ(/T) algorithms MUST NOT be made with MD5, SHA-1, or RIPEMD-160.
     * A receiving implementation MUST treat such a signature as invalid. */
#if defined(ENABLE_PQC)
    if (Key::is_pqc_alg(subkey.alg())) {
        auto halg = sinfo.sig->halg;
        if (halg == PGP_HASH_MD5 || halg == PGP_HASH_SHA1 || halg == PGP_HASH_RIPEMD) {
            RNP_LOG("Weak hash algorithm %d in PQ subkey binding signature (RFC 9980 §7.2)",
                    (int) halg);
            sinfo.validity.add_error(RNP_ERROR_SIG_WEAK_HASH);
        }
    }
#endif
    auto hash = signature_hash_binding(*sinfo.sig, pkt(), subkey.pkt());
    validate_sig(sinfo, *hash, ctx);
    /* Check whether subkey is capable of signing and return otherwise. Without key flags
     * the subkey gets the algorithm's capabilities, see refresh_data(). */
    pgp_key_flags_t realkf = (pgp_key_flags_t) sinfo.sig->key_flags();
    if (!sinfo.sig->has_subpkt(PGP_SIG_SUBPKT_KEY_FLAGS)) {
        realkf = pgp_pk_alg_capabilities(subkey.alg());
    }
    if (!sinfo.validity.valid() || !(realkf & PGP_KF_SIGN)) {
        return;
    }

    /* check primary key binding signature if any */
    auto sub = dynamic_cast<pgp::pkt::sigsub::EmbeddedSignature *>(
      sinfo.sig->get_subpkt(pgp::pkt::sigsub::Type::EmbeddedSignature, false));
    if (!sub) {
        RNP_LOG("error! no primary key binding signature");
        sinfo.validity.add_error(RNP_ERROR_SIG_NO_PRIMARY_BINDING);
        return;
    }
    if (!sub->signature()) {
        RNP_LOG("invalid embedded signature subpacket");
        sinfo.validity.add_error(RNP_ERROR_SIG_BINDING_PARSE);
        return;
    }
    if (sub->signature()->type() != PGP_SIG_PRIMARY) {
        RNP_LOG("invalid primary key binding signature");
        sinfo.validity.add_error(RNP_ERROR_SIG_WRONG_BIND_TYPE);
        return;
    }
    if (sub->signature()->version < PGP_V4) {
        RNP_LOG("invalid primary key binding signature version");
        sinfo.validity.add_error(RNP_ERROR_SIG_WRONG_BIND_TYPE);
        return;
    }
    /* Primary Key Binding signature is a statement by the subkey itself (RFC 9580,
     * Section 5.2.1.9). Do not validate a signature issued by another key against the
     * subkey's material. */
    if (!is_issuer(*sub->signature(), subkey.fp())) {
        RNP_LOG("invalid primary key binding signature's signer");
        sinfo.validity.add_error(RNP_ERROR_SIG_INVALID_BINDING);
        return;
    }

    hash = signature_hash_binding(*sub->signature(), pkt(), subkey.pkt());
    SignatureInfo bindinfo;
    bindinfo.sig = sub->signature();
    bindinfo.signer_valid = true;
    bindinfo.ignore_expiry = true;
    subkey.validate_sig(bindinfo, *hash, ctx);
    if (!bindinfo.validity.valid()) {
        sinfo.validity.add_error(RNP_ERROR_SIG_INVALID_BINDING);
        for (auto &err : bindinfo.validity.errors()) {
            sinfo.validity.add_error(err);
        }
    }
}

void
Key::validate_sub_rev(SignatureInfo &        sinfo,
                      const pgp_key_pkt_t &  subkey,
                      const SecurityContext &ctx) const
{
    auto hash = signature_hash_binding(*sinfo.sig, pkt(), subkey);
    validate_sig(sinfo, *hash, ctx);
}

void
Key::validate_direct(SignatureInfo &sinfo, const SecurityContext &ctx) const
{
    auto hash = signature_hash_direct(*sinfo.sig, pkt());
    validate_sig(sinfo, *hash, ctx);
}

void
Key::validate_key_rev(SignatureInfo &        sinfo,
                      const pgp_key_pkt_t &  key,
                      const SecurityContext &ctx) const
{
    auto hash = signature_hash_direct(*sinfo.sig, key);
    validate_sig(sinfo, *hash, ctx);
}

void
Key::validate_self_signatures(const SecurityContext &ctx)
{
    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        if (sig.validity.validated()) {
            continue;
        }
        if (sig.sig.unparsed()) {
            sig.validity.reset();
            sig.validity.add_error(RNP_ERROR_SIG_PARSE_ERROR);
            sig.validity.mark_validated();
            continue;
        }
        if (!is_signer(sig)) {
            continue;
        }

        if (is_direct_self(sig) || is_self_cert(sig) || is_uid_revocation(sig) ||
            is_revocation(sig)) {
            validate_sig(*this, sig, ctx);
        }
    }
}

void
Key::validate_self_signatures(Key &primary, const SecurityContext &ctx)
{
    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        if (sig.validity.validated()) {
            continue;
        }
        if (sig.sig.unparsed()) {
            sig.validity.reset();
            sig.validity.add_error(RNP_ERROR_SIG_PARSE_ERROR);
            sig.validity.mark_validated();
            continue;
        }

        if (is_binding(sig) || is_revocation(sig)) {
            primary.validate_sig(*this, sig, ctx);
        }
    }
}

bool
Key::validate_desig_revokes(KeyStore &keyring)
{
    if (!validated()) {
        /* Keys restored from the keyring cache carry unvalidated signatures, and the
         * designated revokers are collected from validated direct-key self-signatures.
         * Only direct-key self-signatures with a revocation key subpacket can contribute
         * a revoker, so avoid validating unrelated signatures here. */
        for (auto &sigid : sigs_) {
            auto &sig = get_sig(sigid);
            if (sig.validity.validated() || !is_direct_self(sig) || !sig.sig.has_revoker()) {
                continue;
            }
            validate_sig(*this, sig, keyring.secctx);
        }
    }
    refresh_revokers();
    if (proj_.revokers.empty()) {
        return false;
    }
    bool refresh = false;
    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        if (!is_revocation(sig) || is_signer(sig)) {
            continue;
        }
        /* Don't think we should deal with sigs without issuer's fingerprint */
        if (!sig.sig.has_keyfp() || !has_revoker(sig.sig.keyfp())) {
            continue;
        }
        /* If signature was validated and valid, do not re-validate it */
        if (sig.validity.valid()) {
            continue;
        }

        auto revoker = keyring.get_signer(sig.sig);
        if (!revoker) {
            continue;
        }

        revoker->validate_sig(*this, sig, keyring.secctx);
        if (sig.validity.valid()) {
            /* return true only if new valid revocation was added */
            refresh = true;
        }
    }

    return refresh;
}

void
Key::validate_primary(KeyStore &keyring)
{
    /* validate signatures if needed */
    validate_self_signatures(keyring.secctx);
    /* designated revokers may have changed */
    refresh_revokers();

    /* consider public key as valid on this level if it is not expired and has at least one
     * valid self-signature, and is not revoked */
    proj_.validity.reset();
    proj_.validity.validated = true;
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    /* draft-ietf-openpgp-persistent-symmetric-keys, section 6.1: a persistent
     * symmetric key has no self-signature, cannot expire and cannot be
     * revoked, so it is valid as long as its material is. */
    if (pkt_.alg == PGP_PKA_PERSISTENT_SYMMETRIC) {
        proj_.validity.valid = true;
        return;
    }
#endif
    bool has_cert = false;
    bool has_expired = false;
    /* check whether key is revoked */
    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        if (!sig.validity.valid()) {
            continue;
        }
        if (is_revocation(sig) && is_authorized(sig)) {
            return;
        }
    }
    /* if we have direct-key signature, then it has higher priority for expiration check */
    uint64_t now = keyring.secctx.time();
    auto     dirsig = latest_selfsig(UserID::None);
    if (dirsig) {
        has_expired = expired_with(*dirsig, now);
        has_cert = !has_expired;
    }
    /* if we have primary uid and it is more restrictive, then use it as well */
    Signature *prisig = nullptr;
    if (!has_expired && (prisig = latest_selfsig(UserID::Primary))) {
        has_expired = expired_with(*prisig, now);
        has_cert = !has_expired;
    }
    /* if we don't have direct-key sig and primary uid, use the latest self-cert */
    Signature *latest = nullptr;
    if (!dirsig && !prisig && (latest = latest_selfsig(UserID::Any))) {
        has_expired = expired_with(*latest, now);
        has_cert = !has_expired;
    }

    /* we have at least one non-expiring key self-signature */
    if (has_cert) {
        proj_.validity.valid = true;
        return;
    }
    /* we have valid self-signature which expires key */
    if (has_expired) {
        proj_.validity.expired = true;
        return;
    }

    /* let's check whether key has at least one valid subkey binding */
    for (size_t i = 0; i < subkey_count(); i++) {
        Key *sub = keyring.get_subkey(*this, i);
        if (!sub) {
            continue;
        }
        sub->validate_self_signatures(*this, keyring.secctx);
        auto sig = sub->latest_binding();
        if (!sig) {
            continue;
        }
        /* A revoked subkey must not make the stripped primary valid. */
        bool sub_revoked = false;
        for (size_t j = 0; j < sub->sig_count(); j++) {
            auto &ssig = sub->get_sig(j);
            if (ssig.validity.valid() && sub->is_revocation(ssig) &&
                sub->is_authorized(ssig)) {
                sub_revoked = true;
                break;
            }
        }
        if (sub_revoked) {
            continue;
        }
        /* Subkey expiration affects only the subkey itself, not the primary key: a
         * stripped key (no userids/certifications) must not become invalid just because
         * its subkeys expired (issue #1829). */
        proj_.validity.valid = true;
        return;
    }
}

void
Key::validate_subkey(Key *primary, const SecurityContext &ctx)
{
    /* consider subkey as valid on this level if it has valid primary key, its latest binding
     * signature is not expired, and it is not revoked. */
    proj_.validity.reset();
    proj_.validity.validated = true;
    if (!primary || (!primary->valid() && !primary->expired())) {
        return;
    }
    /* validate signatures if needed */
    validate_self_signatures(*primary, ctx);

    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        if (sig.validity.valid() && is_revocation(sig) && is_authorized(sig)) {
            return;
        }
    }
    /* expiration is taken from the latest binding, see refresh_data() */
    auto binding = latest_binding();
    if (!binding) {
        return;
    }
    if (expired_with(*binding, ctx.time())) {
        proj_.validity.expired = true;
        return;
    }
    proj_.validity.valid = primary->valid();
}

void
Key::validate(KeyStore &keyring)
{
    proj_.validity.reset();
    if (!is_subkey()) {
        validate_primary(keyring);
        return;
    }
    Key *primary = nullptr;
    if (has_primary_fp()) {
        primary = keyring.get_key(primary_fp());
    }
    validate_subkey(primary, keyring.secctx);
}

void
Key::revalidate(KeyStore &keyring)
{
    if (is_subkey()) {
        Key *primary = keyring.primary_key(*this);
        if (primary) {
            primary->revalidate(keyring);
        } else {
            validate_subkey(NULL, keyring.secctx);
        }
        return;
    }

    validate_desig_revokes(keyring);
    validate(keyring);
    if (!refresh_data(keyring.secctx)) {
        RNP_LOG("Failed to refresh key data");
    }
    /* validate/re-validate all subkeys as well */
    for (auto &fp : subkey_fps_) {
        Key *subkey = keyring.get_key(fp);
        if (subkey) {
            subkey->validate_subkey(this, keyring.secctx);
            if (!subkey->refresh_data(this, keyring.secctx)) {
                RNP_LOG("Failed to refresh subkey data");
            }
        }
    }
}

void
Key::mark_valid()
{
    proj_.validity.mark_valid();
    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        if (sig.sig.unparsed()) {
            sig.validity.reset();
            sig.validity.add_error(RNP_ERROR_SIG_PARSE_ERROR);
            sig.validity.mark_validated();
            continue;
        }
        sig.validity.reset(true);
    }
}

void
Key::sign_init(RNG &                rng,
               pgp::pkt::Signature &sig,
               pgp_hash_alg_t       hash,
               uint64_t             creation,
               pgp_version_t        version) const
{
    sig.version = version;
    sig.halg = pkt_.material->adjust_hash(hash);
    sig.palg = alg();
    sig.set_keyfp(fp());
    sig.set_creation(creation);
    if (version == PGP_V4) {
        // for v6 issuing keys, this MUST NOT be included
        sig.set_keyid(keyid());
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    if (version == PGP_V6 && sig.salt.empty()) {
        /* salt is either set (OPS, etc) or empty (key sigs) and needs to be set here */
        size_t salt_size;
        if (!pgp::pkt::Signature::v6_salt_size(sig.halg, &salt_size)) {
            // should not happen
            throw rnp_exception(RNP_ERROR_BAD_STATE);
        }
        sig.salt.resize(salt_size);
        rng.get(sig.salt.data(), salt_size);
    }
#endif
}

static void
check_key_sign_policy(const Key &signer, pgp_hash_alg_t halg, const SecurityContext &ctx)
{
    if (check_hash_subject(
          ctx.profile, halg, SecurityAction::SignKey, SecurityUsage::SignatureKey, ctx.time())
          .verdict != SecurityVerdict::Allow) {
        RNP_LOG("Refusing key signature with weak hash algorithm %d", (int) halg);
        throw rnp_exception(RNP_ERROR_SIG_WEAK_HASH);
    }
    if (check_key_use_policy(ctx.profile, signer, SecurityAction::SignKey, ctx.time()) !=
        SecurityVerdict::Allow) {
        RNP_LOG("Refusing key signature with deprecated/disallowed algorithm %d",
                (int) signer.alg());
        throw rnp_exception(RNP_ERROR_DEPRECATED_ALGORITHM);
    }
}

static void
calculate_key_signature(Key &                          signer,
                        pgp::pkt::Signature &          sig,
                        rnp::Hash &                    hash,
                        SecurityContext &              ctx,
                        const pgp_password_provider_t *provider)
{
    if (signer.is_on_token() && provider) {
        rnp::smartcard::SignerContext token_ctx{&signer, provider};
        rnp_external_signer_t         token_signer;
        token_signer.cb = rnp::smartcard::signer_cb;
        token_signer.app_ctx = &token_ctx;
        signature_calculate_external(
          sig, signer.fp(), *signer.material(), token_signer, hash, ctx);
        return;
    }
    if (signer.has_pkcs11() && provider) {
        rnp::pkcs11::SignerContext pkcs11_ctx{&signer, provider};
        rnp_external_signer_t      pkcs11_signer;
        pkcs11_signer.cb = rnp::pkcs11::signer_cb;
        pkcs11_signer.app_ctx = &pkcs11_ctx;
        signature_calculate_external(
          sig, signer.fp(), *signer.material(), pkcs11_signer, hash, ctx);
        return;
    }
#if defined(ENABLE_TPM)
    if (signer.has_tpm()) {
        if (!provider) {
            RNP_LOG("TPM signing requires a password provider for the auth value");
            throw rnp_exception(RNP_ERROR_BAD_PASSWORD);
        }
        rnp::tpm::SignerContext tpm_ctx{&signer, provider};
        rnp_external_signer_t   tpm_signer;
        tpm_signer.cb = rnp::tpm::signer_cb;
        tpm_signer.app_ctx = &tpm_ctx;
        signature_calculate_external(
          sig, signer.fp(), *signer.material(), tpm_signer, hash, ctx);
        return;
    }
#endif
    signature_calculate(sig, *signer.material(), hash, ctx);
}

void
Key::sign_cert(const pgp_key_pkt_t &          key,
               const pgp_userid_pkt_t &       uid,
               pgp::pkt::Signature &          sig,
               SecurityContext &              ctx,
               const pgp_password_provider_t *provider)
{
    check_key_sign_policy(*this, sig.halg, ctx);
    sig.fill_hashed_data();
    auto hash = signature_hash_certification(sig, key, uid);
    calculate_key_signature(*this, sig, *hash, ctx, provider);
}

void
Key::sign_direct(const pgp_key_pkt_t &          key,
                 pgp::pkt::Signature &          sig,
                 SecurityContext &              ctx,
                 const pgp_password_provider_t *provider)
{
    check_key_sign_policy(*this, sig.halg, ctx);
    sig.fill_hashed_data();
    auto hash = signature_hash_direct(sig, key);
    calculate_key_signature(*this, sig, *hash, ctx, provider);
}

void
Key::sign_binding(const pgp_key_pkt_t &          key,
                  pgp::pkt::Signature &          sig,
                  SecurityContext &              ctx,
                  const pgp_password_provider_t *provider)
{
    check_key_sign_policy(*this, sig.halg, ctx);
    sig.fill_hashed_data();
    auto hash = is_primary() ? signature_hash_binding(sig, pkt(), key) :
                               signature_hash_binding(sig, key, pkt());
    calculate_key_signature(*this, sig, *hash, ctx, provider);
}

void
Key::gen_revocation(const Revocation &             rev,
                    pgp_hash_alg_t                 hash,
                    const pgp_key_pkt_t &          key,
                    pgp::pkt::Signature &          sig,
                    SecurityContext &              ctx,
                    const pgp_password_provider_t *provider)
{
    sign_init(ctx.rng, sig, hash, ctx.time(), key.version);
    sig.set_type(is_primary_key_pkt(key.tag) ? PGP_SIG_REV_KEY : PGP_SIG_REV_SUBKEY);
    sig.set_revocation_reason(rev.code, rev.reason);

    if (is_primary_key_pkt(key.tag)) {
        sign_direct(key, sig, ctx, provider);
    } else {
        sign_binding(key, sig, ctx, provider);
    }
}

void
Key::sign_subkey_binding(Key &                          sub,
                         pgp::pkt::Signature &          sig,
                         SecurityContext &              ctx,
                         bool                           subsign,
                         const pgp_password_provider_t *provider)
{
    if (!is_primary()) {
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    sign_binding(sub.pkt(), sig, ctx, provider);
    /* add primary key binding subpacket if requested */
    if (subsign) {
        pgp::pkt::Signature embsig;
        sub.sign_init(ctx.rng, embsig, sig.halg, ctx.time(), sub.version());
        embsig.set_type(PGP_SIG_PRIMARY);
        sub.sign_binding(pkt(), embsig, ctx, provider);
        sig.set_embedded_sig(embsig);
    }
}

#if defined(ENABLE_CRYPTO_REFRESH)
void
Key::add_direct_sig(CertParams &                   cert,
                    pgp_hash_alg_t                 hash,
                    SecurityContext &              ctx,
                    Key *                          pubkey,
                    const pgp_password_provider_t *provider)
{
    // We only support modifying v4 and newer keys
    if (pkt().version < PGP_V4) {
        RNP_LOG("adding a direct-key sig to V2/V3 key is not supported");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }

    pgp::pkt::Signature sig;
    sign_init(ctx.rng, sig, hash, ctx.time(), pkt().version);
    sig.set_type(PGP_SIG_DIRECT);
    cert.populate(sig);
    sign_direct(pkt_, sig, ctx, provider);

    add_sig(sig, UserID::None);
    refresh_data(ctx);
    if (!pubkey) {
        return;
    }
    pubkey->add_sig(sig, UserID::None);
    pubkey->refresh_data(ctx);
}
#endif

void
Key::add_uid_pkt_cert(pgp_userid_pkt_t &             uid,
                      CertParams &                   cert,
                      pgp_hash_alg_t                 hash,
                      SecurityContext &              ctx,
                      Key *                          pubkey,
                      const pgp_password_provider_t *provider)
{
    pgp::pkt::Signature sig;
    sign_init(ctx.rng, sig, hash, ctx.time(), pkt().version);
    sig.set_type(PGP_CERT_POSITIVE);
    cert.populate(sig);
    try {
        sign_cert(pkt_, uid, sig, ctx, provider);
    } catch (const std::exception &e) {
        RNP_LOG("Failed to certify: %s", e.what());
        throw;
    }
    /* add uid/attr and signature to the key and pubkey, if non-NULL.
     * pubkey may be the same key as this (e.g. secret-only keyring), in
     * which case the uid/attr and signature were already added above. */
    uids_.emplace_back(uid);
    add_sig(sig, uid_count() - 1);
    refresh_data(ctx);
    if (!pubkey || pubkey == this) {
        return;
    }
    pubkey->uids_.emplace_back(uid);
    pubkey->add_sig(sig, pubkey->uid_count() - 1);
    pubkey->refresh_data(ctx);
}

void
Key::add_uid_cert(CertParams &                   cert,
                  pgp_hash_alg_t                 hash,
                  SecurityContext &              ctx,
                  Key *                          pubkey,
                  const pgp_password_provider_t *provider)
{
    if (cert.userid.empty()) {
        /* todo: why not to allow empty uid? */
        RNP_LOG("wrong parameters");
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    // userids are only valid for primary keys, not subkeys
    if (!is_primary()) {
        RNP_LOG("cannot add a userid to a subkey");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }
    // see if the key already has this userid
    if (has_uid(cert.userid)) {
        RNP_LOG("key already has this userid");
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    // this isn't really valid for this format
    if (format == KeyFormat::G10) {
        RNP_LOG("Unsupported key store type");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }
    // We only support modifying v4 and newer keys
    if (pkt().version < PGP_V4) {
        RNP_LOG("adding a userid to V2/V3 key is not supported");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }
    /* TODO: if key has at least one uid then has_primary_uid() will be always true! */
    if (has_primary_uid() && cert.primary) {
        RNP_LOG("changing the primary userid is not supported");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }

    /* Fill the transferable userid */
    pgp_userid_pkt_t uid;
    cert.populate(uid);
    add_uid_pkt_cert(uid, cert, hash, ctx, pubkey, provider);
}

void
Key::add_photo_cert(const std::vector<uint8_t> &   photo,
                    CertParams &                   cert,
                    pgp_hash_alg_t                 hash,
                    SecurityContext &              ctx,
                    Key *                          pubkey,
                    const pgp_password_provider_t *provider)
{
    if (photo.empty()) {
        RNP_LOG("wrong parameters");
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    // user attributes are only valid for primary keys, not subkeys
    if (!is_primary()) {
        RNP_LOG("cannot add a photo to a subkey");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }
    // this isn't really valid for this format
    if (format == KeyFormat::G10) {
        RNP_LOG("Unsupported key store type");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }
    // We only support modifying v4 and newer keys
    if (pkt().version < PGP_V4) {
        RNP_LOG("adding a photo to V2/V3 key is not supported");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }
    if (has_primary_uid() && cert.primary) {
        RNP_LOG("changing the primary userid is not supported");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }

    pgp_userid_pkt_t uid;
    uid.tag = PGP_PKT_USER_ATTR;
    if (!build_photo_attribute(photo, uid.uid)) {
        RNP_LOG("failed to build photo attribute");
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    if (uid_idx(uid) != UserID::None) {
        RNP_LOG("key already has this photo");
        throw rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    add_uid_pkt_cert(uid, cert, hash, ctx, pubkey, provider);
}

void
Key::add_sub_binding(Key &                          subsec,
                     Key &                          subpub,
                     const BindingParams &          binding,
                     pgp_hash_alg_t                 hash,
                     SecurityContext &              ctx,
                     const pgp_password_provider_t *provider)
{
    if (!is_primary()) {
        RNP_LOG("must be called on primary key");
        throw rnp_exception(RNP_ERROR_BAD_STATE);
    }

    /* populate signature */
    pgp::pkt::Signature sig;
    sign_init(ctx.rng, sig, hash, ctx.time(), version());
    sig.set_type(PGP_SIG_SUBKEY);
    if (binding.key_expiration) {
        sig.set_key_expiration(binding.key_expiration);
    }
    if (binding.flags) {
        sig.set_key_flags(binding.flags);
    }
    /* calculate binding */
    pgp_key_flags_t realkf = (pgp_key_flags_t) binding.flags;
    if (!realkf) {
        realkf = pgp_pk_alg_capabilities(subsec.alg());
    }
    sign_subkey_binding(subsec, sig, ctx, realkf & PGP_KF_SIGN, provider);
    /* add to the secret and public key */
    subsec.add_sig(sig);
    subpub.add_sig(sig);
}

void
Key::update_revocation(Signature &sig)
{
    /* use the revocation which limits key validity most: compromised one, or the earliest */
    if (proj_.revoked) {
        if (proj_.revocation.code == PGP_REVOCATION_COMPROMISED) {
            return;
        }
        if ((sig.sig.revocation_code() != PGP_REVOCATION_COMPROMISED) &&
            (get_sig(proj_.revocation.sigid).sig.creation() <= sig.sig.creation())) {
            return;
        }
    }
    proj_.revoked = true;
    proj_.revocation = Revocation(sig);
}

void
Key::refresh_revokers()
{
    proj_.revokers.clear();
    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        /* pick designated revokers only from direct-key signatures */
        if (!sig.validity.valid() || !is_direct_self(sig)) {
            continue;
        }
        if (!sig.sig.has_revoker()) {
            continue;
        }
        add_revoker(sig.sig.revoker());
    }
}

/* Returns true if the userid is re-certified after the revocation signature, i.e. it has a
 * valid, non-expired self-certification with the later creation time. Such a userid is not
 * considered as revoked anymore, matching the GnuPG's behaviour, see issue #1499. */
bool
Key::is_uid_recertified(const Signature &rev, const SecurityContext &ctx) const
{
    /* Revocation because of the key material compromise may not be overridden by the later
     * self-certification, unlike GnuPG does: as the secret key could be in hands of an
     * attacker, this would allow to 'unrevoke' the userid. */
    if (rev.sig.revocation_code() == PGP_REVOCATION_COMPROMISED) {
        return false;
    }
    if (rev.uid >= uid_count()) {
        return false;
    }
    auto &uid = get_uid(rev.uid);
    for (size_t idx = 0; idx < uid.sig_count(); idx++) {
        auto &sig = get_sig(uid.get_sig(idx));
        /* conditions are the same as for the userid validity, see refresh_data() */
        if (!sig.validity.valid() || !is_self_cert(sig) || sig.expired(ctx.time())) {
            continue;
        }
        if (sig.sig.creation() > rev.sig.creation()) {
            return true;
        }
    }
    return false;
}

void
Key::refresh_revocations(const SecurityContext &ctx)
{
    clear_revokes();
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    /* draft-ietf-openpgp-persistent-symmetric-keys, section 6.1: a persistent
     * symmetric key cannot be revoked, so revocation signatures over it are
     * ignored. */
    if (pkt_.alg == PGP_PKA_PERSISTENT_SYMMETRIC) {
        return;
    }
#endif
    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        if (!sig.validity.valid() || !is_authorized(sig)) {
            continue;
        }
        if (is_revocation(sig)) {
            update_revocation(sig);
            continue;
        }
        if (is_uid_revocation(sig)) {
            if (sig.uid >= uid_count()) {
                RNP_LOG("Invalid uid index");
                continue;
            }
            auto &uid = get_uid(sig.uid);
            if (uid.revoked) {
                continue;
            }
            /* userid, which was re-certified after the revocation, is not considered as
             * revoked, see issue #1499 */
            if (is_uid_recertified(sig, ctx)) {
                continue;
            }
            uid.set_revocation(Revocation(sig));
        }
    }
}

bool
Key::refresh_data(const SecurityContext &ctx)
{
    if (!is_primary()) {
        RNP_LOG("key must be primary");
        return false;
    }
    /* validate self-signatures if not done yet */
    validate_self_signatures(ctx);
    /* key expiration */
    proj_.expiration = 0;
    /* if we have direct-key signature, then it has higher priority */
    auto dirsig = latest_selfsig(UserID::None);
    if (dirsig) {
        proj_.expiration = dirsig->sig.key_expiration();
    }
    /* if we have primary uid and it is more restrictive, then use it as well */
    auto prisig = latest_selfsig(UserID::Primary);
    if (prisig && prisig->sig.key_expiration() &&
        (!proj_.expiration || (prisig->sig.key_expiration() < proj_.expiration))) {
        proj_.expiration = prisig->sig.key_expiration();
    }
    /* if we don't have direct-key sig and primary uid, use the latest self-cert */
    auto latest = latest_selfsig(UserID::Any);
    if (!dirsig && !prisig && latest) {
        proj_.expiration = latest->sig.key_expiration();
    }
    /* key flags: check in direct-key sig first, then primary uid, and then latest */
    if (dirsig && dirsig->sig.has_subpkt(PGP_SIG_SUBPKT_KEY_FLAGS)) {
        proj_.flags = dirsig->sig.key_flags();
    } else if (prisig && prisig->sig.has_subpkt(PGP_SIG_SUBPKT_KEY_FLAGS)) {
        proj_.flags = prisig->sig.key_flags();
    } else if (latest && latest->sig.has_subpkt(PGP_SIG_SUBPKT_KEY_FLAGS)) {
        proj_.flags = latest->sig.key_flags();
    } else {
        proj_.flags = pgp_pk_alg_capabilities(alg());
    }
    /* designated revokers */
    refresh_revokers();
    /* revocation(s) */
    refresh_revocations(ctx);
    /* valid till */
    proj_.valid_till = valid_till_common(expired());
    /* userid validities */
    for (auto &uid : uids_) {
        uid.set_valid(false);
    }
    for (auto &sigid : sigs_) {
        auto &sig = get_sig(sigid);
        /* consider userid as valid if it has at least one non-expired self-sig */
        if (!sig.validity.valid() || !sig.is_cert() || !is_signer(sig) ||
            sig.expired(ctx.time())) {
            continue;
        }
        if (sig.uid >= uid_count()) {
            continue;
        }
        get_uid(sig.uid).set_valid(true);
    }
    /* check whether uid is revoked */
    for (auto &uid : uids_) {
        if (uid.revoked) {
            uid.set_valid(false);
        }
    }
    /* primary userid: use latest one which is not overridden by later non-primary selfsig */
    proj_.uid0_set = false;
    if (prisig && get_uid(prisig->uid).valid) {
        proj_.uid0 = prisig->uid;
        proj_.uid0_set = true;
    }
    return true;
}

bool
Key::refresh_data(Key *primary, const SecurityContext &ctx)
{
    /* validate self-signatures if not done yet */
    if (primary) {
        validate_self_signatures(*primary, ctx);
    }
    auto sig = latest_binding(primary);
    /* subkey expiration */
    proj_.expiration = sig ? sig->sig.key_expiration() : 0;
    /* subkey flags */
    if (sig && sig->sig.has_subpkt(PGP_SIG_SUBPKT_KEY_FLAGS)) {
        proj_.flags = sig->sig.key_flags();
    } else {
        proj_.flags = pgp_pk_alg_capabilities(alg());
    }
    /* revocation */
    clear_revokes();
    for (auto &sigid : sigs_) {
        auto &rev = get_sig(sigid);
        if (!rev.validity.valid() || !is_revocation(rev) || !is_authorized(rev)) {
            continue;
        }
        try {
            update_revocation(rev);
        } catch (const std::exception &e) {
            RNP_LOG("%s", e.what());
            return false;
        }
    }
    /* valid till */
    if (primary) {
        proj_.valid_till =
          std::min(primary->valid_till(), valid_till_common(expired() || primary->expired()));
    } else {
        proj_.valid_till = valid_till_common(expired());
    }
    return true;
}

void
Key::merge_validity(const pgp_validity_t &src)
{
    proj_.validity.valid = proj_.validity.valid && src.valid;
    /* We may safely leave validated status only if both merged keys are valid && validated.
     * Otherwise we'll need to revalidate. For instance, one validated but invalid key may add
     * revocation signature, or valid key may add certification to the invalid one. */
    proj_.validity.validated =
      proj_.validity.valid && proj_.validity.validated && src.validated;
    /* if expired is true at least in one case then valid and validated are false */
    proj_.validity.expired = false;
}

bool
Key::merge(const Key &src)
{
    assert(!is_subkey());
    assert(!src.is_subkey());

    /* if src is secret key then merged key will become secret as well. Offline secret key
     * stub, i.e. the one with the key material cut out or stored on the smartcard, is
     * replaced by the key with the actual material, see issue #1990. Only a key of the
     * same storage format is taken: the raw packet is written back verbatim, so a packet
     * of a key imported from a GPG file must not end up in a key of the GnuPG (G10)
     * format home directory. */
    if ((src.format == format) && src.is_secret() &&
        (!is_secret() || (!has_secret() && src.has_secret()))) {
        pkt_ = src.pkt_;
        rawpkt_ = src.rawpkt_;
        refresh_packet_projections();
        /* no subkey processing here - they are separated from the main key */
    }

    /* merge direct-key signatures */
    for (auto &sigid : src.keysigs_) {
        if (has_sig(sigid)) {
            continue;
        }
        add_sig(src.get_sig(sigid).sig);
    }

    /* merge preserved raw packets */
    for (const auto &rp : src.raw_extra_) {
        bool found = false;
        for (const auto &cur : raw_extra_) {
            if ((cur.tag() == rp.tag()) && (cur.data() == rp.data())) {
                found = true;
                break;
            }
        }
        if (!found) {
            raw_extra_.push_back(rp);
        }
    }

    /* merge user ids and their signatures */
    for (auto &srcuid : src.uids_) {
        /* check whether we have this uid and add if needed */
        auto uididx = uid_idx(srcuid.pkt);
        if (uididx == UserID::None) {
            uididx = uid_count();
            uids_.emplace_back(srcuid.pkt);
        }
        /* add uid signatures */
        for (size_t idx = 0; idx < srcuid.sig_count(); idx++) {
            auto &sigid = srcuid.get_sig(idx);
            if (has_sig(sigid)) {
                continue;
            }
            add_sig(src.get_sig(sigid).sig, uididx);
        }
    }

    /* Update subkey fingerprints */
    for (auto &fp : src.subkey_fps()) {
        add_subkey_fp(fp);
    }

    /* check whether key was unlocked and assign secret key data */
    if (src.is_secret() && !src.is_locked() && (!is_secret() || is_locked())) {
        pkt_.material = src.pkt_.material->clone();
        refresh_packet_projections();
    }
    /* copy validity status */
    merge_validity(src.proj_.validity);
    return true;
}

bool
Key::merge(const Key &src, Key *primary)
{
    assert(is_subkey());
    assert(src.is_subkey());

    /* if src is secret key then merged key will become secret as well. Offline secret key
     * stub, i.e. the one with the key material cut out or stored on the smartcard, is
     * replaced by the key with the actual material, see issue #1990. Only a key of the
     * same storage format is taken, as the raw packet is written back in the key's own
     * format. */
    if ((src.format == format) && src.is_secret() &&
        (!is_secret() || (!has_secret() && src.has_secret()))) {
        pkt_ = src.pkt_;
        rawpkt_ = src.rawpkt_;
        refresh_packet_projections();
    }

    /* add subkey binding signatures */
    for (auto &sigid : src.keysigs_) {
        if (has_sig(sigid)) {
            continue;
        }
        add_sig(src.get_sig(sigid).sig);
    }

    /* merge preserved raw packets */
    for (const auto &rp : src.raw_extra_) {
        bool found = false;
        for (const auto &cur : raw_extra_) {
            if ((cur.tag() == rp.tag()) && (cur.data() == rp.data())) {
                found = true;
                break;
            }
        }
        if (!found) {
            raw_extra_.push_back(rp);
        }
    }

    /* check whether key was unlocked and assign secret key data */
    if (src.is_secret() && !src.is_locked() && (!is_secret() || is_locked())) {
        pkt_.material = src.pkt_.material->clone();
        refresh_packet_projections();
    }
    /* copy validity status */
    merge_validity(src.proj_.validity);
    /* link subkey fps */
    if (primary) {
        primary->link_subkey_fp(*this);
    }
    return true;
}
} // namespace rnp

pgp_key_flags_t
pgp_pk_alg_capabilities(pgp_pubkey_alg_t alg)
{
    const rnp::registry::AlgInfo *info =
      rnp::registry::find_pk_by_id(static_cast<unsigned>(alg));
    if (!info) {
        RNP_LOG("unknown pk alg: %d\n", alg);
        return PGP_KF_NONE;
    }
    return static_cast<pgp_key_flags_t>(
      rnp::registry::pk_key_flags_by_id(static_cast<unsigned>(alg)));
}
