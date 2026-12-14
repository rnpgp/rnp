/*
 * Copyright (c) 2019-2020, [Ribose Inc](https://www.ribose.com).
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

#include <string.h>
#include <assert.h>
#include <algorithm>
#include <tuple>
#include <vector>
#include "defaults.h"
#include "utils.h"
#include "stream-ctx.h"
#include "crypto/symmetric.h"

rnp_result_t
rnp_ctx_t::add_encryption_password(const std::string &password,
                                   pgp_hash_alg_t     halg,
                                   pgp_symm_alg_t     ealg,
                                   size_t             iterations)
{
    rnp_symmetric_pass_info_t info = {};

    info.s2k.usage = PGP_S2KU_ENCRYPTED_AND_HASHED;
    info.s2k.specifier = PGP_S2KS_ITERATED_AND_SALTED;
    info.s2k.hash_alg = halg;
    sec_ctx.rng.get(info.s2k.salt, info.s2k.salt_size(info.s2k.specifier));
    if (!iterations) {
        iterations = sec_ctx.s2k_iterations(halg);
    }
    if (!iterations) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    info.s2k.iterations = pgp_s2k_encode_iterations(iterations);
    info.s2k_cipher = ealg;
    /* Note: we're relying on the fact that a longer-than-needed key length
     * here does not change the entire derived key (it just generates unused
     * extra bytes at the end). We derive a key of our maximum supported length,
     * which is a bit wasteful.
     *
     * This is done because we do not yet know what cipher this key will actually
     * end up being used with until later.
     *
     * An alternative would be to keep a list of actual passwords and s2k params,
     * and save the key derivation for later.
     */
    if (!pgp_s2k_derive_key(&info.s2k, password.c_str(), info.key.data(), info.key.size())) {
        return RNP_ERROR_GENERIC;
    }
    passwords.push_back(std::move(info));
    return RNP_SUCCESS;
}

/* TODO: refactor. Checking for subpackets should be done in a central place */
#if defined(ENABLE_CRYPTO_REFRESH)
#define PGP_UID_PRIMARY ((uint32_t) -2)
#define PGP_UID_ANY ((uint32_t) -3)

bool
rnp_ctx_t::pkeskv6_capable(rnp::KeyProvider *key_provider)
{
    /* either the features flag is set, or the key version is >= v6 */
    for (auto *key : recipients) {
        if (key->version() >= PGP_V6) {
            continue;
        }

        rnp::Key *primary = NULL;
        if (key->is_primary()) {
            primary = key;
        } else {
            if (key->has_primary_fp()) {
                rnp::KeyFingerprintSearch fpsrch(key->primary_fp());
                primary = key_provider->request_key(fpsrch);
            }
        }

        if (!primary) {
            // can't find primary
            return false;
        }

        /* get latest self sig */
        /* if we have direct-key signature, then it has higher priority */
        rnp::Signature *dirsig = primary->latest_selfsig(rnp::UserID::None);
        if (dirsig) {
            return dirsig->sig.key_has_features(PGP_KEY_FEATURE_SEIPDV2);
        }
        /* if we have primary uid and it is more restrictive, then use it as well */
        rnp::Signature *prisig = primary->latest_selfsig(PGP_UID_PRIMARY);
        if (prisig) {
            return prisig->sig.key_has_features(PGP_KEY_FEATURE_SEIPDV2);
        }
        /* if we don't have direct-key sig and primary uid, use the latest self-cert */
        rnp::Signature *latest = primary->latest_selfsig(PGP_UID_ANY);
        if (latest) {
            return latest->sig.key_has_features(PGP_KEY_FEATURE_SEIPDV2);
        }
        /* no applicable sig found */
        return false;
    }
    return true;
}
#endif

/* Strength ranking of a candidate symmetric algorithm, in descending order of
 * preference: a cipher which is not deprecated always wins, then the one with the
 * longer key, then the lower algorithm id. IDEA, TripleDES, CAST5 and Blowfish are
 * deprecated by RFC 9580, 9.3 and all encrypt 64-bit blocks, and TripleDES provides
 * about 112 bits of security despite its 24-octet key, so key length on its own does
 * not order them against AES. */
static std::tuple<bool, size_t, int>
symm_alg_rank(pgp_symm_alg_t alg)
{
    bool deprecated = (alg == PGP_SA_IDEA) || (alg == PGP_SA_TRIPLEDES) ||
                      (alg == PGP_SA_CAST5) || (alg == PGP_SA_BLOWFISH);
    return std::make_tuple(!deprecated, pgp_key_size(alg), PGP_SA_UNKNOWN - (int) alg);
}

static void
key_preferred_symm_algs(rnp::Key *                   key,
                        rnp::KeyProvider *           key_provider,
                        std::vector<pgp_symm_alg_t> &algs)
{
    /* preferences are stored in the primary key's self-signatures, so resolve
     * the primary key for the recipient's (sub)key */
    rnp::Key *primary = NULL;
    if (key->is_primary()) {
        primary = key;
    } else if (key->has_primary_fp()) {
        rnp::KeyFingerprintSearch fpsrch(key->primary_fp());
        primary = key_provider->request_key(fpsrch);
    }
    if (!primary) {
        return;
    }

    /* use the same self-signature lookup order as pkeskv6_capable() */
    rnp::Signature *sig = primary->latest_selfsig(rnp::UserID::None);
    if (!sig) {
        sig = primary->latest_selfsig(rnp::UserID::Primary);
    }
    if (!sig) {
        sig = primary->latest_selfsig(rnp::UserID::Any);
    }
    if (!sig) {
        return;
    }

#if defined(ENABLE_CRYPTO_REFRESH)
    /* v6 Preferred AEAD Ciphersuites subpacket (RFC 9580, 5.2.3.26): pairs of
     * (symmetric, AEAD) algorithm octets. It does not exist without the crypto
     * refresh, where the subpacket below is the only source of preferences. */
    auto aead_prefs = sig->sig.preferred_aead_algs();
    for (size_t i = 0; (i + 1) < aead_prefs.size(); i += 2) {
        pgp_symm_alg_t alg = static_cast<pgp_symm_alg_t>(aead_prefs[i]);
        if (std::find(algs.begin(), algs.end(), alg) == algs.end()) {
            algs.push_back(alg);
        }
    }
    if (!aead_prefs.empty()) {
        return;
    }
#endif
    /* fall back to the pre-v6 Preferred Symmetric Algorithms subpacket */
    for (auto val : sig->sig.preferred_symm_algs()) {
        pgp_symm_alg_t alg = static_cast<pgp_symm_alg_t>(val);
        if (std::find(algs.begin(), algs.end(), alg) == algs.end()) {
            algs.push_back(alg);
        }
    }
}

void
rnp_ctx_t::derive_ealg()
{
    if (recipients.empty()) {
        /* password-based encryption: keep the default */
        return;
    }

    /* intersect the preferences of all recipients which provide them */
    std::vector<pgp_symm_alg_t> common;
    for (auto *key : recipients) {
        std::vector<pgp_symm_alg_t> prefs;
        key_preferred_symm_algs(key, &key_provider, prefs);
        if (prefs.empty()) {
            /* recipient without advertised preferences doesn't constrain the choice */
            continue;
        }
        if (common.empty()) {
            common = std::move(prefs);
            continue;
        }
        common.erase(std::remove_if(common.begin(),
                                    common.end(),
                                    [&prefs](pgp_symm_alg_t alg) {
                                        return std::find(prefs.begin(), prefs.end(), alg) ==
                                               prefs.end();
                                    }),
                     common.end());
        if (common.empty()) {
            break;
        }
    }
    if (common.empty()) {
        return;
    }

    /* pick the strongest candidate which is supported and not below the current
     * security floor */
    pgp_symm_alg_t best = PGP_SA_UNKNOWN;
    for (auto alg : common) {
        if (!pgp_is_sa_supported(alg, true)) {
            continue;
        }
        if (sec_ctx.profile.has_rule(rnp::FeatureType::Cipher, alg, sec_ctx.time())) {
            if (sec_ctx.profile.get_rule(rnp::FeatureType::Cipher, alg, sec_ctx.time())
                  .level != rnp::SecurityLevel::Default) {
                continue;
            }
        }
        if (!pgp_key_size(alg)) {
            continue;
        }
        if ((best == PGP_SA_UNKNOWN) || (symm_alg_rank(alg) > symm_alg_rank(best))) {
            best = alg;
        }
    }
    if (best != PGP_SA_UNKNOWN) {
        ealg = best;
    }
}

#if defined(ENABLE_PQC)
bool
rnp_ctx_t::recipients_signal_pqc() const
{
    if (recipients.empty()) {
        return false;
    }
    for (auto *key : recipients) {
        /* a key signals support of post-quantum algorithms only by actually having
         * PQC key material: a merely version 6 key indicates support of RFC 9580,
         * but not of RFC 9980 (PQC), so the version does not matter here */
        if (!key->is_pqc()) {
            return false;
        }
    }
    return true;
}
#endif
