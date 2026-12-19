/*
 * Copyright (c) 2021 [Ribose Inc](https://www.ribose.com).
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

#include "sec_profile.hpp"
#include "types.h"
#include "defaults.h"
#include <ctime>
#include <algorithm>

namespace rnp {
static int
canonical_feature(FeatureType type, int feature) noexcept
{
    if (type != FeatureType::PublicKey) {
        return feature;
    }
    switch (feature) {
    case PGP_PKA_RSA_ENCRYPT_ONLY:
    case PGP_PKA_RSA_SIGN_ONLY:
        return PGP_PKA_RSA;
    case PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN:
        return PGP_PKA_ELGAMAL;
    default:
        return feature;
    }
}

bool
SecurityRule::operator==(const SecurityRule &src) const
{
    return (type == src.type) && (feature == src.feature) && (from == src.from) &&
           (level == src.level) && (override == src.override) && (action == src.action);
}

bool
SecurityRule::operator!=(const SecurityRule &src) const
{
    return !(*this == src);
}

bool
SecurityRule::matches(FeatureType    ftype,
                      int            fval,
                      uint64_t       ftime,
                      SecurityAction faction) const noexcept
{
    if ((type != ftype) || (from > ftime)) {
        return false;
    }
    if ((feature != fval) &&
        !((type == FeatureType::PublicKey) &&
          (canonical_feature(type, feature) == canonical_feature(ftype, fval)))) {
        return false;
    }
    return (action == SecurityAction::Any) || (faction == SecurityAction::Any) ||
           (action == faction);
}

size_t
SecurityProfile::size() const noexcept
{
    return rules_.size();
}

SecurityRule &
SecurityProfile::add_rule(const SecurityRule &rule)
{
    rules_.push_back(rule);
    return rules_.back();
}

SecurityRule &
SecurityProfile::add_rule(SecurityRule &&rule)
{
    rules_.emplace_back(rule);
    return rules_.back();
}

bool
SecurityProfile::del_rule(const SecurityRule &rule)
{
    auto same_rule = [&rule](const SecurityRule &item) {
        if ((item.type != rule.type) || (item.from != rule.from) ||
            (item.level != rule.level) || (item.override != rule.override) ||
            (item.action != rule.action)) {
            return false;
        }
        if (item.feature == rule.feature) {
            return true;
        }
        return (rule.type == FeatureType::PublicKey) &&
               (canonical_feature(rule.type, item.feature) ==
                canonical_feature(rule.type, rule.feature));
    };
    size_t old_size = rules_.size();
    rules_.erase(std::remove_if(rules_.begin(), rules_.end(), same_rule), rules_.end());
    return old_size != rules_.size();
}

void
SecurityProfile::clear_rules(FeatureType type, int feature)
{
    rules_.erase(std::remove_if(rules_.begin(),
                                rules_.end(),
                                [type, feature](const SecurityRule &item) {
                                    if (item.type != type) {
                                        return false;
                                    }
                                    return (item.feature == feature) ||
                                           ((type == FeatureType::PublicKey) &&
                                            (canonical_feature(type, item.feature) ==
                                             canonical_feature(type, feature)));
                                }),
                 rules_.end());
}

void
SecurityProfile::clear_rules(FeatureType type)
{
    rules_.erase(
      std::remove_if(rules_.begin(),
                     rules_.end(),
                     [type](const SecurityRule &item) { return item.type == type; }),
      rules_.end());
}

void
SecurityProfile::clear_rules()
{
    rules_.clear();
}

bool
SecurityProfile::has_rule(FeatureType    type,
                          int            value,
                          uint64_t       time,
                          SecurityAction action) const noexcept
{
    for (auto &rule : rules_) {
        if (rule.matches(type, value, time, action)) {
            return true;
        }
    }
    return false;
}

const SecurityRule &
SecurityProfile::get_rule(FeatureType    type,
                          int            value,
                          uint64_t       time,
                          SecurityAction action) const
{
    const SecurityRule *res = nullptr;
    for (auto &rule : rules_) {
        if (!rule.matches(type, value, time, action)) {
            continue;
        }
        if (rule.override) {
            return rule;
        }
        if (!res || (res->from < rule.from)) {
            res = &rule;
        }
    }
    if (!res) {
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    return *res;
}

SecurityLevel
SecurityProfile::level(FeatureType    type,
                       int            value,
                       uint64_t       time,
                       SecurityAction action) const noexcept
{
    const SecurityRule *res = nullptr;
    for (const auto &rule : rules_) {
        if (!rule.matches(type, value, time, action)) {
            continue;
        }
        if (rule.override) {
            return rule.level;
        }
        if (!res || (res->from < rule.from)) {
            res = &rule;
        }
    }
    return res ? res->level : def_level();
}

SecurityLevel
SecurityProfile::hash_level(pgp_hash_alg_t hash,
                            uint64_t       time,
                            SecurityAction action) const noexcept
{
    return level(FeatureType::Hash, hash, time, action);
}

SecurityLevel
SecurityProfile::def_level() const
{
    return SecurityLevel::Default;
};

const std::vector<SecurityRule> &
SecurityProfile::rules() const noexcept
{
    return rules_;
}

SecurityContext::SecurityContext() : time_(0), prov_state_(NULL), rng(RNG::Type::DRBG)
{
    /* Initialize crypto provider if needed (currently only for OpenSSL 3.0) */
    if (!rnp::backend_init(&prov_state_)) {
        throw rnp::rnp_exception(RNP_ERROR_BAD_STATE);
    }
    /* Mark SHA-1 data signature insecure since 2019-01-19, as GnuPG does */
    profile.add_rule({FeatureType::Hash,
                      PGP_HASH_SHA1,
                      SecurityLevel::Insecure,
                      1547856000,
                      SecurityAction::VerifyData});
    /* Mark SHA-1 key signature insecure since 2024-01-19 by default */
    profile.add_rule({FeatureType::Hash,
                      PGP_HASH_SHA1,
                      SecurityLevel::Insecure,
                      1705629600,
                      SecurityAction::VerifyKey});
    /* Mark MD5 insecure since 2012-01-01 */
    profile.add_rule({FeatureType::Hash, PGP_HASH_MD5, SecurityLevel::Insecure, 1325376000});
    /* Mark CAST5, 3DES, IDEA, BLOWFISH insecure for encryption since 2024-10-01 */
    profile.add_rule({FeatureType::Cipher,
                      PGP_SA_CAST5,
                      SecurityLevel::Insecure,
                      1727730000,
                      SecurityAction::Encrypt});
    profile.add_rule({FeatureType::Cipher,
                      PGP_SA_TRIPLEDES,
                      SecurityLevel::Insecure,
                      1727730000,
                      SecurityAction::Encrypt});
    profile.add_rule({FeatureType::Cipher,
                      PGP_SA_IDEA,
                      SecurityLevel::Insecure,
                      1727730000,
                      SecurityAction::Encrypt});
    profile.add_rule({FeatureType::Cipher,
                      PGP_SA_BLOWFISH,
                      SecurityLevel::Insecure,
                      1727730000,
                      SecurityAction::Encrypt});
#if defined(ENABLE_CRYPTO_REFRESH)
    /* Mark RIPEMD insecure since 2024-01-19 by default */
    profile.add_rule(
      {FeatureType::Hash, PGP_HASH_RIPEMD, SecurityLevel::Insecure, 1705629600});
#endif
#if !defined(RNP_FIPS_MODE)
    /* Must not generate new signatures with SHA-1 (RFC 9580 9.5). FIPS builds
     * obtain the same result from the Disabled Any-action rule below. */
    profile.add_rule({FeatureType::Hash,
                      PGP_HASH_SHA1,
                      SecurityLevel::Insecure,
                      1547856000,
                      SecurityAction::SignData});
    profile.add_rule({FeatureType::Hash,
                      PGP_HASH_SHA1,
                      SecurityLevel::Insecure,
                      1705629600,
                      SecurityAction::SignKey});
#endif
    /* Legacy PKCS#1 v1.5 public-key encryption is deprecated for encryption;
     * decryption remains available for historical messages. */
    profile.add_rule({FeatureType::PublicKey,
                      PGP_PKA_RSA,
                      SecurityLevel::Insecure,
                      0,
                      SecurityAction::Encrypt});
#if !defined(RNP_FIPS_MODE)
    profile.add_rule({FeatureType::PublicKey,
                      PGP_PKA_ELGAMAL,
                      SecurityLevel::Insecure,
                      0,
                      SecurityAction::Encrypt});
#endif
#if defined(RNP_FIPS_MODE)
    /*
     * FIPS-compliant defaults: mark non-FIPS-approved algorithms as Disabled
     * (not merely Insecure) so they cannot be used at all. These rules have
     * from = 0, so they apply to objects regardless of creation time. The
     * caller may still relax individual rules via rnp_add_security_rule() with
     * the RNP_SECURITY_OVERRIDE flag, but the defaults are intentionally
     * strict. See docs/security.adoc for the certification boundary.
     *
     * Note: this enforces rnp's policy on top of OpenSSL's validated module.
     * It does not by itself make rnp a FIPS-validated module.
     */
    /* Non-FIPS symmetric algorithms */
    profile.add_rule({FeatureType::Cipher, PGP_SA_TWOFISH, SecurityLevel::Disabled, 0});
    profile.add_rule({FeatureType::Cipher, PGP_SA_CAST5, SecurityLevel::Disabled, 0});
    profile.add_rule({FeatureType::Cipher, PGP_SA_IDEA, SecurityLevel::Disabled, 0});
    profile.add_rule({FeatureType::Cipher, PGP_SA_BLOWFISH, SecurityLevel::Disabled, 0});
    profile.add_rule({FeatureType::Cipher, PGP_SA_SM4, SecurityLevel::Disabled, 0});
    /* Non-FIPS hash algorithms */
    profile.add_rule({FeatureType::Hash, PGP_HASH_MD5, SecurityLevel::Disabled, 0});
    profile.add_rule({FeatureType::Hash, PGP_HASH_SHA1, SecurityLevel::Disabled, 0});
    profile.add_rule({FeatureType::Hash, PGP_HASH_RIPEMD, SecurityLevel::Disabled, 0});
    /* Non-FIPS public-key algorithms. DSA is FIPS-approved but only with
     * approved key sizes; that size gating is enforced separately during key
     * generation/use, not via a blanket rule here. */
    profile.add_rule({FeatureType::PublicKey, PGP_PKA_EDDSA, SecurityLevel::Disabled, 0});
    profile.add_rule({FeatureType::PublicKey, PGP_PKA_SM2, SecurityLevel::Disabled, 0});
    profile.add_rule({FeatureType::PublicKey, PGP_PKA_ELGAMAL, SecurityLevel::Disabled, 0});
    profile.add_rule(
      {FeatureType::PublicKey, PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN, SecurityLevel::Disabled, 0});
#endif
}

SecurityContext::~SecurityContext()
{
    rnp::backend_finish(prov_state_);
}

size_t
SecurityContext::s2k_iterations(pgp_hash_alg_t halg)
{
    if (!s2k_iterations_.count(halg)) {
        s2k_iterations_[halg] =
          pgp_s2k_compute_iters(halg, DEFAULT_S2K_MSEC, DEFAULT_S2K_TUNE_MSEC);
    }
    return s2k_iterations_[halg];
}

void
SecurityContext::set_time(uint64_t time) noexcept
{
    time_ = time;
}

uint64_t
SecurityContext::time() const noexcept
{
    return time_ ? time_ : ::time(NULL);
}

} // namespace rnp
