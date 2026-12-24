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
#ifndef RNP_SEC_PROFILE_H_
#define RNP_SEC_PROFILE_H_

#include <cstdint>
#include <cstring>
#include <vector>
#include <unordered_map>
#include "repgp/repgp_def.h"
#include "crypto/rng.h"
#include "sec_profile_defs.hpp"

namespace rnp {

struct SecurityRule {
    FeatureType    type;
    int            feature;
    SecurityLevel  level;
    uint64_t       from;
    bool           override;
    SecurityAction action;

    SecurityRule(FeatureType    ftype,
                 int            fval,
                 SecurityLevel  flevel,
                 uint64_t       ffrom = 0,
                 SecurityAction faction = SecurityAction::Any)
        : type(ftype), feature(fval), level(flevel), from(ffrom), override(false),
          action(faction){};

    bool operator==(const SecurityRule &src) const;
    bool operator!=(const SecurityRule &src) const;

    bool matches(FeatureType    ftype,
                 int            fval,
                 uint64_t       ftime,
                 SecurityAction faction) const noexcept;
};

/** Named algorithm-policy presets applied through rnp_ffi_set_security_preset(). */
enum class SecurityPreset : uint8_t {
    Classical = 0, /* post-quantum public-key algorithms disabled */
    Hybrid = 1,    /* classical and post-quantum algorithms allowed */
    PqOnly = 2,    /* classical public-key algorithms disabled */
};

class SecurityProfile {
  private:
    std::vector<SecurityRule> rules_;
    std::vector<SecurityRule> preset_rules_;

  public:
    size_t        size() const noexcept;
    SecurityRule &add_rule(const SecurityRule &rule);
    SecurityRule &add_rule(SecurityRule &&rule);
    bool          del_rule(const SecurityRule &rule);
    bool          set_preset(SecurityPreset preset);
    void          clear_rules(FeatureType type, int feature);
    void          clear_rules(FeatureType type);
    void          clear_rules();

    bool                             has_rule(FeatureType    type,
                                              int            value,
                                              uint64_t       time,
                                              SecurityAction action = SecurityAction::Any) const noexcept;
    const SecurityRule &             get_rule(FeatureType    type,
                                              int            value,
                                              uint64_t       time,
                                              SecurityAction action = SecurityAction::Any) const;
    SecurityLevel                    hash_level(pgp_hash_alg_t hash,
                                                uint64_t       time,
                                                SecurityAction action = SecurityAction::Any) const noexcept;
    SecurityLevel                    level(FeatureType    type,
                                           int            value,
                                           uint64_t       time,
                                           SecurityAction action = SecurityAction::Any) const noexcept;
    SecurityLevel                    def_level() const;
    const std::vector<SecurityRule> &rules() const noexcept;
};

/** Shipped policy status of a registry algorithm name, derived from the
 *  built-in default profile definition. */
enum class ShippedPolicyStatus : uint8_t { Default, Deprecated, Insecure };

/** Compile a built-in profile definition into a SecurityProfile. */
SecurityProfile compile_security_profile(BuiltinProfile profile);

inline bool
builtin_profile_chain_contains(BuiltinProfile profile, BuiltinProfile ancestor) noexcept
{
    for (BuiltinProfile id = profile; id != BuiltinProfile::None;) {
        if (id == ancestor) {
            return true;
        }
        const BuiltinProfileSpec *spec = builtin_profile_by_id(id);
        if (!spec) {
            return false;
        }
        id = spec->base;
    }
    return false;
}

/** Policy status of an algorithm registry name under the built-in default
 *  profile definition (independent of build gates and runtime rules). */
inline ShippedPolicyStatus
builtin_policy_status(const char *algorithm) noexcept
{
    if (!algorithm) {
        return ShippedPolicyStatus::Default;
    }
    size_t                    rule_count = 0;
    const BuiltinProfileRule *rows = builtin_profile_rules(&rule_count);
    for (size_t i = 0; i < rule_count; i++) {
        const BuiltinProfileRule &row = rows[i];
        if (!builtin_profile_chain_contains(BuiltinProfile::Default, row.profile)) {
            continue;
        }
        if ((strcmp(row.algorithm, algorithm) == 0) &&
            ((row.level == SecurityLevel::Disabled) ||
             (row.level == SecurityLevel::Insecure))) {
            return ShippedPolicyStatus::Insecure;
        }
    }
    if (builtin_algorithm_deprecated(algorithm)) {
        return ShippedPolicyStatus::Deprecated;
    }
    return ShippedPolicyStatus::Default;
}

/** Whether the built-in FIPS profile disables the registry algorithm name
 *  (independent of build gates and runtime rules). */
inline bool
builtin_fips_prohibited(const char *algorithm) noexcept
{
    if (!algorithm) {
        return false;
    }
    size_t                    rule_count = 0;
    const BuiltinProfileRule *rows = builtin_profile_rules(&rule_count);
    for (size_t i = 0; i < rule_count; i++) {
        const BuiltinProfileRule &row = rows[i];
        if (!builtin_profile_chain_contains(BuiltinProfile::Fips, row.profile)) {
            continue;
        }
        if ((strcmp(row.algorithm, algorithm) == 0) &&
            (row.level == SecurityLevel::Disabled)) {
            return true;
        }
    }
    return false;
}

class SecurityContext {
    std::unordered_map<int, size_t> s2k_iterations_;
    uint64_t                        time_;
    void *                          prov_state_;

  public:
    SecurityProfile profile;
    RNG             rng;

    SecurityContext();
    ~SecurityContext();

    size_t s2k_iterations(pgp_hash_alg_t halg);

    void     set_time(uint64_t time) noexcept;
    uint64_t time() const noexcept;
};
} // namespace rnp

#endif
