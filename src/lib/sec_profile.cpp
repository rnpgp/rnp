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
#include "crypto/alg_registry.h"
#include "types.h"
#include "defaults.h"
#include <ctime>
#include <algorithm>
#include <cstring>

namespace rnp {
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
    if ((type != ftype) || (feature != fval) || (from > ftime)) {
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
    size_t old_size = rules_.size();
    rules_.erase(std::remove_if(rules_.begin(),
                                rules_.end(),
                                [rule](const SecurityRule &item) { return item == rule; }),
                 rules_.end());
    return old_size != rules_.size();
}

void
SecurityProfile::clear_rules(FeatureType type, int feature)
{
    rules_.erase(std::remove_if(rules_.begin(),
                                rules_.end(),
                                [type, feature](const SecurityRule &item) {
                                    return (item.type == type) && (item.feature == feature);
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

static int
action_specificity(SecurityAction rule_action, SecurityAction query_action) noexcept
{
    if (query_action == SecurityAction::Any) {
        return rule_action != SecurityAction::Any;
    }
    return (rule_action == query_action) ? 2 : 1;
}

/* Select the rule matching the given feature, time and action.
 *
 * Ranking, from highest to lowest:
 *  - override rules before regular rules; among overrides, an exact action
 *    beats a wildcard action, then the later `from` wins, then the most
 *    recently added rule;
 *  - regular `Disabled` rules before other regular rules (a disabled
 *    algorithm cannot be re-enabled without an explicit override);
 *  - other regular rules by later `from`, with the stricter level winning
 *    ties.
 */
static const SecurityRule *
select_rule(const std::vector<SecurityRule> &rules,
            FeatureType                      type,
            int                              value,
            uint64_t                         time,
            SecurityAction                   action) noexcept
{
    const SecurityRule *best_override = nullptr;
    size_t              best_override_idx = 0;
    const SecurityRule *best_disabled = nullptr;
    const SecurityRule *best = nullptr;

    for (size_t idx = 0; idx < rules.size(); idx++) {
        const auto &rule = rules[idx];
        if (!rule.matches(type, value, time, action)) {
            continue;
        }
        if (rule.override) {
            if (!best_override) {
                best_override = &rule;
                best_override_idx = idx;
                continue;
            }
            int rule_spec = action_specificity(rule.action, action);
            int best_spec = action_specificity(best_override->action, action);
            if ((rule_spec > best_spec) ||
                ((rule_spec == best_spec) &&
                 ((rule.from > best_override->from) ||
                  ((rule.from == best_override->from) && (idx > best_override_idx))))) {
                best_override = &rule;
                best_override_idx = idx;
            }
            continue;
        }
        if (rule.level == SecurityLevel::Disabled) {
            if (!best_disabled || (rule.from > best_disabled->from)) {
                best_disabled = &rule;
            }
            continue;
        }
        if (!best || (rule.from > best->from) ||
            ((rule.from == best->from) && (rule.level < best->level))) {
            best = &rule;
        }
    }
    if (best_override) {
        return best_override;
    }
    if (best_disabled) {
        return best_disabled;
    }
    return best;
}

const SecurityRule &
SecurityProfile::get_rule(FeatureType    type,
                          int            value,
                          uint64_t       time,
                          SecurityAction action) const
{
    const SecurityRule *res = select_rule(rules_, type, value, time, action);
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
    const SecurityRule *res = select_rule(rules_, type, value, time, action);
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

static bool
alg_type_matches_feature(registry::AlgType atype, FeatureType feature) noexcept
{
    switch (feature) {
    case FeatureType::Hash:
        return atype == registry::AlgType::Hash;
    case FeatureType::Cipher:
        return atype == registry::AlgType::SymmetricCipher;
    case FeatureType::PublicKey:
        return (atype == registry::AlgType::PublicKey) || (atype == registry::AlgType::Kem);
    }
    return false;
}

static bool
append_profile_rules(SecurityProfile &profile, BuiltinProfile id)
{
    const BuiltinProfileSpec *spec = builtin_profile_by_id(id);
    if (!spec) {
        return false;
    }
    if ((spec->base != BuiltinProfile::None) && !append_profile_rules(profile, spec->base)) {
        return false;
    }
    size_t                    rule_count = 0;
    const BuiltinProfileRule *rows = builtin_profile_rules(&rule_count);
    for (size_t i = 0; i < rule_count; i++) {
        const BuiltinProfileRule &row = rows[i];
        if ((row.profile != id) || !builtin_profile_rule_enabled(row)) {
            continue;
        }
        const registry::AlgInfo *info = registry::find(row.algorithm);
        if (!info || !alg_type_matches_feature(info->type, row.feature)) {
            continue;
        }
        for (size_t c = 0; (c < registry::MAX_CODES) && info->codes[c].spec; c++) {
            int feature = info->codes[c].code;
            if ((row.feature == FeatureType::PublicKey) && (feature == 0) &&
                (strcmp(row.algorithm, RNP_ALGNAME_PERSISTENT_SYMMETRIC) == 0)) {
                feature = PGP_PKA_PERSISTENT_SYMMETRIC;
            }
            SecurityRule rule(row.feature, feature, row.level, row.from, row.action);
            rule.override = row.override;
            profile.add_rule(rule);
        }
    }
    return true;
}

SecurityProfile
compile_security_profile(BuiltinProfile profile)
{
    SecurityProfile result;
    if (profile != BuiltinProfile::None) {
        append_profile_rules(result, profile);
    }
    return result;
}

static bool
profile_chain_contains(BuiltinProfile profile, BuiltinProfile ancestor) noexcept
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

ShippedPolicyStatus
builtin_policy_status(const char *algorithm) noexcept
{
    if (!algorithm) {
        return ShippedPolicyStatus::Default;
    }
    size_t                    rule_count = 0;
    const BuiltinProfileRule *rows = builtin_profile_rules(&rule_count);
    for (size_t i = 0; i < rule_count; i++) {
        const BuiltinProfileRule &row = rows[i];
        if (!profile_chain_contains(BuiltinProfile::Default, row.profile)) {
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

bool
builtin_fips_prohibited(const char *algorithm) noexcept
{
    if (!algorithm) {
        return false;
    }
    size_t                    rule_count = 0;
    const BuiltinProfileRule *rows = builtin_profile_rules(&rule_count);
    for (size_t i = 0; i < rule_count; i++) {
        const BuiltinProfileRule &row = rows[i];
        if (!profile_chain_contains(BuiltinProfile::Fips, row.profile)) {
            continue;
        }
        if ((strcmp(row.algorithm, algorithm) == 0) &&
            (row.level == SecurityLevel::Disabled)) {
            return true;
        }
    }
    return false;
}

SecurityContext::SecurityContext() : time_(0), prov_state_(NULL), rng(RNG::Type::DRBG)
{
    /* Initialize crypto provider if needed (currently only for OpenSSL 3.0) */
    if (!rnp::backend_init(&prov_state_)) {
        throw rnp::rnp_exception(RNP_ERROR_BAD_STATE);
    }
#if defined(RNP_FIPS_MODE)
    profile = compile_security_profile(BuiltinProfile::Fips);
#else
    profile = compile_security_profile(BuiltinProfile::Default);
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
