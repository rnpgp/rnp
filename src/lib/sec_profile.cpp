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
#include "sec_policy.hpp"
#include "sec_strength.hpp"
#include "crypto/alg_registry.h"
#include "types.h"
#include "defaults.h"
#include <ctime>
#include <algorithm>
#include <cstring>
#include <sstream>

namespace rnp {
int
canonical_security_feature(FeatureType type, int feature) noexcept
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

SecurityRule::SecurityRule(
  FeatureType ftype, int fval, SecurityLevel flevel, uint64_t ffrom, SecurityAction faction)
    : type(ftype), feature(fval), level(flevel), verdict(verdict_from_level(flevel)),
      from(ffrom), until(0), override(false), action(faction), origin(RuleOrigin::Builtin)
{
}

bool
SecurityRule::operator==(const SecurityRule &src) const
{
    return (type == src.type) && (feature == src.feature) && (level == src.level) &&
           (verdict == src.verdict) && (from == src.from) && (until == src.until) &&
           (override == src.override) && (locked == src.locked) && (action == src.action) &&
           (min_bits == src.min_bits) && (max_bits == src.max_bits) &&
           (bits_lt == src.bits_lt) && (bits_gt == src.bits_gt) &&
           (min_strength == src.min_strength) && (max_strength == src.max_strength) &&
           (curve == src.curve) && (key_version == src.key_version) &&
           (pqc_category == src.pqc_category) && (pqc_class == src.pqc_class) &&
           (usage == src.usage) && (key_usage == src.key_usage) &&
           (integrity == src.integrity) && (seipd_version == src.seipd_version) &&
           (s2k_type == src.s2k_type) && (min_s2k_iterations == src.min_s2k_iterations) &&
           (max_s2k_iterations == src.max_s2k_iterations) &&
           (created_before == src.created_before) && (created_after == src.created_after);
}

bool
SecurityRule::operator!=(const SecurityRule &src) const
{
    return !(*this == src);
}

bool
SecurityRule::has_attribute_predicates() const noexcept
{
    return min_bits || max_bits || bits_lt || bits_gt || min_strength || max_strength ||
           curve || key_version || (pqc_category != 0xFF) || (pqc_class != PqcClass::Any) ||
           (usage != SecurityUsage::Any) || (key_usage != KeyUsage::Any) ||
           (integrity != IntegrityMode::Any) || seipd_version || (s2k_type != 0xFF) ||
           min_s2k_iterations || max_s2k_iterations || created_before || created_after;
}

static bool
feature_matches(FeatureType type, int rule_feature, int subject_feature) noexcept
{
    if (rule_feature < 0) {
        return true;
    }
    if (subject_feature < 0) {
        return false;
    }
    if (rule_feature == subject_feature) {
        return true;
    }
    return (type == FeatureType::PublicKey) &&
           (canonical_security_feature(type, rule_feature) ==
            canonical_security_feature(type, subject_feature));
}

bool
SecurityRule::matches(const SecuritySubject &subject, uint64_t ftime) const noexcept
{
    if ((type != FeatureType::Any) && (type != subject.type)) {
        return false;
    }
    if ((from > ftime) || (until && (ftime >= until))) {
        return false;
    }
    if (!feature_matches(type, feature, subject.feature)) {
        return false;
    }
    if ((action != SecurityAction::Any) && (subject.action != SecurityAction::Any) &&
        (action != subject.action)) {
        return false;
    }
    const uint32_t sbits = subject.bits;
    if (min_bits && !(sbits && (sbits < min_bits))) {
        return false;
    }
    if (max_bits && !(sbits && (sbits > max_bits))) {
        return false;
    }
    if (bits_lt && !(sbits && (sbits < bits_lt))) {
        return false;
    }
    if (bits_gt && !(sbits && (sbits > bits_gt))) {
        return false;
    }
    if (min_strength && !(subject.strength_set && (subject.strength < min_strength))) {
        return false;
    }
    if (max_strength && !(subject.strength_set && (subject.strength > max_strength))) {
        return false;
    }
    if (curve && (subject.curve != curve)) {
        return false;
    }
    if (key_version && (subject.key_version != key_version)) {
        return false;
    }
    if ((pqc_category != 0xFF) && (subject.pqc_category != pqc_category)) {
        return false;
    }
    if (pqc_class != PqcClass::Any) {
        if ((subject.type != FeatureType::PublicKey) && (subject.type != FeatureType::Any)) {
            return false;
        }
        bool is_pq = subject.pqc_category != 0;
        if ((pqc_class == PqcClass::Classical) && is_pq) {
            return false;
        }
        if ((pqc_class == PqcClass::PostQuantum) && !is_pq) {
            return false;
        }
    }
    if ((usage != SecurityUsage::Any) && (subject.usage != usage)) {
        return false;
    }
    if ((key_usage != KeyUsage::Any) && (subject.key_usage != key_usage)) {
        return false;
    }
    if ((integrity != IntegrityMode::Any) && (subject.integrity != integrity)) {
        return false;
    }
    if (seipd_version && (subject.seipd_version != seipd_version)) {
        return false;
    }
    if ((s2k_type != 0xFF) && (subject.s2k_type != s2k_type)) {
        return false;
    }
    if (min_s2k_iterations &&
        !(subject.s2k_iterations && (subject.s2k_iterations < min_s2k_iterations))) {
        return false;
    }
    if (max_s2k_iterations && (subject.s2k_iterations > max_s2k_iterations)) {
        return false;
    }
    if (created_before && !(subject.created && (subject.created < created_before))) {
        return false;
    }
    if (created_after) {
        /* An unknown creation time is treated as new: it matches the
         * "created at or after" predicate. */
        if (subject.created && (subject.created < created_after)) {
            return false;
        }
    }
    return true;
}

bool
SecurityRule::matches(FeatureType    ftype,
                      int            fval,
                      uint64_t       ftime,
                      SecurityAction faction) const noexcept
{
    SecuritySubject subject;
    subject.type = ftype;
    subject.feature = fval;
    subject.action = faction;
    return matches(subject, ftime);
}

int
SecurityRule::specificity(const SecuritySubject &subject) const noexcept
{
    int spec = 0;
    if (type != FeatureType::Any) {
        spec++;
    }
    if (feature >= 0) {
        spec++;
    }
    if (action != SecurityAction::Any) {
        spec++;
    }
    if (min_bits || max_bits || bits_lt || bits_gt) {
        spec++;
    }
    if (min_strength || max_strength) {
        spec++;
    }
    if (curve) {
        spec++;
    }
    if (key_version) {
        spec++;
    }
    if (pqc_category != 0xFF) {
        spec++;
    }
    if (pqc_class != PqcClass::Any) {
        spec++;
    }
    if (usage != SecurityUsage::Any) {
        spec++;
    }
    if (key_usage != KeyUsage::Any) {
        spec++;
    }
    if (integrity != IntegrityMode::Any) {
        spec++;
    }
    if (seipd_version) {
        spec++;
    }
    if (s2k_type != 0xFF) {
        spec++;
    }
    if (min_s2k_iterations || max_s2k_iterations) {
        spec++;
    }
    if (created_before) {
        spec++;
    }
    if (created_after) {
        spec++;
    }
    (void) subject;
    return spec;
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
    auto same_rule = [rule](const SecurityRule &item) {
        if ((item.type != rule.type) || (item.from != rule.from) ||
            (item.level != rule.level) || (item.verdict != rule.verdict) ||
            (item.until != rule.until) || (item.override != rule.override) ||
            (item.locked != rule.locked) || (item.action != rule.action) ||
            (item.min_bits != rule.min_bits) || (item.max_bits != rule.max_bits) ||
            (item.bits_lt != rule.bits_lt) || (item.bits_gt != rule.bits_gt) ||
            (item.min_strength != rule.min_strength) ||
            (item.max_strength != rule.max_strength) || (item.curve != rule.curve) ||
            (item.key_version != rule.key_version) ||
            (item.pqc_category != rule.pqc_category) || (item.pqc_class != rule.pqc_class) ||
            (item.usage != rule.usage) || (item.key_usage != rule.key_usage) ||
            (item.integrity != rule.integrity) || (item.seipd_version != rule.seipd_version) ||
            (item.s2k_type != rule.s2k_type) ||
            (item.min_s2k_iterations != rule.min_s2k_iterations) ||
            (item.max_s2k_iterations != rule.max_s2k_iterations) ||
            (item.created_before != rule.created_before) ||
            (item.created_after != rule.created_after)) {
            return false;
        }
        if (item.feature == rule.feature) {
            return true;
        }
        return (rule.type == FeatureType::PublicKey) &&
               (canonical_security_feature(rule.type, item.feature) ==
                canonical_security_feature(rule.type, rule.feature));
    };
    size_t old_size = rules_.size();
    rules_.erase(std::remove_if(rules_.begin(), rules_.end(), same_rule), rules_.end());
    return old_size != rules_.size();
}

namespace {

std::vector<SecurityRule>
preset_pqc_rules(SecurityPreset preset, RuleOrigin origin, const char *source)
{
    std::vector<SecurityRule> result;
    if (preset == SecurityPreset::Hybrid) {
        return result;
    }
    if ((preset != SecurityPreset::Classical) && (preset != SecurityPreset::PqOnly)) {
        return result;
    }
    /* The classical preset disables the post-quantum algorithms (or the
     * no-pq named policy); the post-quantum preset disables the classical
     * ones. Classification uses the algorithm registry's NIST quantum
     * security level (0 for classical algorithms). */
    const bool               disable_pqc = preset == SecurityPreset::Classical;
    size_t                   count = 0;
    const registry::AlgInfo *algs = registry::algorithms(&count);
    for (size_t i = 0; i < count; i++) {
        const auto &info = algs[i];
        if (!registry::is_public_key(info.type)) {
            continue;
        }
        const bool pqc = info.quantum_level != 0;
        if (pqc != disable_pqc) {
            continue;
        }
        for (size_t c = 0; (c < registry::MAX_CODES) && info.codes[c].spec; c++) {
            SecurityRule rule(
              FeatureType::PublicKey, info.codes[c].id, SecurityLevel::Disabled);
            rule.origin = origin;
            if (source) {
                rule.source = source;
            }
            result.push_back(rule);
        }
    }
    return result;
}

bool
append_builtin_profile_rules(std::vector<SecurityRule> &out,
                             BuiltinProfile             id,
                             RuleOrigin                 origin,
                             bool                       include_base)
{
    const BuiltinProfileSpec *spec = builtin_profile_by_id(id);
    if (!spec) {
        return false;
    }
    if (include_base && (spec->base != BuiltinProfile::None) &&
        !append_builtin_profile_rules(out, spec->base, origin, include_base)) {
        return false;
    }
    size_t                    rule_count = 0;
    const BuiltinProfileRule *rows = builtin_profile_rules(&rule_count);
    for (size_t i = 0; i < rule_count; i++) {
        const BuiltinProfileRule &row = rows[i];
        if ((row.profile != id) || !builtin_profile_rule_enabled(row)) {
            continue;
        }
        auto make_rule = [&](int feature) {
            SecurityRule rule(row.feature, feature, row.level, row.from, row.action);
            rule.verdict = row.verdict;
            rule.override = row.override;
            rule.origin = (row.profile == BuiltinProfile::Fips) ? RuleOrigin::Fips : origin;
            const BuiltinProfileSpec *rowspec = builtin_profile_by_id(row.profile);
            rule.source = rowspec ? rowspec->name : "";
            rule.created_before = row.created_before;
            rule.created_after = row.created_after;
            rule.min_strength = row.min_strength;
            rule.min_bits = row.min_bits;
            rule.max_bits = row.max_bits;
            rule.pqc_class = row.pqc_class;
            rule.key_usage = row.key_usage;
            rule.usage = row.usage;
            rule.integrity = row.integrity;
            rule.curve = row.curve;
            rule.s2k_type = row.s2k_type;
            out.push_back(rule);
        };
        if (!row.algorithm) {
            make_rule(-1);
            continue;
        }
        const registry::AlgInfo *info = registry::find(row.algorithm);
        if (!info) {
            continue;
        }
        bool type_ok = false;
        switch (row.feature) {
        case FeatureType::Hash:
            type_ok = info->type == registry::AlgType::Hash;
            break;
        case FeatureType::Cipher:
            type_ok = info->type == registry::AlgType::SymmetricCipher;
            break;
        case FeatureType::PublicKey:
            type_ok = (info->type == registry::AlgType::PublicKey) ||
                      (info->type == registry::AlgType::Kem);
            break;
        case FeatureType::Aead:
            type_ok = info->type == registry::AlgType::Aead;
            break;
        default:
            type_ok = false;
            break;
        }
        if (!type_ok) {
            continue;
        }
        for (size_t c = 0; (c < registry::MAX_CODES) && info->codes[c].spec; c++) {
            int feature = info->codes[c].code;
            if ((row.feature == FeatureType::PublicKey) && (feature == 0) &&
                (strcmp(row.algorithm, RNP_ALGNAME_PERSISTENT_SYMMETRIC) == 0)) {
                feature = PGP_PKA_PERSISTENT_SYMMETRIC;
            }
            make_rule(feature);
        }
    }
    return true;
}

} // namespace

bool
append_builtin_profile_rules_for(std::vector<SecurityRule> &out,
                                 BuiltinProfile             id,
                                 RuleOrigin                 origin,
                                 const char *               source,
                                 bool                       include_base,
                                 bool                       locked)
{
    size_t start = out.size();
    if (!append_builtin_profile_rules(out, id, origin, include_base)) {
        return false;
    }
    for (size_t i = start; i < out.size(); i++) {
        out[i].locked = locked;
        if (source) {
            out[i].source = source;
        }
    }
    return true;
}

bool
SecurityProfile::set_preset(SecurityPreset preset, RuleOrigin origin, const char *source)
{
    if ((preset != SecurityPreset::Hybrid) && (preset != SecurityPreset::Classical) &&
        (preset != SecurityPreset::PqOnly) && (preset != SecurityPreset::DeVs)) {
        return false;
    }
    std::vector<SecurityRule> generated;
    if (preset == SecurityPreset::DeVs) {
        if (!append_builtin_profile_rules(generated, BuiltinProfile::DeVs, origin, false)) {
            return false;
        }
    } else {
        generated = preset_pqc_rules(preset, origin, source);
    }
    /* Remove the rules added by the previous preset call (if any). */
    for (const auto &old : preset_rules_) {
        auto it = std::find(rules_.begin(), rules_.end(), old);
        if (it != rules_.end()) {
            rules_.erase(it);
        }
    }
    preset_rules_.clear();
    for (const auto &rule : generated) {
        rules_.push_back(rule);
        preset_rules_.push_back(rule);
    }
    preset_ = preset;
    preset_set_ = true;
    return true;
}

bool
SecurityProfile::apply_named_policy(const std::string &names,
                                    RuleOrigin         origin,
                                    const char *       source,
                                    std::string &      error)
{
    std::vector<std::string> terms;
    size_t                   start = 0;
    while (start <= names.size()) {
        size_t      plus = names.find('+', start);
        std::string term =
          names.substr(start, plus == std::string::npos ? std::string::npos : plus - start);
        /* trim */
        size_t b = term.find_first_not_of(" \t");
        size_t e = term.find_last_not_of(" \t");
        if (b != std::string::npos) {
            term = term.substr(b, e - b + 1);
        } else {
            term.clear();
        }
        if (!term.empty()) {
            terms.push_back(term);
        }
        if (plus == std::string::npos) {
            break;
        }
        start = plus + 1;
    }
    if (terms.empty()) {
        error = "empty security policy name";
        return false;
    }
    /* Generate the new preset rules and validate every term before changing
     * the profile. */
    std::vector<SecurityRule> generated;
    SecurityPreset            preset = SecurityPreset::Hybrid;
    for (const auto &term : terms) {
        if ((term == "default") || (term == "hybrid")) {
            preset = SecurityPreset::Hybrid;
        } else if ((term == "classical") || (term == "no-pq")) {
            preset = SecurityPreset::Classical;
            auto rules = preset_pqc_rules(SecurityPreset::Classical, origin, source);
            generated.insert(generated.end(), rules.begin(), rules.end());
        } else if ((term == "pq-only") || (term == "pq")) {
            preset = SecurityPreset::PqOnly;
            auto rules = preset_pqc_rules(SecurityPreset::PqOnly, origin, source);
            generated.insert(generated.end(), rules.begin(), rules.end());
        } else if (term == "fips") {
            if (!append_builtin_profile_rules(
                  generated, BuiltinProfile::Fips, origin, false)) {
                error = "unknown security policy '" + term + "'";
                return false;
            }
        } else if ((term == "de-vs") || (term == "devs") || (term == "vs-nfd") ||
                   (term == "bsi")) {
            preset = SecurityPreset::DeVs;
            if (!append_builtin_profile_rules(
                  generated, BuiltinProfile::DeVs, origin, false)) {
                error = "unknown security policy '" + term + "'";
                return false;
            }
        } else {
            error = "unknown security policy '" + term +
                    "'; expected default, hybrid, classical, no-pq, pq-only, fips or de-vs";
            return false;
        }
    }
    /* Replace the previous preset rules. */
    for (const auto &old : preset_rules_) {
        auto it = std::find(rules_.begin(), rules_.end(), old);
        if (it != rules_.end()) {
            rules_.erase(it);
        }
    }
    preset_rules_.clear();
    for (const auto &rule : generated) {
        rules_.push_back(rule);
        preset_rules_.push_back(rule);
    }
    preset_ = preset;
    preset_set_ = true;
    return true;
}

const char *
SecurityProfile::preset_name() const noexcept
{
    if (!preset_set_) {
        return nullptr;
    }
    switch (preset_) {
    case SecurityPreset::Classical:
        return "classical";
    case SecurityPreset::Hybrid:
        return "hybrid";
    case SecurityPreset::PqOnly:
        return "pq-only";
    case SecurityPreset::DeVs:
        return "de-vs";
    default:
        return nullptr;
    }
}

bool
SecurityProfile::has_preset() const noexcept
{
    return preset_set_;
}

void
SecurityProfile::clear_rules(FeatureType type, int feature)
{
    rules_.erase(std::remove_if(rules_.begin(),
                                rules_.end(),
                                [type, feature](const SecurityRule &item) {
                                    if (item.locked || (item.type != type)) {
                                        return false;
                                    }
                                    return (item.feature == feature) ||
                                           ((type == FeatureType::PublicKey) &&
                                            (canonical_security_feature(type, item.feature) ==
                                             canonical_security_feature(type, feature)));
                                }),
                 rules_.end());
}

void
SecurityProfile::clear_rules(FeatureType type)
{
    rules_.erase(std::remove_if(rules_.begin(),
                                rules_.end(),
                                [type](const SecurityRule &item) {
                                    return !item.locked && (item.type == type);
                                }),
                 rules_.end());
}

void
SecurityProfile::clear_rules()
{
    rules_.erase(std::remove_if(rules_.begin(),
                                rules_.end(),
                                [](const SecurityRule &item) { return !item.locked; }),
                 rules_.end());
}

void
SecurityProfile::set_default_verdict(SecurityVerdict verdict) noexcept
{
    default_verdict_ = verdict;
}

SecurityVerdict
SecurityProfile::default_verdict() const noexcept
{
    return default_verdict_;
}

void
SecurityProfile::set_evaluation_time(SecurityEvaluationTime mode) noexcept
{
    eval_time_ = mode;
}

SecurityEvaluationTime
SecurityProfile::evaluation_time_mode() const noexcept
{
    return eval_time_;
}

uint64_t
SecurityProfile::evaluation_time(uint64_t operation_time, uint64_t created) const noexcept
{
    if ((eval_time_ == SecurityEvaluationTime::TrustedCreationTime) && created) {
        return created;
    }
    return operation_time;
}

/* Lexicographic "strictest" comparison: higher requirement floors and tighter
 * bounds come first. Returns true when a is stricter than b. */
static bool
rule_more_strict(const SecurityRule &a, const SecurityRule &b) noexcept
{
    if (a.min_strength != b.min_strength) {
        return a.min_strength > b.min_strength;
    }
    if (a.min_bits != b.min_bits) {
        return a.min_bits > b.min_bits;
    }
    if (a.bits_gt != b.bits_gt) {
        return a.bits_gt > b.bits_gt;
    }
    if (a.max_bits != b.max_bits) {
        if (!a.max_bits) {
            return false;
        }
        if (!b.max_bits) {
            return true;
        }
        return a.max_bits < b.max_bits;
    }
    if (a.bits_lt != b.bits_lt) {
        if (!a.bits_lt) {
            return false;
        }
        if (!b.bits_lt) {
            return true;
        }
        return a.bits_lt < b.bits_lt;
    }
    if (a.min_s2k_iterations != b.min_s2k_iterations) {
        return a.min_s2k_iterations > b.min_s2k_iterations;
    }
    if (a.max_s2k_iterations != b.max_s2k_iterations) {
        if (!a.max_s2k_iterations) {
            return false;
        }
        if (!b.max_s2k_iterations) {
            return true;
        }
        return a.max_s2k_iterations < b.max_s2k_iterations;
    }
    if (a.max_strength != b.max_strength) {
        if (!a.max_strength) {
            return false;
        }
        if (!b.max_strength) {
            return true;
        }
        return a.max_strength < b.max_strength;
    }
    return false;
}

/* Ranking among matching rules:
 *  - override rules before regular rules;
 *  - a prohibited (Disabled-level) rule can only be relaxed by an override;
 *  - then most specific match (number of concrete facets);
 *  - then deny > warn > allow (and a stricter level within the same verdict);
 *  - then the later `from` cutoff;
 *  - then the strictest attribute bounds;
 *  - then the most recently added rule.
 * Among override rules the last explicit instruction wins: specificity, then
 * the later `from` cutoff, then the most recently added rule.
 */
struct RankedRule {
    const SecurityRule *rule{nullptr};
    size_t              index{0};
    int                 specificity{0};

    bool
    better_than(const RankedRule &other, bool override_group) const noexcept
    {
        if (!other.rule) {
            return true;
        }
        if (!rule) {
            return false;
        }
        int spec = specificity;
        int other_spec = other.specificity;
        if (!override_group) {
            /* Action specificity participates in the specificity count for
             * compatibility with the historical action-scoped ranking. */
            spec += 0;
            other_spec += 0;
        }
        if (spec != other_spec) {
            return spec > other_spec;
        }
        if (!override_group) {
            int vrank = security_verdict_rank(rule->verdict);
            int ovrank = security_verdict_rank(other.rule->verdict);
            if (vrank != ovrank) {
                return vrank > ovrank;
            }
            int lrank = static_cast<int>(rule->level);
            int olrank = static_cast<int>(other.rule->level);
            if (lrank != olrank) {
                /* Disabled (0) is stricter than Insecure (1) than Default (2). */
                return lrank < olrank;
            }
        }
        if (rule->from != other.rule->from) {
            return rule->from > other.rule->from;
        }
        if (!override_group) {
            if (rule_more_strict(*rule, *other.rule)) {
                return true;
            }
            if (rule_more_strict(*other.rule, *rule)) {
                return false;
            }
        }
        return index > other.index;
    }
};

static RankedRule
select_rule_subject(const std::vector<SecurityRule> &rules,
                    const SecuritySubject &          subject,
                    uint64_t                         time) noexcept
{
    RankedRule best_locked;
    RankedRule best_override;
    RankedRule best_prohibited;
    RankedRule best_regular;
    for (size_t idx = 0; idx < rules.size(); idx++) {
        const auto &rule = rules[idx];
        if (!rule.matches(subject, time)) {
            continue;
        }
        RankedRule candidate;
        candidate.rule = &rule;
        candidate.index = idx;
        candidate.specificity = rule.specificity(subject);
        if (rule.locked) {
            if (candidate.better_than(best_locked, false)) {
                best_locked = candidate;
            }
            continue;
        }
        if (rule.override) {
            if (candidate.better_than(best_override, true)) {
                best_override = candidate;
            }
            continue;
        }
        if (rule.level == SecurityLevel::Disabled) {
            if (candidate.better_than(best_prohibited, true)) {
                best_prohibited = candidate;
            }
            continue;
        }
        if (candidate.better_than(best_regular, false)) {
            best_regular = candidate;
        }
    }
    if (best_locked.rule) {
        return best_locked;
    }
    if (best_override.rule) {
        return best_override;
    }
    if (best_prohibited.rule) {
        return best_prohibited;
    }
    return best_regular;
}

static SecuritySubject
prepare_subject(const SecuritySubject &subject) noexcept
{
    SecuritySubject prepared = subject;
    /* normalize_security_subject may allocate (algorithm_name) and is not
     * noexcept; catch any failure and continue with the plain descriptor. */
    try {
        normalize_security_subject(prepared);
    } catch (...) {
    }
    return prepared;
}

SecurityDecision
SecurityProfile::decide(const SecuritySubject &raw_subject, uint64_t time) const noexcept
{
    SecuritySubject  subject = prepare_subject(raw_subject);
    SecurityDecision decision;
    decision.type = subject.type;
    decision.feature = subject.feature;
    decision.time = time;
    decision.action = subject.action;
    RankedRule selected = select_rule_subject(rules_, subject, time);
    if (!selected.rule) {
        decision.verdict = default_verdict_;
        switch (default_verdict_) {
        case SecurityVerdict::Allow:
        case SecurityVerdict::Warn:
            decision.level = SecurityLevel::Default;
            break;
        case SecurityVerdict::Deny:
            decision.level = SecurityLevel::Disabled;
            break;
        }
        decision.matched = false;
        return decision;
    }
    const SecurityRule &rule = *selected.rule;
    decision.matched = true;
    decision.override = rule.override;
    decision.rule_verdict = rule.verdict;
    decision.verdict = rule.verdict;
    decision.level = level_from_verdict(rule.verdict, rule.level);
    decision.rule_action = rule.action;
    decision.rule_from = rule.from;
    decision.rule_until = rule.until;
    decision.origin = rule.origin;
    decision.source = rule.source;
    return decision;
}

bool
SecurityProfile::has_rule(FeatureType    type,
                          int            value,
                          uint64_t       time,
                          SecurityAction action) const noexcept
{
    SecuritySubject subject;
    subject.type = type;
    subject.feature = value;
    subject.action = action;
    SecuritySubject prepared = prepare_subject(subject);
    for (auto &rule : rules_) {
        if (rule.matches(prepared, time)) {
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
    SecuritySubject subject;
    subject.type = type;
    subject.feature = value;
    subject.action = action;
    SecuritySubject prepared = prepare_subject(subject);
    RankedRule      selected = select_rule_subject(rules_, prepared, time);
    if (!selected.rule) {
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    return *selected.rule;
}

SecurityDecision
SecurityProfile::evaluate(FeatureType    type,
                          int            value,
                          uint64_t       time,
                          SecurityAction action) const noexcept
{
    SecuritySubject subject;
    subject.type = type;
    subject.feature = value;
    subject.action = action;
    return decide(subject, time);
}

SecurityDecision
SecurityProfile::evaluate(const SecuritySubject &subject, uint64_t time) const noexcept
{
    return decide(subject, time);
}

SecurityVerdict
SecurityProfile::verdict(const SecuritySubject &subject, uint64_t time) const noexcept
{
    return decide(subject, time).verdict;
}

const SecurityRule *
SecurityProfile::find_rule(const SecuritySubject &subject, uint64_t time) const noexcept
{
    SecuritySubject prepared = prepare_subject(subject);
    RankedRule      selected = select_rule_subject(rules_, prepared, time);
    return selected.rule;
}

SecurityDecision
SecurityProfile::check(const SecuritySubject &       subject,
                       uint64_t                      time,
                       std::vector<SecurityFinding> *findings) const noexcept
{
    SecurityDecision decision = decide(subject, time);
    record_decision(decision);
    if (findings && (decision.verdict != SecurityVerdict::Allow)) {
        SecurityFinding finding = make_security_finding(prepare_subject(subject), decision);
        bool            duplicate = false;
        for (const auto &existing : *findings) {
            if ((existing.type == finding.type) && (existing.feature == finding.feature) &&
                (existing.algorithm == finding.algorithm) &&
                (existing.action == finding.action) && (existing.usage == finding.usage) &&
                (existing.verdict == finding.verdict) && (existing.origin == finding.origin) &&
                (existing.source == finding.source) && (existing.rule == finding.rule) &&
                (existing.created == finding.created)) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            findings->push_back(std::move(finding));
        }
    }
    return decision;
}

SecurityDecision
SecurityProfile::check_with_extra_rules(const SecuritySubject &          subject,
                                        uint64_t                         time,
                                        const std::vector<SecurityRule> &extra,
                                        std::vector<SecurityFinding> *findings) const noexcept
{
    if (extra.empty()) {
        return check(subject, time, findings);
    }
    std::vector<SecurityRule> combined = rules_;
    combined.insert(combined.end(), extra.begin(), extra.end());
    SecuritySubject  prepared = prepare_subject(subject);
    SecurityDecision decision;
    decision.type = prepared.type;
    decision.feature = prepared.feature;
    decision.time = time;
    decision.action = prepared.action;
    RankedRule selected = select_rule_subject(combined, prepared, time);
    if (!selected.rule) {
        decision.verdict = default_verdict_;
        decision.level = (default_verdict_ == SecurityVerdict::Deny) ?
                           SecurityLevel::Disabled :
                           SecurityLevel::Default;
        decision.matched = false;
    } else {
        const SecurityRule &rule = *selected.rule;
        decision.matched = true;
        decision.override = rule.override;
        decision.rule_verdict = rule.verdict;
        decision.verdict = rule.verdict;
        decision.level = level_from_verdict(rule.verdict, rule.level);
        decision.rule_action = rule.action;
        decision.rule_from = rule.from;
        decision.rule_until = rule.until;
        decision.origin = rule.origin;
        decision.source = rule.source;
    }
    record_decision(decision);
    if (findings && (decision.verdict != SecurityVerdict::Allow)) {
        SecurityFinding finding = make_security_finding(prepared, decision);
        bool            duplicate = false;
        for (const auto &existing : *findings) {
            if ((existing.type == finding.type) && (existing.feature == finding.feature) &&
                (existing.algorithm == finding.algorithm) &&
                (existing.action == finding.action) && (existing.verdict == finding.verdict) &&
                (existing.rule == finding.rule) && (existing.origin == finding.origin) &&
                (existing.source == finding.source)) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            findings->push_back(std::move(finding));
        }
    }
    return decision;
}

SecurityProfile::SecurityProfile(const SecurityProfile &other)
{
    *this = other;
}

SecurityProfile::SecurityProfile(SecurityProfile &&other) noexcept
{
    *this = std::move(other);
}

SecurityProfile &
SecurityProfile::operator=(const SecurityProfile &other)
{
    if (this != &other) {
        std::unique_lock<std::mutex> self_lock(decisions_mtx_, std::defer_lock);
        std::unique_lock<std::mutex> other_lock(other.decisions_mtx_, std::defer_lock);
        std::lock(self_lock, other_lock);
        rules_ = other.rules_;
        preset_rules_ = other.preset_rules_;
        decisions_ = other.decisions_;
        preset_ = other.preset_;
        preset_set_ = other.preset_set_;
        default_verdict_ = other.default_verdict_;
        eval_time_ = other.eval_time_;
    }
    return *this;
}

SecurityProfile &
SecurityProfile::operator=(SecurityProfile &&other) noexcept
{
    if (this != &other) {
        std::unique_lock<std::mutex> self_lock(decisions_mtx_, std::defer_lock);
        std::unique_lock<std::mutex> other_lock(other.decisions_mtx_, std::defer_lock);
        std::lock(self_lock, other_lock);
        rules_ = std::move(other.rules_);
        preset_rules_ = std::move(other.preset_rules_);
        decisions_ = std::move(other.decisions_);
        preset_ = other.preset_;
        preset_set_ = other.preset_set_;
        default_verdict_ = other.default_verdict_;
        eval_time_ = other.eval_time_;
    }
    return *this;
}

void
SecurityProfile::record_decision(const SecurityDecision &decision) const
{
    std::lock_guard<std::mutex> lock(decisions_mtx_);
    if (decisions_.size() >= MAX_DECISIONS) {
        decisions_.pop_front();
    }
    decisions_.push_back(decision);
}

SecurityLevel
SecurityProfile::level(FeatureType    type,
                       int            value,
                       uint64_t       time,
                       SecurityAction action) const noexcept
{
    SecuritySubject subject;
    subject.type = type;
    subject.feature = value;
    subject.action = action;
    SecurityDecision decision = check(subject, time);
    return decision.level;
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
    return default_verdict_ == SecurityVerdict::Deny ? SecurityLevel::Disabled :
                                                       SecurityLevel::Default;
};

const std::vector<SecurityRule> &
SecurityProfile::rules() const noexcept
{
    return rules_;
}

std::deque<SecurityDecision>
SecurityProfile::decisions() const noexcept
{
    std::lock_guard<std::mutex> lock(decisions_mtx_);
    return decisions_;
}

void
SecurityProfile::clear_decisions() const noexcept
{
    std::lock_guard<std::mutex> lock(decisions_mtx_);
    decisions_.clear();
}

static std::string
subject_summary(const SecuritySubject &subject)
{
    std::ostringstream out;
    out << feature_type_name(subject.type);
    if (!subject.algorithm_name.empty()) {
        out << " " << subject.algorithm_name;
    } else if (subject.feature >= 0) {
        const char *name = nullptr;
        switch (subject.type) {
        case FeatureType::Hash:
            name = registry::name_by_id(registry::AlgType::Hash,
                                        static_cast<unsigned>(subject.feature));
            break;
        case FeatureType::Cipher:
            name = registry::name_by_id(registry::AlgType::SymmetricCipher,
                                        static_cast<unsigned>(subject.feature));
            break;
        case FeatureType::PublicKey:
            name = registry::pk_name_by_id(subject.feature);
            break;
        case FeatureType::Aead:
            name = registry::name_by_id(registry::AlgType::Aead,
                                        static_cast<unsigned>(subject.feature));
            break;
        default:
            break;
        }
        if (name) {
            out << " " << name;
        }
    }
    if (subject.action != SecurityAction::Any) {
        out << " action=" << security_action_name(subject.action);
    }
    if (subject.usage != SecurityUsage::Any) {
        out << " usage=" << security_usage_name(subject.usage);
    }
    if (subject.bits) {
        out << " bits=" << subject.bits;
    }
    if (subject.strength_set) {
        out << " strength=" << subject.strength;
    }
    if (subject.curve) {
        out << " curve=" << subject.curve;
    }
    if (subject.key_version) {
        out << " version=" << (int) subject.key_version;
    }
    if (subject.pqc_category) {
        out << " pqc_category=" << (int) subject.pqc_category;
    }
    if (subject.integrity != IntegrityMode::Any) {
        out << " integrity=" << integrity_mode_name(subject.integrity);
    }
    if (subject.seipd_version) {
        out << " seipd_version=" << (int) subject.seipd_version;
    }
    if (subject.s2k_type != 0xFF) {
        out << " s2k_type=" << s2k_type_name(subject.s2k_type);
    }
    if (subject.s2k_iterations) {
        out << " s2k_iterations=" << subject.s2k_iterations;
    }
    if (subject.created) {
        out << " created=" << subject.created;
    }
    if (subject.key_usage != KeyUsage::Any) {
        out << " key_usage=" << key_usage_name(subject.key_usage);
    }
    return out.str();
}

SecurityDecision
check_hash_subject(const SecurityProfile &       profile,
                   pgp_hash_alg_t                halg,
                   SecurityAction                action,
                   SecurityUsage                 usage,
                   uint64_t                      time,
                   uint64_t                      created,
                   std::vector<SecurityFinding> *findings)
{
    SecuritySubject subject;
    subject.type = FeatureType::Hash;
    subject.feature = static_cast<int>(halg);
    subject.action = action;
    subject.usage = usage;
    subject.created = created;
    return profile.check(subject, time, findings);
}

SecurityDecision
check_cipher_subject(const SecurityProfile &       profile,
                     pgp_symm_alg_t                alg,
                     SecurityAction                action,
                     uint64_t                      time,
                     std::vector<SecurityFinding> *findings)
{
    SecuritySubject subject;
    subject.type = FeatureType::Cipher;
    subject.feature = static_cast<int>(alg);
    subject.action = action;
    return profile.check(subject, time, findings);
}

SecurityDecision
check_s2k_subject(const SecurityProfile &       profile,
                  int                           s2k_type,
                  uint64_t                      s2k_iterations,
                  SecurityAction                action,
                  uint64_t                      time,
                  std::vector<SecurityFinding> *findings)
{
    SecuritySubject subject;
    subject.type = FeatureType::S2k;
    subject.action = action;
    subject.s2k_type = static_cast<uint8_t>(s2k_type);
    subject.s2k_iterations = s2k_iterations;
    return profile.check(subject, time, findings);
}

SecurityVerdict
check_public_key_subject(const SecurityProfile &       profile,
                         pgp_pubkey_alg_t              alg,
                         uint32_t                      bits,
                         pgp_curve_t                   curve,
                         uint8_t                       version,
                         SecurityAction                action,
                         uint64_t                      time,
                         std::vector<SecurityFinding> *findings)
{
    SecuritySubject subject;
    subject.type = FeatureType::PublicKey;
    subject.feature = static_cast<int>(alg);
    subject.bits = bits;
    subject.curve = static_cast<int16_t>(curve);
    subject.key_version = version;
    subject.action = action;
    normalize_security_subject(subject);
    SecurityDecision               decision = profile.check(subject, time, findings);
    SecurityVerdict                worst = decision.verdict;
    const rnp::CompositeComponent *components = nullptr;
    size_t comp_count = composite_components(subject.algorithm_name.c_str(), components);
    for (size_t i = 0; i < comp_count; i++) {
        const auto &    comp = components[i];
        SecuritySubject cs;
        cs.type = FeatureType::PublicKey;
        cs.feature = comp.feature;
        cs.bits = comp.bits;
        cs.curve = static_cast<int16_t>(comp.curve);
        cs.key_version = version;
        cs.action = action;
        cs.algorithm_name = comp.name;
        SecurityDecision cd = profile.check(cs, time, findings);
        if (security_verdict_rank(cd.verdict) > security_verdict_rank(worst)) {
            worst = cd.verdict;
        }
    }
    return worst;
}

std::string
security_rule_summary(const SecurityRule &rule)
{
    std::ostringstream out;
    out << feature_type_name(rule.type) << " ";
    if (rule.feature >= 0) {
        const char *name = nullptr;
        switch (rule.type) {
        case FeatureType::Hash:
            name = registry::name_by_id(registry::AlgType::Hash,
                                        static_cast<unsigned>(rule.feature));
            break;
        case FeatureType::Cipher:
            name = registry::name_by_id(registry::AlgType::SymmetricCipher,
                                        static_cast<unsigned>(rule.feature));
            break;
        case FeatureType::PublicKey:
            name = registry::pk_name_by_id(rule.feature);
            break;
        case FeatureType::Aead:
            name = registry::name_by_id(registry::AlgType::Aead,
                                        static_cast<unsigned>(rule.feature));
            break;
        default:
            break;
        }
        out << (name ? name : "unknown");
    } else {
        out << "*";
    }
    out << " action=" << security_action_name(rule.action)
        << " verdict=" << security_verdict_name(rule.verdict)
        << " level=" << security_level_name(rule.level) << " from=" << rule.from;
    if (rule.until) {
        out << " until=" << rule.until;
    }
    out << " override=" << (rule.override ? "yes" : "no");
    if (rule.locked) {
        out << " locked=yes";
    }
    if (rule.min_bits) {
        out << " min_bits=" << rule.min_bits;
    }
    if (rule.max_bits) {
        out << " max_bits=" << rule.max_bits;
    }
    if (rule.bits_lt) {
        out << " bits_lt=" << rule.bits_lt;
    }
    if (rule.bits_gt) {
        out << " bits_gt=" << rule.bits_gt;
    }
    if (rule.min_strength) {
        out << " min_strength=" << rule.min_strength;
    }
    if (rule.max_strength) {
        out << " max_strength=" << rule.max_strength;
    }
    if (rule.curve) {
        out << " curve=" << rule.curve;
    }
    if (rule.key_version) {
        out << " version=" << (int) rule.key_version;
    }
    if (rule.pqc_category != 0xFF) {
        out << " pqc_category=" << (int) rule.pqc_category;
    }
    if (rule.pqc_class != PqcClass::Any) {
        out << " pqc_class=" << pqc_class_name(rule.pqc_class);
    }
    if (rule.usage != SecurityUsage::Any) {
        out << " usage=" << security_usage_name(rule.usage);
    }
    if (rule.key_usage != KeyUsage::Any) {
        out << " key_usage=" << key_usage_name(rule.key_usage);
    }
    if (rule.integrity != IntegrityMode::Any) {
        out << " integrity=" << integrity_mode_name(rule.integrity);
    }
    if (rule.seipd_version) {
        out << " seipd_version=" << (int) rule.seipd_version;
    }
    if (rule.s2k_type != 0xFF) {
        out << " s2k_type=" << s2k_type_name(rule.s2k_type);
    }
    if (rule.min_s2k_iterations) {
        out << " min_s2k_iterations=" << rule.min_s2k_iterations;
    }
    if (rule.max_s2k_iterations) {
        out << " max_s2k_iterations=" << rule.max_s2k_iterations;
    }
    if (rule.created_before) {
        out << " created_before=" << rule.created_before;
    }
    if (rule.created_after) {
        out << " created_after=" << rule.created_after;
    }
    return out.str();
}

SecurityFinding
make_security_finding(const SecuritySubject &subject, const SecurityDecision &decision)
{
    SecurityFinding finding;
    finding.type = subject.type;
    finding.feature = subject.feature;
    finding.algorithm = subject.algorithm_name;
    finding.action = subject.action;
    finding.usage = subject.usage;
    finding.created = subject.created;
    finding.verdict = decision.verdict;
    finding.matched = decision.matched;
    finding.override_rule = decision.override;
    finding.rule_action = decision.rule_action;
    finding.rule_from = decision.rule_from;
    finding.rule_until = decision.rule_until;
    finding.origin = decision.origin;
    finding.source = decision.source;
    finding.subject = subject_summary(subject);
    if (decision.matched) {
        std::ostringstream rule;
        rule << finding.subject << " -> " << security_verdict_name(decision.verdict)
             << " (origin=" << rule_origin_name(decision.origin) << ")";
        finding.rule = rule.str();
    } else {
        finding.rule = "no matching rule (default verdict " +
                       std::string(security_verdict_name(decision.verdict)) + ")";
    }
    return finding;
}

SecurityProfile
compile_security_profile(BuiltinProfile profile)
{
    SecurityProfile           result;
    std::vector<SecurityRule> rules;
    if (profile != BuiltinProfile::None) {
        if (!append_builtin_profile_rules(rules, profile, RuleOrigin::Builtin, true)) {
            return result;
        }
    }
    for (const auto &rule : rules) {
        result.add_rule(rule);
    }
    return result;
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
    try {
        load_environment_security_policies(profile);
    } catch (...) {
        rnp::backend_finish(prov_state_);
        throw;
    }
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
