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
#include <deque>
#include <mutex>
#include <string>
#include <vector>
#include <unordered_map>
#include "repgp/repgp_def.h"
#include "crypto/rng.h"
#include "sec_profile_defs.hpp"

namespace rnp {

/** Map alternate public-key identifiers (RSA Sign-Only/Encrypt-Only, ElGamal
 *  Encrypt-Or-Sign) to the canonical family identifier. */
int canonical_security_feature(FeatureType type, int feature) noexcept;

struct SecurityRule {
    FeatureType     type{FeatureType::Any};
    int             feature{-1}; /* -1 = any algorithm of `type` */
    SecurityLevel   level{SecurityLevel::Default};
    SecurityVerdict verdict{SecurityVerdict::Allow};
    uint64_t        from{0};
    uint64_t        until{0}; /* 0 = no upper bound */
    bool            override{false};
    bool            locked{false}; /* system policy rule that lower layers cannot relax */
    SecurityAction  action{SecurityAction::Any};
    RuleOrigin      origin{RuleOrigin::Builtin};
    std::string     source; /* profile name, option, env var, policy path or API */

    /* Attribute predicates (v2 policy files). Zero/Any means no predicate. */
    uint32_t      min_bits{0};        /* requirement: bits < min_bits matches */
    uint32_t      max_bits{0};        /* requirement: bits > max_bits matches */
    uint32_t      bits_lt{0};         /* literal: bits < value matches */
    uint32_t      bits_gt{0};         /* literal: bits > value matches */
    uint32_t      min_strength{0};    /* requirement: strength < value matches */
    uint32_t      max_strength{0};    /* requirement: strength > value matches */
    int           curve{0};           /* pgp_curve_t; 0 = any */
    uint8_t       key_version{0};     /* 0 = any */
    uint8_t       pqc_category{0xFF}; /* 0xFF = any */
    PqcClass      pqc_class{PqcClass::Any};
    SecurityUsage usage{SecurityUsage::Any};
    KeyUsage      key_usage{KeyUsage::Any};
    IntegrityMode integrity{IntegrityMode::Any};
    uint8_t       seipd_version{0}; /* 0 = any */
    uint8_t       s2k_type{0xFF};   /* 0xFF = any */
    uint64_t      min_s2k_iterations{0};
    uint64_t      max_s2k_iterations{0};
    uint64_t      created_before{0}; /* subject.created < value */
    uint64_t      created_after{0};  /* subject.created >= value (or unknown) */

    SecurityRule(FeatureType    ftype,
                 int            fval,
                 SecurityLevel  flevel,
                 uint64_t       ffrom = 0,
                 SecurityAction faction = SecurityAction::Any);

    bool operator==(const SecurityRule &src) const;
    bool operator!=(const SecurityRule &src) const;

    /** Whether the rule matches the legacy (type, feature, time, action)
     *  lookup with no subject attributes. */
    bool matches(FeatureType    ftype,
                 int            fval,
                 uint64_t       ftime,
                 SecurityAction faction) const noexcept;
    /** Whether the rule matches the subject descriptor at `time`. */
    bool matches(const SecuritySubject &subject, uint64_t time) const noexcept;

    /** Number of matched concrete facets (specificity). */
    int specificity(const SecuritySubject &subject) const noexcept;
    /** Whether the rule has any attribute predicate. */
    bool has_attribute_predicates() const noexcept;
};

/** Result of evaluating the security profile for the given subject.
 *  Captures the firing rule and its origin alongside the effective verdict. */
struct SecurityDecision {
    FeatureType     type;
    int             feature;
    uint64_t        time;
    SecurityAction  action;
    SecurityLevel   level; /* legacy effective level (warn maps to Default) */
    SecurityVerdict verdict;
    SecurityVerdict rule_verdict;
    bool            matched;
    bool            override;
    SecurityAction  rule_action;
    uint64_t        rule_from;
    uint64_t        rule_until;
    RuleOrigin      origin;
    std::string     source;

    SecurityDecision()
        : type(FeatureType::Hash), feature(0), time(0), action(SecurityAction::Any),
          level(SecurityLevel::Default), verdict(SecurityVerdict::Allow),
          rule_verdict(SecurityVerdict::Allow), matched(false), override(false),
          rule_action(SecurityAction::Any), rule_from(0), rule_until(0),
          origin(RuleOrigin::Builtin)
    {
    }
};

/** One finding attached to an operation or signature result: a subject that
 *  was evaluated with a warn or deny verdict. */
struct SecurityFinding {
    FeatureType     type{FeatureType::Any};
    int             feature{-1};
    std::string     algorithm;
    SecurityAction  action{SecurityAction::Any};
    SecurityUsage   usage{SecurityUsage::Any};
    uint64_t        created{0};
    SecurityVerdict verdict{SecurityVerdict::Warn};
    bool            matched{false};
    bool            override_rule{false};
    SecurityAction  rule_action{SecurityAction::Any};
    uint64_t        rule_from{0};
    uint64_t        rule_until{0};
    RuleOrigin      origin{RuleOrigin::Builtin};
    std::string     source;
    std::string     rule;    /* human-readable firing rule */
    std::string     subject; /* human-readable subject descriptor */
};

/** Build a finding from an evaluated subject and its decision. */
SecurityFinding make_security_finding(const SecuritySubject & subject,
                                      const SecurityDecision &decision);

/** Human-readable description of a rule (predicates, verdict, origin fields). */
std::string security_rule_summary(const SecurityRule &rule);

/** Named algorithm-policy presets applied through rnp_ffi_set_security_preset(). */
enum class SecurityPreset : uint8_t {
    Classical = 0, /* post-quantum public-key algorithms disabled */
    Hybrid = 1,    /* classical and post-quantum algorithms allowed */
    PqOnly = 2,    /* classical public-key algorithms disabled */
    DeVs = 3,      /* BSI TR-03116-4 OpenPGP compliance profile */
};

class SecurityProfile {
  private:
    std::vector<SecurityRule> rules_;
    std::vector<SecurityRule> preset_rules_;
    /* Recent decisions, recorded by level()/hash_level() for explain and
     * diagnostics. Bounded so long verification loops cannot grow it without
     * limit. Mutable because decisions are taken from const contexts. */
    mutable std::deque<SecurityDecision> decisions_;
    mutable std::mutex                   decisions_mtx_;
    static const size_t                  MAX_DECISIONS = 4096;

    void record_decision(const SecurityDecision &decision) const;

    SecurityPreset preset_{SecurityPreset::Hybrid};
    bool           preset_set_{false};

    SecurityVerdict        default_verdict_{SecurityVerdict::Allow};
    SecurityEvaluationTime eval_time_{SecurityEvaluationTime::OperationTime};

    SecurityDecision decide(const SecuritySubject &subject, uint64_t time) const noexcept;

  public:
    SecurityProfile() = default;
    SecurityProfile(const SecurityProfile &other);
    SecurityProfile(SecurityProfile &&other) noexcept;
    SecurityProfile &operator=(const SecurityProfile &other);
    SecurityProfile &operator=(SecurityProfile &&other) noexcept;

    size_t        size() const noexcept;
    SecurityRule &add_rule(const SecurityRule &rule);
    SecurityRule &add_rule(SecurityRule &&rule);
    bool          del_rule(const SecurityRule &rule);
    bool          set_preset(SecurityPreset preset,
                             RuleOrigin     origin = RuleOrigin::AdminSet,
                             const char *   source = nullptr);
    /** Apply a composable named policy ("default", "fips", "no-pq", "pq-only",
     *  "classical", "hybrid"; terms joined with '+', for example
     *  "default+no-pq"). Returns false with `error` when a name is unknown. */
    bool apply_named_policy(const std::string &names,
                            RuleOrigin         origin,
                            const char *       source,
                            std::string &      error);
    /** Name of the last preset applied through set_preset(), or nullptr when no
     *  preset call has been made on this profile. */
    const char *preset_name() const noexcept;
    bool        has_preset() const noexcept;
    void        clear_rules(FeatureType type, int feature);
    void        clear_rules(FeatureType type);
    void        clear_rules();

    /** Default verdict when no rule matches (the allowlist/first-match mode).
     *  Allow (the default) is the open-by-default denylist mode. */
    void            set_default_verdict(SecurityVerdict verdict) noexcept;
    SecurityVerdict default_verdict() const noexcept;
    /** Profile option controlling which time rule windows use. */
    void                   set_evaluation_time(SecurityEvaluationTime mode) noexcept;
    SecurityEvaluationTime evaluation_time_mode() const noexcept;
    /** Effective evaluation time for a subject with `created` creation time. */
    uint64_t evaluation_time(uint64_t operation_time, uint64_t created) const noexcept;

    bool                has_rule(FeatureType    type,
                                 int            value,
                                 uint64_t       time,
                                 SecurityAction action = SecurityAction::Any) const noexcept;
    const SecurityRule &get_rule(FeatureType    type,
                                 int            value,
                                 uint64_t       time,
                                 SecurityAction action = SecurityAction::Any) const;
    SecurityLevel       hash_level(pgp_hash_alg_t hash,
                                   uint64_t       time,
                                   SecurityAction action = SecurityAction::Any) const noexcept;
    SecurityLevel       level(FeatureType    type,
                              int            value,
                              uint64_t       time,
                              SecurityAction action = SecurityAction::Any) const noexcept;
    /** Evaluate the profile without recording a decision (legacy lookup). */
    SecurityDecision evaluate(FeatureType    type,
                              int            value,
                              uint64_t       time,
                              SecurityAction action = SecurityAction::Any) const noexcept;
    /** Evaluate the profile for a subject descriptor without recording a
     *  decision. Pure: the same subject and time always yield the same
     *  result. */
    SecurityDecision evaluate(const SecuritySubject &subject, uint64_t time) const noexcept;
    /** Return the firing rule for a subject (or nullptr when none matches).
     *  The pointed-to rule stays valid while the profile is not modified. */
    const SecurityRule *find_rule(const SecuritySubject &subject,
                                  uint64_t               time) const noexcept;
    /** Evaluate the subject and record the decision in the decision log;
     *  when `findings` is non-null and the verdict is not Allow, append the
     *  corresponding finding (deduplicated). */
    SecurityDecision check(const SecuritySubject &       subject,
                           uint64_t                      time,
                           std::vector<SecurityFinding> *findings = nullptr) const noexcept;
    /** Like check(), but evaluates with operation-scoped extra rules (for
     *  example the verify allow_unprotected override) on top of the profile
     *  rules. */
    SecurityDecision check_with_extra_rules(
      const SecuritySubject &          subject,
      uint64_t                         time,
      const std::vector<SecurityRule> &extra,
      std::vector<SecurityFinding> *   findings = nullptr) const noexcept;
    SecurityVerdict verdict(const SecuritySubject &subject, uint64_t time) const noexcept;
    SecurityLevel   def_level() const;
    const std::vector<SecurityRule> &rules() const noexcept;
    std::deque<SecurityDecision>     decisions() const noexcept;
    void                             clear_decisions() const noexcept;
};

/** Evaluate a hash subject (with its use/action and optional creation time),
 *  recording the decision and appending a finding when the verdict is not
 *  Allow. */
SecurityDecision check_hash_subject(const SecurityProfile &       profile,
                                    pgp_hash_alg_t                halg,
                                    SecurityAction                action,
                                    SecurityUsage                 usage,
                                    uint64_t                      time,
                                    uint64_t                      created = 0,
                                    std::vector<SecurityFinding> *findings = nullptr);

/** Evaluate a symmetric cipher subject. */
SecurityDecision check_cipher_subject(const SecurityProfile &       profile,
                                      pgp_symm_alg_t                alg,
                                      SecurityAction                action,
                                      uint64_t                      time,
                                      std::vector<SecurityFinding> *findings = nullptr);

/** Evaluate a string-to-key (S2K) mechanism subject: the specifier (numeric
 *  pgp_s2k_specifier_t value) and, for iterated-and-salted S2K, the decoded
 *  iteration count. */
SecurityDecision check_s2k_subject(const SecurityProfile &       profile,
                                   int                           s2k_type,
                                   uint64_t                      s2k_iterations,
                                   SecurityAction                action,
                                   uint64_t                      time,
                                   std::vector<SecurityFinding> *findings = nullptr);

/** Evaluate a public-key subject and, for a composite algorithm, both
 *  components. Every evaluated subject is recorded and produces a finding
 *  when its verdict is not Allow. Returns the weakest verdict (deny > warn >
 *  allow). */
SecurityVerdict check_public_key_subject(const SecurityProfile &       profile,
                                         pgp_pubkey_alg_t              alg,
                                         uint32_t                      bits,
                                         pgp_curve_t                   curve,
                                         uint8_t                       version,
                                         SecurityAction                action,
                                         uint64_t                      time,
                                         std::vector<SecurityFinding> *findings = nullptr);

/** Shipped policy status of a registry algorithm name, derived from the
 *  built-in default profile definition. */
enum class ShippedPolicyStatus : uint8_t { Default, Deprecated, Insecure };

/** Compile a built-in profile definition into a SecurityProfile. */
SecurityProfile compile_security_profile(BuiltinProfile profile);

/** Append the rules of a built-in profile, overriding their origin, source
 *  and locked flag. Used by the system crypto-policy loader and named
 *  policies to add built-in rows as admin-controlled rules. */
bool append_builtin_profile_rules_for(std::vector<SecurityRule> &out,
                                      BuiltinProfile             id,
                                      RuleOrigin                 origin,
                                      const char *               source,
                                      bool                       include_base,
                                      bool                       locked = false);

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
        if (!builtin_profile_chain_contains(BuiltinProfile::Default, row.profile) ||
            !row.algorithm) {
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
        if (!builtin_profile_chain_contains(BuiltinProfile::Fips, row.profile) ||
            !row.algorithm) {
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
