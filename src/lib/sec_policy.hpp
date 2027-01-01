/*-
 * Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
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
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/** @file
 *  @brief Declarative security policy files and policy explanation.
 */

#ifndef RNP_SEC_POLICY_HPP_
#define RNP_SEC_POLICY_HPP_

#include <string>
#include <vector>
#include "rnp/rnp.h"
#include "sec_profile.hpp"

namespace rnp {

/** Parsed declarative policy: rules plus the profile-level options the
 *  document sets (default verdict, evaluation time) and the names skipped
 *  through the forward-compatibility ignore list. */
struct ParsedSecurityPolicy {
    std::vector<SecurityRule> rules;
    bool                      has_default_verdict{false};
    SecurityVerdict           default_verdict{SecurityVerdict::Allow};
    bool                      has_eval_time{false};
    SecurityEvaluationTime    eval_time{SecurityEvaluationTime::OperationTime};
    std::vector<std::string>  ignored;
};

/** Parse a declarative policy JSON document.
 *
 *  The document is validated completely before returning any rules, so a
 *  failed parse never leaves a partial rule set. Rules are tagged with
 *  `origin` and `source`. Version 1 documents keep their original grammar;
 *  version 2 adds attribute predicates, verdicts, `until`, the profile-level
 *  `default_verdict` / `evaluation_time` options and the `ignore` list.
 *
 *  @return RNP_SUCCESS, RNP_ERROR_BAD_FORMAT for a JSON syntax/shape error,
 *          or RNP_ERROR_BAD_PARAMETERS for an invalid or unknown rule.
 */
rnp_result_t parse_security_policy_json(const std::string &   json,
                                        RuleOrigin            origin,
                                        const std::string &   source,
                                        ParsedSecurityPolicy &parsed,
                                        std::string &         error);

/** Legacy rules-only overload (the profile-level options are ignored). */
rnp_result_t parse_security_policy_json(const std::string &        json,
                                        RuleOrigin                 origin,
                                        const std::string &        source,
                                        std::vector<SecurityRule> &rules,
                                        std::string &              error);

/** Load and parse a declarative policy file. */
rnp_result_t load_security_policy_file(const std::string &   path,
                                       RuleOrigin            origin,
                                       ParsedSecurityPolicy &parsed,
                                       std::string &         error);

/** Legacy rules-only overload. */
rnp_result_t load_security_policy_file(const std::string &        path,
                                       RuleOrigin                 origin,
                                       std::vector<SecurityRule> &rules,
                                       std::string &              error);

/** Parse a system crypto-policy configuration file (documented in
 *  docs/security.adoc). Line-oriented `key = value` format with profile,
 *  locked, min_strength and allow/deny lists. Rules carry `origin`, the
 *  file path as source and the locked flag. */
rnp_result_t parse_system_crypto_policy_text(const std::string &        text,
                                             const std::string &        source,
                                             RuleOrigin                 origin,
                                             std::vector<SecurityRule> &rules,
                                             std::string &              error);

/** Load and parse a system crypto-policy configuration file. */
rnp_result_t load_system_crypto_policy_file(const std::string &        path,
                                            RuleOrigin                 origin,
                                            std::vector<SecurityRule> &rules,
                                            std::string &              error);

/** Apply parsed profile-level options and rules to a profile. */
void apply_parsed_security_policy(SecurityProfile &           profile,
                                  const ParsedSecurityPolicy &parsed);

/** Parse a curve name (for example "NIST P-256", "brainpoolP384r1",
 *  "Ed25519", "Curve448") to its internal curve id. */
bool parse_policy_curve_name(const std::string &name, int &curve);

/** Display name of an internal curve id. */
const char *policy_curve_display_name(int curve);

/** Parse a policy operation name ("sign", "verify", "encrypt", "decrypt",
 *  "generate-key", and the key/data specific variants). */
bool parse_policy_operation(const std::string &operation,
                            SecurityAction &   action,
                            std::string &      canonical);

/** Resolve an algorithm registry name (or a composite component / strength
 *  algorithm name) to its feature type and internal id. */
bool resolve_policy_algorithm(const std::string &algorithm,
                              FeatureType &      type,
                              int &              value,
                              std::string &      canonical);

/** Fill the algorithm feature/name of a subject descriptor from a name. */
bool resolve_policy_subject_algorithm(const std::string &algorithm,
                                      SecuritySubject &  subject,
                                      std::string &      canonical);

/** Produce the text report for `--explain-policy` / rnp_explain_security_policy. */
bool explain_security_policy(const SecurityProfile &profile,
                             uint64_t               time,
                             const std::string &    operation,
                             const std::string &    algorithm,
                             std::string &          report,
                             std::string &          error);

/** Explain the decision for a full subject descriptor (operation and subject
 *  attributes such as key bits, curve, usage, integrity mode, S2K type). */
bool explain_security_policy_subject(const SecurityProfile &profile,
                                     uint64_t               time,
                                     const std::string &    operation,
                                     SecuritySubject &      subject,
                                     std::string &          report,
                                     std::string &          error);

/** Load rules from the system-wide policy file, the per-user policy file,
 *  RNP_SECURITY_POLICY_FILE and RNP_SECURITY_POLICY into `profile` in
 *  deterministic layer order. Throws rnp_exception with a descriptive message
 *  if a configured policy is invalid. */
void load_environment_security_policies(SecurityProfile &profile);

/** Load rules from RNP_SECURITY_POLICY_FILE and RNP_SECURITY_POLICY into
 *  `profile` with the Environment origin (compatibility wrapper; also loads
 *  the layered system and per-user policy files). */
void load_environment_security_policy_vars(SecurityProfile &profile);

/** Last error from an environment policy load (empty when none). */
const std::string &last_security_policy_error() noexcept;

} // namespace rnp

#endif // RNP_SEC_POLICY_HPP_
