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

/** Parse a declarative policy JSON document.
 *
 *  The document is validated completely before returning any rules, so a
 *  failed parse never leaves a partial rule set. Rules are tagged with
 *  `origin` and `source`.
 *
 *  @return RNP_SUCCESS, RNP_ERROR_BAD_FORMAT for a JSON syntax/shape error,
 *          or RNP_ERROR_BAD_PARAMETERS for an invalid or unknown rule.
 */
rnp_result_t parse_security_policy_json(const std::string &        json,
                                        RuleOrigin                 origin,
                                        const std::string &        source,
                                        std::vector<SecurityRule> &rules,
                                        std::string &              error);

/** Load and parse a declarative policy file. */
rnp_result_t load_security_policy_file(const std::string &        path,
                                       RuleOrigin                 origin,
                                       std::vector<SecurityRule> &rules,
                                       std::string &              error);

/** Parse a policy operation name ("sign", "verify", "encrypt", "decrypt",
 *  "generate-key", and the key/data specific variants). */
bool parse_policy_operation(const std::string &operation,
                            SecurityAction &   action,
                            std::string &      canonical);

/** Resolve an algorithm registry name to its feature type and internal id. */
bool resolve_policy_algorithm(const std::string &algorithm,
                              FeatureType &      type,
                              int &              value,
                              std::string &      canonical);

/** Produce the text report for `--explain-policy` / rnp_explain_security_policy. */
bool explain_security_policy(const SecurityProfile &profile,
                             uint64_t               time,
                             const std::string &    operation,
                             const std::string &    algorithm,
                             std::string &          report,
                             std::string &          error);

/** Load rules from RNP_SECURITY_POLICY_FILE and RNP_SECURITY_POLICY into
 *  `profile` with the Environment origin. Throws rnp_exception with a
 *  descriptive message if a configured policy is invalid. */
void load_environment_security_policies(SecurityProfile &profile);

/** Last error from an environment policy load (empty when none). */
const std::string &last_security_policy_error() noexcept;

} // namespace rnp

#endif // RNP_SEC_POLICY_HPP_
