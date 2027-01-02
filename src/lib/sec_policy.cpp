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

#include "sec_policy.hpp"
#include "sec_strength.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <map>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "config.h"
#include "crypto/alg_registry.h"
#include "env-utils.h"
#include "file-utils.h"
#include "logging.h"
#include "str-utils.h"
#include "types.h"

namespace rnp {

namespace {

const size_t MAX_POLICY_FILE_SIZE = 1024 * 1024;

thread_local std::string last_policy_error;

} // namespace

const std::string &
last_security_policy_error() noexcept
{
    return last_policy_error;
}

namespace {

std::string
normalize_name(const std::string &value)
{
    std::string out;
    for (unsigned char c : value) {
        if (std::isalnum(c)) {
            out.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    return out;
}

bool
get_uint_field(const nlohmann::ordered_json &value, uint64_t &result)
{
    if (value.is_number_unsigned()) {
        result = value.get<uint64_t>();
        return true;
    }
    if (value.is_number_integer()) {
        int64_t signed_value = value.get<int64_t>();
        if (signed_value < 0) {
            return false;
        }
        result = static_cast<uint64_t>(signed_value);
        return true;
    }
    return false;
}

const std::string &
kind_name_for_error(const nlohmann::ordered_json &item)
{
    static const std::string empty;
    if (item.count("type") && item["type"].is_string()) {
        return item["type"].get_ref<const std::string &>();
    }
    if (item.count("kind") && item["kind"].is_string()) {
        return item["kind"].get_ref<const std::string &>();
    }
    return empty;
}

bool
get_u32_field(const nlohmann::ordered_json &value, uint32_t &result)
{
    uint64_t u64 = 0;
    if (!get_uint_field(value, u64) || (u64 > UINT32_MAX)) {
        return false;
    }
    result = static_cast<uint32_t>(u64);
    return true;
}

std::string
trim_copy(const std::string &value)
{
    size_t start = 0;
    while ((start < value.size()) && ((value[start] == ' ') || (value[start] == '\t') ||
                                      (value[start] == '\r') || (value[start] == '\n'))) {
        start++;
    }
    size_t end = value.size();
    while ((end > start) && ((value[end - 1] == ' ') || (value[end - 1] == '\t') ||
                             (value[end - 1] == '\r') || (value[end - 1] == '\n'))) {
        end--;
    }
    return value.substr(start, end - start);
}

bool
parse_policy_curve(const std::string &name, int &curve)
{
    std::string norm = normalize_name(name);
    static const struct {
        const char *norm;
        int         id;
    } curves[] = {
      {"nistp256", PGP_CURVE_NIST_P_256},
      {"p256", PGP_CURVE_NIST_P_256},
      {"secp256r1", PGP_CURVE_NIST_P_256},
      {"prime256v1", PGP_CURVE_NIST_P_256},
      {"nistp384", PGP_CURVE_NIST_P_384},
      {"p384", PGP_CURVE_NIST_P_384},
      {"secp384r1", PGP_CURVE_NIST_P_384},
      {"nistp521", PGP_CURVE_NIST_P_521},
      {"p521", PGP_CURVE_NIST_P_521},
      {"secp521r1", PGP_CURVE_NIST_P_521},
      {"ed25519", PGP_CURVE_ED25519},
      {"curve25519", PGP_CURVE_25519},
      {"x25519", PGP_CURVE_25519},
      {"brainpool256r1", PGP_CURVE_BP256},
      {"brainpoolp256r1", PGP_CURVE_BP256},
      {"brainpool384r1", PGP_CURVE_BP384},
      {"brainpoolp384r1", PGP_CURVE_BP384},
      {"brainpool512r1", PGP_CURVE_BP512},
      {"brainpoolp512r1", PGP_CURVE_BP512},
      {"secp256k1", PGP_CURVE_P256K1},
      {"sm2p256", PGP_CURVE_SM2_P_256},
      {"sm2", PGP_CURVE_SM2_P_256},
      {"ed448", SEC_CURVE_ED448},
      {"curve448", SEC_CURVE_448},
      {"x448", SEC_CURVE_448},
    };
    for (const auto &entry : curves) {
        if (norm == entry.norm) {
            curve = entry.id;
            return true;
        }
    }
    return false;
}

const char *
policy_curve_name(int curve)
{
    switch (curve) {
    case PGP_CURVE_NIST_P_256:
        return "NIST P-256";
    case PGP_CURVE_NIST_P_384:
        return "NIST P-384";
    case PGP_CURVE_NIST_P_521:
        return "NIST P-521";
    case PGP_CURVE_ED25519:
        return "Ed25519";
    case PGP_CURVE_25519:
        return "Curve25519";
    case PGP_CURVE_BP256:
        return "brainpoolP256r1";
    case PGP_CURVE_BP384:
        return "brainpoolP384r1";
    case PGP_CURVE_BP512:
        return "brainpoolP512r1";
    case PGP_CURVE_P256K1:
        return "secp256k1";
    case PGP_CURVE_SM2_P_256:
        return "SM2 P-256";
    case SEC_CURVE_ED448:
        return "Ed448";
    case SEC_CURVE_448:
        return "Curve448";
    default:
        return "unknown";
    }
}

} // namespace

bool
parse_policy_curve_name(const std::string &name, int &curve)
{
    return parse_policy_curve(name, curve);
}

const char *
policy_curve_display_name(int curve)
{
    return policy_curve_name(curve);
}

rnp_result_t
parse_security_policy_json(const std::string &   json_text,
                           RuleOrigin            origin,
                           const std::string &   source,
                           ParsedSecurityPolicy &parsed,
                           std::string &         error)
{
    parsed = ParsedSecurityPolicy();
    nlohmann::ordered_json doc;
    try {
        doc = nlohmann::ordered_json::parse(json_text);
    } catch (const std::exception &e) {
        error = std::string("invalid JSON: ") + e.what();
        return RNP_ERROR_BAD_FORMAT;
    }
    if (!doc.is_object()) {
        error = "policy must be a JSON object";
        return RNP_ERROR_BAD_FORMAT;
    }
    uint64_t version = 1;
    if (doc.count("version")) {
        if (!get_uint_field(doc["version"], version) || ((version != 1) && (version != 2))) {
            error = "unsupported policy version (expected 1 or 2)";
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    const bool v2 = version >= 2;

    std::set<std::string> ignored_fields;
    std::set<std::string> ignored_algorithms;
    if (doc.count("ignore")) {
        if (!v2) {
            error = "unknown top-level field 'ignore'";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        const auto &ign = doc["ignore"];
        if (ign.is_array()) {
            for (const auto &item : ign) {
                if (!item.is_string()) {
                    error = "'ignore' entries must be strings";
                    return RNP_ERROR_BAD_PARAMETERS;
                }
                ignored_fields.insert(item.get_ref<const std::string &>());
            }
        } else if (ign.is_object()) {
            for (auto it = ign.begin(); it != ign.end(); ++it) {
                if ((it.key() != "fields") && (it.key() != "algorithms")) {
                    error = "unknown field in 'ignore': '" + it.key() + "'";
                    return RNP_ERROR_BAD_PARAMETERS;
                }
                if (!it.value().is_array()) {
                    error = "'ignore." + it.key() + "' must be an array of strings";
                    return RNP_ERROR_BAD_PARAMETERS;
                }
                for (const auto &item : it.value()) {
                    if (!item.is_string()) {
                        error = "'ignore." + it.key() + "' entries must be strings";
                        return RNP_ERROR_BAD_PARAMETERS;
                    }
                    if (it.key() == "fields") {
                        ignored_fields.insert(item.get_ref<const std::string &>());
                    } else {
                        ignored_algorithms.insert(item.get_ref<const std::string &>());
                    }
                }
            }
        } else {
            error = "'ignore' must be an array or an object";
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }

    for (auto it = doc.begin(); it != doc.end(); ++it) {
        const std::string &key = it.key();
        if ((key == "version") || (key == "rules")) {
            continue;
        }
        if (v2 &&
            ((key == "default_verdict") || (key == "evaluation_time") || (key == "ignore"))) {
            continue;
        }
        if (v2 && ignored_fields.count(key)) {
            parsed.ignored.push_back(key);
            continue;
        }
        error = "unknown top-level field '" + key + "'";
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (v2 && doc.count("default_verdict")) {
        if (!doc["default_verdict"].is_string()) {
            error = "'default_verdict' must be a string";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        const std::string &name = doc["default_verdict"].get_ref<const std::string &>();
        if (!parse_security_verdict(name.c_str(), parsed.default_verdict)) {
            error = "unknown default_verdict '" + name + "'";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        parsed.has_default_verdict = true;
    }
    if (v2 && doc.count("evaluation_time")) {
        if (!doc["evaluation_time"].is_string()) {
            error = "'evaluation_time' must be a string";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        const std::string &name = doc["evaluation_time"].get_ref<const std::string &>();
        if (!parse_security_eval_time(name.c_str(), parsed.eval_time)) {
            error = "unknown evaluation_time '" + name + "' (expected operation or creation)";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        parsed.has_eval_time = true;
    }
    if (!doc.count("rules")) {
        error = "missing 'rules' array";
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const auto &json_rules = doc["rules"];
    if (!json_rules.is_array()) {
        error = "'rules' must be an array";
        return RNP_ERROR_BAD_PARAMETERS;
    }

    auto field_allowed_v1 = [](const std::string &key) {
        return (key == "type") || (key == "algorithm") || (key == "action") ||
               (key == "level") || (key == "from") || (key == "override");
    };
    auto field_allowed_v2 = [&field_allowed_v1](const std::string &key) {
        return field_allowed_v1(key) || (key == "verdict") || (key == "until") ||
               (key == "min_bits") || (key == "max_bits") || (key == "bits_lt") ||
               (key == "bits_gt") || (key == "bits_le") || (key == "bits_ge") ||
               (key == "min_strength") || (key == "max_strength") || (key == "curve") ||
               (key == "version") || (key == "pqc_category") || (key == "pqc_class") ||
               (key == "kind") || (key == "mode") || (key == "usage") ||
               (key == "key_usage") || (key == "integrity") || (key == "seipd_version") ||
               (key == "s2k_type") || (key == "min_s2k_iterations") ||
               (key == "max_s2k_iterations") || (key == "created_before") ||
               (key == "created_after");
    };

    std::vector<SecurityRule> rules;
    size_t                    index = 0;
    for (const auto &item : json_rules) {
        index++;
        std::string prefix = "rule " + std::to_string(index) + ": ";
        if (!item.is_object()) {
            error = prefix + "rule must be a JSON object";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        bool skip_rule = false;
        for (auto it = item.begin(); it != item.end(); ++it) {
            const std::string &key = it.key();
            if (v2 ? field_allowed_v2(key) : field_allowed_v1(key)) {
                continue;
            }
            if (v2 && ignored_fields.count(key)) {
                parsed.ignored.push_back(prefix + "field " + key);
                continue;
            }
            error = prefix + "unknown field '" + key + "'";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (item.count("algorithm")) {
            if (!item["algorithm"].is_string() ||
                item["algorithm"].get_ref<const std::string &>().empty()) {
                error = prefix + "missing or invalid 'algorithm'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        } else if (!v2) {
            error = prefix + "missing or invalid 'algorithm'";
            return RNP_ERROR_BAD_PARAMETERS;
        }

        const std::string *alg_name = nullptr;
        if (item.count("algorithm")) {
            alg_name = &item["algorithm"].get_ref<const std::string &>();
        }
        FeatureType alg_type = FeatureType::Any;
        int         alg_value = -1;
        std::string canonical_alg;
        if (alg_name) {
            if (!resolve_policy_algorithm(*alg_name, alg_type, alg_value, canonical_alg)) {
                if (v2 && ignored_algorithms.count(*alg_name)) {
                    parsed.ignored.push_back(prefix + "algorithm " + *alg_name);
                    continue;
                }
                error = prefix + "unknown algorithm '" + *alg_name + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }

        FeatureType rule_type = alg_type;
        FeatureType declared_type = FeatureType::Any;
        bool        has_declared = false;
        if (item.count("kind")) {
            if (!item["kind"].is_string()) {
                error = prefix + "'kind' must be a string";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            const std::string &kind_name = item["kind"].get_ref<const std::string &>();
            if (!parse_feature_type(kind_name.c_str(), declared_type)) {
                error = prefix + "unknown kind '" + kind_name + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            has_declared = true;
        }
        int           s2k_from_type = -1;
        IntegrityMode integrity_from_type = IntegrityMode::Any;
        if (item.count("type")) {
            if (!item["type"].is_string()) {
                error = prefix + "'type' must be a string";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            const std::string &type_name = item["type"].get_ref<const std::string &>();
            FeatureType        parsed_type;
            if (parse_feature_type(type_name.c_str(), parsed_type)) {
                if (has_declared && (declared_type != FeatureType::Any) &&
                    (parsed_type != FeatureType::Any) && (parsed_type != declared_type)) {
                    error = prefix + "'kind' and 'type' disagree";
                    return RNP_ERROR_BAD_PARAMETERS;
                }
                if (!has_declared) {
                    declared_type = parsed_type;
                    has_declared = true;
                }
            } else if (v2 && has_declared && (declared_type == FeatureType::S2k)) {
                if (!parse_s2k_type(type_name.c_str(), s2k_from_type)) {
                    error = prefix + "unknown type '" + type_name + "'";
                    return RNP_ERROR_BAD_PARAMETERS;
                }
            } else if (v2 && has_declared && (declared_type == FeatureType::Integrity)) {
                if (!parse_integrity_mode(type_name.c_str(), integrity_from_type) ||
                    (integrity_from_type == IntegrityMode::Any)) {
                    error = prefix + "unknown type '" + type_name + "'";
                    return RNP_ERROR_BAD_PARAMETERS;
                }
            } else {
                error = prefix + "unknown type '" + type_name + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (has_declared) {
            if (alg_name) {
                if ((declared_type != FeatureType::Any) && (declared_type != alg_type)) {
                    error = prefix + "type '" + kind_name_for_error(item) +
                            "' does not match algorithm '" + *alg_name + "'";
                    return RNP_ERROR_BAD_PARAMETERS;
                }
            } else {
                rule_type = declared_type;
            }
        }

        SecurityAction action = SecurityAction::Any;
        if (item.count("action")) {
            if (!item["action"].is_string()) {
                error = prefix + "'action' must be a string";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            const std::string &action_name = item["action"].get_ref<const std::string &>();
            if (!parse_security_action(action_name.c_str(), action)) {
                error = prefix + "unknown action '" + action_name + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }

        bool            has_level = item.count("level") > 0;
        bool            has_verdict = v2 && item.count("verdict") > 0;
        SecurityLevel   level = SecurityLevel::Insecure;
        SecurityVerdict verdict = SecurityVerdict::Deny;
        if (has_level) {
            if (!item["level"].is_string()) {
                error = prefix + "missing or invalid 'level'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            const std::string &level_name = item["level"].get_ref<const std::string &>();
            if (!parse_security_level(level_name.c_str(), level)) {
                error = prefix + "unknown level '" + level_name + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (has_verdict) {
            if (!item["verdict"].is_string()) {
                error = prefix + "'verdict' must be a string";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            const std::string &verdict_name = item["verdict"].get_ref<const std::string &>();
            if (!parse_security_verdict(verdict_name.c_str(), verdict)) {
                error = prefix + "unknown verdict '" + verdict_name + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (!has_level && !has_verdict) {
            error = prefix + "missing or invalid 'level'";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (has_level && has_verdict) {
            bool consistent = true;
            if ((level == SecurityLevel::Default) && (verdict != SecurityVerdict::Allow)) {
                consistent = false;
            }
            if ((level == SecurityLevel::Disabled) && (verdict != SecurityVerdict::Deny)) {
                consistent = false;
            }
            if ((level == SecurityLevel::Insecure) && (verdict == SecurityVerdict::Allow)) {
                consistent = false;
            }
            if (!consistent) {
                error = prefix + "verdict '" + security_verdict_name(verdict) +
                        "' is inconsistent with level '" + security_level_name(level) + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (!has_level && has_verdict) {
            switch (verdict) {
            case SecurityVerdict::Allow:
                level = SecurityLevel::Default;
                break;
            case SecurityVerdict::Warn:
            case SecurityVerdict::Deny:
                level = SecurityLevel::Insecure;
                break;
            }
        }
        if (!has_verdict) {
            verdict = verdict_from_level(level);
        }

        uint64_t from = 0;
        if (item.count("from") && !get_uint_field(item["from"], from)) {
            error = prefix + "'from' must be a non-negative integer";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        uint64_t until = 0;
        if (item.count("until")) {
            if (!v2) {
                error = prefix + "unknown field 'until'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (!get_uint_field(item["until"], until)) {
                error = prefix + "'until' must be a non-negative integer";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (until && (until <= from)) {
                error = prefix + "'until' must be greater than 'from'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        bool is_override = false;
        if (item.count("override")) {
            if (!item["override"].is_boolean()) {
                error = prefix + "'override' must be a boolean";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            is_override = item["override"].get<bool>();
        }

        SecurityRule rule(rule_type, alg_value, level, from, action);
        rule.verdict = verdict;
        rule.until = until;
        rule.override = is_override;
        rule.origin = origin;
        rule.source = source;
        if (s2k_from_type >= 0) {
            rule.s2k_type = static_cast<uint8_t>(s2k_from_type);
        }
        if (integrity_from_type != IntegrityMode::Any) {
            rule.integrity = integrity_from_type;
        }

        auto get_opt_u32 = [&](const char *field, uint32_t &value) -> bool {
            if (!item.count(field)) {
                return true;
            }
            if (!get_u32_field(item[field], value)) {
                error = prefix + "'" + field + "' must be a non-negative integer";
                return false;
            }
            return true;
        };
        auto get_opt_u64 = [&](const char *field, uint64_t &value) -> bool {
            if (!item.count(field)) {
                return true;
            }
            if (!get_uint_field(item[field], value)) {
                error = prefix + "'" + field + "' must be a non-negative integer";
                return false;
            }
            return true;
        };
        auto get_opt_str = [&](const char *field, std::string &value) -> bool {
            if (!item.count(field)) {
                return true;
            }
            if (!item[field].is_string()) {
                error = prefix + "'" + std::string(field) + "' must be a string";
                return false;
            }
            value = item[field].get_ref<const std::string &>();
            return true;
        };

        if (!get_opt_u32("min_bits", rule.min_bits) ||
            !get_opt_u32("max_bits", rule.max_bits) || !get_opt_u32("bits_lt", rule.bits_lt) ||
            !get_opt_u32("bits_gt", rule.bits_gt) ||
            !get_opt_u32("min_strength", rule.min_strength) ||
            !get_opt_u32("max_strength", rule.max_strength) ||
            !get_opt_u64("min_s2k_iterations", rule.min_s2k_iterations) ||
            !get_opt_u64("max_s2k_iterations", rule.max_s2k_iterations) ||
            !get_opt_u64("created_before", rule.created_before) ||
            !get_opt_u64("created_after", rule.created_after)) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        uint32_t tmp = 0;
        if (v2 && item.count("bits_le")) {
            if (!get_u32_field(item["bits_le"], tmp)) {
                error = prefix + "'bits_le' must be a non-negative integer";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            rule.max_bits = tmp;
        }
        if (v2 && item.count("bits_ge")) {
            if (!get_u32_field(item["bits_ge"], tmp)) {
                error = prefix + "'bits_ge' must be a non-negative integer";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            rule.min_bits = tmp;
        }
        if (item.count("curve")) {
            std::string curve_str;
            if (!get_opt_str("curve", curve_str)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (!parse_policy_curve(curve_str, rule.curve)) {
                error = prefix + "unknown curve '" + curve_str + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (item.count("version")) {
            uint32_t v = 0;
            if (!get_u32_field(item["version"], v) || ((v != 4) && (v != 6))) {
                error = prefix + "'version' must be 4 or 6";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            rule.key_version = static_cast<uint8_t>(v);
        }
        if (item.count("pqc_category")) {
            uint32_t v = 0;
            if (!get_u32_field(item["pqc_category"], v) || (v > 5)) {
                error = prefix + "'pqc_category' must be between 0 and 5";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            rule.pqc_category = static_cast<uint8_t>(v);
        }
        if (item.count("seipd_version")) {
            uint32_t v = 0;
            if (!get_u32_field(item["seipd_version"], v) || ((v != 1) && (v != 2))) {
                error = prefix + "'seipd_version' must be 1 or 2";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            rule.seipd_version = static_cast<uint8_t>(v);
        }
        if (item.count("pqc_class")) {
            std::string s;
            if (!get_opt_str("pqc_class", s)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (!parse_pqc_class(s.c_str(), rule.pqc_class)) {
                error = prefix + "unknown pqc_class '" + s + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (item.count("usage")) {
            std::string s;
            if (!get_opt_str("usage", s)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (!parse_security_usage(s.c_str(), rule.usage)) {
                error = prefix + "unknown usage '" + s + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (item.count("key_usage")) {
            std::string s;
            if (!get_opt_str("key_usage", s)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (!parse_key_usage(s.c_str(), rule.key_usage)) {
                error = prefix + "unknown key_usage '" + s + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (item.count("integrity")) {
            std::string s;
            if (!get_opt_str("integrity", s)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (!parse_integrity_mode(s.c_str(), rule.integrity) ||
                (rule.integrity == IntegrityMode::Any)) {
                error = prefix + "unknown integrity mode '" + s + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (item.count("mode")) {
            std::string s;
            if (!get_opt_str("mode", s)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            IntegrityMode mode = IntegrityMode::Any;
            if (!parse_integrity_mode(s.c_str(), mode) || (mode == IntegrityMode::Any)) {
                error = prefix + "unknown mode '" + s + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            rule.integrity = mode;
        }
        if (item.count("s2k_type")) {
            std::string s;
            if (!get_opt_str("s2k_type", s)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            int s2k = 0;
            if (!parse_s2k_type(s.c_str(), s2k)) {
                error = prefix + "unknown s2k_type '" + s + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            rule.s2k_type = static_cast<uint8_t>(s2k);
        }
        if (!skip_rule) {
            rules.push_back(rule);
        }
    }
    parsed.rules.insert(parsed.rules.end(), rules.begin(), rules.end());
    return RNP_SUCCESS;
}

rnp_result_t
parse_security_policy_json(const std::string &        json,
                           RuleOrigin                 origin,
                           const std::string &        source,
                           std::vector<SecurityRule> &rules,
                           std::string &              error)
{
    ParsedSecurityPolicy parsed;
    rnp_result_t         ret = parse_security_policy_json(json, origin, source, parsed, error);
    if (ret) {
        return ret;
    }
    rules.insert(rules.end(), parsed.rules.begin(), parsed.rules.end());
    return RNP_SUCCESS;
}

rnp_result_t
load_security_policy_file(const std::string &   path,
                          RuleOrigin            origin,
                          ParsedSecurityPolicy &parsed,
                          std::string &         error)
{
    parsed = ParsedSecurityPolicy();
    if (path.empty()) {
        error = "policy file path is empty";
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* The path comes from the caller or the operator-set policy environment
     * variables: it is configuration, not untrusted message data; the warning
     * is suppressed. */
    FILE *fp;
    // codeql[cpp/path-injection]
    fp = rnp_fopen(path.c_str(), "rb");
    if (!fp) {
        error = "cannot open policy file '" + path + "'";
        return RNP_ERROR_READ;
    }
    std::string contents;
    char        buf[4096];
    size_t      read = 0;
    while ((read = fread(buf, 1, sizeof(buf), fp)) > 0) {
        contents.append(buf, read);
        if (contents.size() > MAX_POLICY_FILE_SIZE) {
            fclose(fp);
            error = "policy file '" + path + "' is too large";
            return RNP_ERROR_BAD_FORMAT;
        }
    }
    bool read_error = ferror(fp) != 0;
    fclose(fp);
    if (read_error) {
        error = "cannot read policy file '" + path + "'";
        return RNP_ERROR_READ;
    }
    rnp_result_t ret = parse_security_policy_json(contents, origin, path, parsed, error);
    if (ret) {
        error = "policy file '" + path + "': " + error;
    }
    return ret;
}

rnp_result_t
load_security_policy_file(const std::string &        path,
                          RuleOrigin                 origin,
                          std::vector<SecurityRule> &rules,
                          std::string &              error)
{
    ParsedSecurityPolicy parsed;
    rnp_result_t         ret = load_security_policy_file(path, origin, parsed, error);
    if (ret) {
        return ret;
    }
    rules.insert(rules.end(), parsed.rules.begin(), parsed.rules.end());
    return RNP_SUCCESS;
}

namespace {

struct SystemPolicyConfig {
    std::vector<std::string> profiles;
    bool                     locked{true};
    bool                     has_min_strength{false};
    uint32_t                 min_strength{0};
    /* category -> values */
    std::map<std::string, std::vector<std::string>> allow;
    std::map<std::string, std::vector<std::string>> deny;
};

std::string
normalize_policy_key(const std::string &value)
{
    std::string out;
    for (unsigned char c : value) {
        if (c == '_') {
            out.push_back('-');
        } else if (std::isalnum(c)) {
            out.push_back(static_cast<char>(std::tolower(c)));
        } else if ((c == '-') || (c == ' ')) {
            out.push_back('-');
        }
    }
    return out;
}

bool
parse_bool_value(const std::string &value, bool &result)
{
    std::string v = normalize_name(value);
    if ((v == "true") || (v == "yes") || (v == "on") || (v == "1")) {
        result = true;
        return true;
    }
    if ((v == "false") || (v == "no") || (v == "off") || (v == "0")) {
        result = false;
        return true;
    }
    return false;
}

std::vector<std::string> split_policy_values(const std::string &value);

std::vector<std::string>
split_curve_policy_values(const std::string &value)
{
    if (value.find(',') != std::string::npos) {
        return split_policy_values(value);
    }
    std::string whole = trim_copy(value);
    int         curve = 0;
    if (parse_policy_curve(whole, curve)) {
        return {whole};
    }
    return split_policy_values(value);
}

std::vector<std::string>
split_policy_values(const std::string &value)
{
    std::vector<std::string> out;
    if (value.find(',') != std::string::npos) {
        size_t start = 0;
        while (start <= value.size()) {
            size_t      comma = value.find(',', start);
            std::string item = value.substr(
              start, comma == std::string::npos ? std::string::npos : comma - start);
            item = trim_copy(item);
            if (!item.empty()) {
                out.push_back(item);
            }
            if (comma == std::string::npos) {
                break;
            }
            start = comma + 1;
        }
        return out;
    }
    std::istringstream in(value);
    std::string        item;
    while (in >> item) {
        out.push_back(item);
    }
    return out;
}

bool
is_system_policy_category(const std::string &category)
{
    return (category == "hash") || (category == "cipher") || (category == "public-key") ||
           (category == "aead") || (category == "s2k") || (category == "integrity") ||
           (category == "curve");
}

struct SystemCurveEntry {
    const char *name;
    int         id;
};

const SystemCurveEntry SYSTEM_CURVES[] = {
  {"NIST P-256", PGP_CURVE_NIST_P_256},
  {"NIST P-384", PGP_CURVE_NIST_P_384},
  {"NIST P-521", PGP_CURVE_NIST_P_521},
  {"brainpoolP256r1", PGP_CURVE_BP256},
  {"brainpoolP384r1", PGP_CURVE_BP384},
  {"brainpoolP512r1", PGP_CURVE_BP512},
  {"Ed25519", PGP_CURVE_ED25519},
  {"Curve25519", PGP_CURVE_25519},
  {"X25519", PGP_CURVE_25519},
  {"Ed448", SEC_CURVE_ED448},
  {"Curve448", SEC_CURVE_448},
  {"X448", SEC_CURVE_448},
  {"secp256k1", PGP_CURVE_P256K1},
  {"SM2 P-256", PGP_CURVE_SM2_P_256},
};

SecurityRule
make_system_rule(FeatureType        type,
                 int                feature,
                 SecurityVerdict    verdict,
                 const std::string &source,
                 RuleOrigin         origin,
                 bool               locked)
{
    SecurityRule rule(type, feature, SecurityLevel::Disabled);
    rule.verdict = verdict;
    rule.origin = origin;
    rule.source = source;
    rule.locked = locked;
    return rule;
}

bool
parse_system_policy_config(const std::string & text,
                           SystemPolicyConfig &config,
                           std::string &       error)
{
    std::istringstream in(text);
    std::string        line;
    size_t             lineno = 0;
    while (std::getline(in, line)) {
        lineno++;
        size_t hash = line.find('#');
        if (hash != std::string::npos) {
            line.erase(hash);
        }
        line = trim_copy(line);
        if (line.empty()) {
            continue;
        }
        size_t eq = line.find('=');
        if (eq == std::string::npos) {
            error = "line " + std::to_string(lineno) + ": expected key = value";
            return false;
        }
        std::string key = normalize_policy_key(trim_copy(line.substr(0, eq)));
        std::string value = trim_copy(line.substr(eq + 1));
        if (key.empty() || value.empty()) {
            error = "line " + std::to_string(lineno) + ": empty key or value";
            return false;
        }
        if (key == "profile") {
            auto names = split_policy_values(value);
            config.profiles.insert(config.profiles.end(), names.begin(), names.end());
        } else if (key == "locked") {
            if (!parse_bool_value(value, config.locked)) {
                error = "line " + std::to_string(lineno) + ": invalid boolean '" + value + "'";
                return false;
            }
        } else if (key == "min-strength") {
            char *        end = nullptr;
            unsigned long parsed = std::strtoul(value.c_str(), &end, 10);
            if (!end || (*end != '\0') || !parsed || (parsed > UINT32_MAX)) {
                error =
                  "line " + std::to_string(lineno) + ": invalid min_strength '" + value + "'";
                return false;
            }
            config.has_min_strength = true;
            config.min_strength = static_cast<uint32_t>(parsed);
        } else if ((key.rfind("allow-", 0) == 0) || (key.rfind("deny-", 0) == 0)) {
            bool        allow = key.rfind("allow-", 0) == 0;
            std::string category = key.substr(allow ? 6 : 5);
            if (category == "public-key-algorithm") {
                category = "public-key";
            } else if ((category == "symmetric") || (category == "symmetric-algorithm")) {
                category = "cipher";
            } else if (category == "s2k-type") {
                category = "s2k";
            } else if (category == "integrity-mode") {
                category = "integrity";
            } else if (category == "aead-mode") {
                category = "aead";
            } else if (category == "hash-algorithm") {
                category = "hash";
            }
            if (!is_system_policy_category(category)) {
                error =
                  "line " + std::to_string(lineno) + ": unknown policy key '" + key + "'";
                return false;
            }
            auto  values = (category == "curve") ? split_curve_policy_values(value) :
                                                   split_policy_values(value);
            auto &dest = allow ? config.allow[category] : config.deny[category];
            dest.insert(dest.end(), values.begin(), values.end());
        } else {
            error = "line " + std::to_string(lineno) + ": unknown policy key '" + key + "'";
            return false;
        }
    }
    return true;
}

bool
resolve_system_category_algorithm(const std::string &category,
                                  const std::string &value,
                                  FeatureType &      type,
                                  int &              feature,
                                  std::string &      canonical)
{
    if (category == "s2k") {
        int s2k = 0;
        if (!parse_s2k_type(value.c_str(), s2k)) {
            return false;
        }
        type = FeatureType::S2k;
        feature = s2k;
        canonical = s2k_type_name(s2k);
        return true;
    }
    if (category == "integrity") {
        IntegrityMode mode = IntegrityMode::Any;
        if (!parse_integrity_mode(value.c_str(), mode) || (mode == IntegrityMode::Any)) {
            return false;
        }
        type = FeatureType::Integrity;
        feature = static_cast<int>(mode);
        canonical = integrity_mode_name(mode);
        return true;
    }
    if (category == "curve") {
        int curve = 0;
        if (!parse_policy_curve(value, curve)) {
            return false;
        }
        type = FeatureType::PublicKey;
        feature = curve;
        canonical = policy_curve_name(curve);
        return true;
    }
    FeatureType resolved_type;
    int         resolved_feature = 0;
    std::string resolved_name;
    if (!resolve_policy_algorithm(value, resolved_type, resolved_feature, resolved_name)) {
        return false;
    }
    const FeatureType expected = (category == "hash")   ? FeatureType::Hash :
                                 (category == "cipher") ? FeatureType::Cipher :
                                 (category == "aead")   ? FeatureType::Aead :
                                                          FeatureType::PublicKey;
    if (resolved_type != expected) {
        return false;
    }
    type = resolved_type;
    feature = resolved_feature;
    canonical = resolved_name;
    return true;
}

bool
build_system_policy_rules(const SystemPolicyConfig & config,
                          const std::string &        source,
                          RuleOrigin                 origin,
                          std::vector<SecurityRule> &rules,
                          std::string &              error)
{
    const bool locked = config.locked;
    for (const auto &name : config.profiles) {
        const BuiltinProfileSpec *spec = find_builtin_profile(name.c_str());
        if (!spec) {
            error = "unknown profile '" + name + "'";
            return false;
        }
        if (!append_builtin_profile_rules_for(
              rules, spec->id, origin, source.c_str(), false, locked)) {
            error = "unknown profile '" + name + "'";
            return false;
        }
    }
    if (config.has_min_strength) {
        SecurityRule rule = make_system_rule(
          FeatureType::Any, -1, SecurityVerdict::Deny, source, origin, locked);
        rule.min_strength = config.min_strength;
        rules.push_back(rule);
    }

    /* Validate every allow/deny entry first so a failed parse never leaves a
     * partial rule set. Then add deny rules, followed by allowlist
     * complement rules. */
    for (const auto &entry : config.deny) {
        const std::string &category = entry.first;
        for (const auto &value : entry.second) {
            FeatureType type;
            int         feature = 0;
            std::string canonical;
            if (!resolve_system_category_algorithm(
                  category, value, type, feature, canonical)) {
                error = "unknown " + category + " algorithm '" + value + "'";
                return false;
            }
            SecurityRule rule =
              make_system_rule(type, -1, SecurityVerdict::Deny, source, origin, locked);
            if (type == FeatureType::S2k) {
                rule.s2k_type = static_cast<uint8_t>(feature);
            } else if (type == FeatureType::Integrity) {
                rule.integrity = static_cast<IntegrityMode>(feature);
            } else if (category == "curve") {
                rule.curve = static_cast<int16_t>(feature);
            } else {
                rule.feature = feature;
            }
            rules.push_back(rule);
        }
    }

    for (const auto &entry : config.allow) {
        const std::string &   category = entry.first;
        std::set<std::string> allowed;
        for (const auto &value : entry.second) {
            FeatureType type;
            int         feature = 0;
            std::string canonical;
            if (!resolve_system_category_algorithm(
                  category, value, type, feature, canonical)) {
                error = "unknown " + category + " algorithm '" + value + "'";
                return false;
            }
            allowed.insert(normalize_name(canonical));
            allowed.insert(normalize_name(value));
        }
        if (category == "s2k") {
            for (uint8_t s2k : {S2K_TYPE_SIMPLE,
                                S2K_TYPE_SALTED,
                                S2K_TYPE_ITERATED,
                                S2K_TYPE_ARGON2,
                                S2K_TYPE_EXPERIMENTAL}) {
                if (!allowed.count(normalize_name(s2k_type_name(s2k)))) {
                    SecurityRule rule = make_system_rule(
                      FeatureType::S2k, -1, SecurityVerdict::Deny, source, origin, locked);
                    rule.s2k_type = s2k;
                    rules.push_back(rule);
                }
            }
        } else if (category == "integrity") {
            for (auto mode : {IntegrityMode::None, IntegrityMode::Mdc, IntegrityMode::Aead}) {
                if (!allowed.count(normalize_name(integrity_mode_name(mode)))) {
                    SecurityRule rule = make_system_rule(FeatureType::Integrity,
                                                         -1,
                                                         SecurityVerdict::Deny,
                                                         source,
                                                         origin,
                                                         locked);
                    rule.integrity = mode;
                    rules.push_back(rule);
                }
            }
        } else if (category == "curve") {
            std::set<int> seen;
            for (const auto &curve : SYSTEM_CURVES) {
                if (seen.count(curve.id)) {
                    continue;
                }
                seen.insert(curve.id);
                if (allowed.count(normalize_name(curve.name))) {
                    continue;
                }
                SecurityRule rule = make_system_rule(
                  FeatureType::PublicKey, -1, SecurityVerdict::Deny, source, origin, locked);
                rule.curve = static_cast<int16_t>(curve.id);
                rules.push_back(rule);
            }
        } else {
            size_t count = 0;
            auto   algs = registry::algorithms(&count);
            for (size_t i = 0; i < count; i++) {
                const auto &info = algs[i];
                if ((category == "aead") && (strcmp(info.name, "None") == 0)) {
                    continue;
                }
                const bool match =
                  (category == "hash" && info.type == registry::AlgType::Hash) ||
                  (category == "cipher" && info.type == registry::AlgType::SymmetricCipher) ||
                  (category == "aead" && info.type == registry::AlgType::Aead) ||
                  (category == "public-key" && registry::is_public_key(info.type));
                if (!match || allowed.count(normalize_name(info.name))) {
                    continue;
                }
                for (size_t c = 0; (c < registry::MAX_CODES) && info.codes[c].spec; c++) {
                    int feature = info.codes[c].code;
                    if ((category == "public-key") && (feature == 0) &&
                        (strcmp(info.name, RNP_ALGNAME_PERSISTENT_SYMMETRIC) == 0)) {
                        feature = PGP_PKA_PERSISTENT_SYMMETRIC;
                    }
                    SecurityRule rule = make_system_rule(FeatureType::PublicKey,
                                                         -1,
                                                         SecurityVerdict::Deny,
                                                         source,
                                                         origin,
                                                         locked);
                    switch (category[0]) {
                    case 'h':
                        rule.type = FeatureType::Hash;
                        break;
                    case 'c':
                        rule.type = FeatureType::Cipher;
                        break;
                    case 'a':
                        rule.type = FeatureType::Aead;
                        break;
                    default:
                        rule.type = FeatureType::PublicKey;
                        break;
                    }
                    rule.feature = feature;
                    rules.push_back(rule);
                }
            }
        }
    }
    return true;
}

} // namespace

rnp_result_t
parse_system_crypto_policy_text(const std::string &        text,
                                const std::string &        source,
                                RuleOrigin                 origin,
                                std::vector<SecurityRule> &rules,
                                std::string &              error)
{
    SystemPolicyConfig config;
    if (!parse_system_policy_config(text, config, error)) {
        return RNP_ERROR_BAD_FORMAT;
    }
    std::vector<SecurityRule> parsed;
    if (!build_system_policy_rules(config, source, origin, parsed, error)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rules.insert(rules.end(), parsed.begin(), parsed.end());
    return RNP_SUCCESS;
}

rnp_result_t
load_system_crypto_policy_file(const std::string &        path,
                               RuleOrigin                 origin,
                               std::vector<SecurityRule> &rules,
                               std::string &              error)
{
    if (path.empty()) {
        error = "system crypto-policy file path is empty";
        return RNP_ERROR_BAD_PARAMETERS;
    }
    FILE *fp;
    // codeql[cpp/path-injection]
    fp = rnp_fopen(path.c_str(), "rb");
    if (!fp) {
        error = "cannot open policy file '" + path + "'";
        return RNP_ERROR_READ;
    }
    std::string contents;
    char        buf[4096];
    size_t      read = 0;
    while ((read = fread(buf, 1, sizeof(buf), fp)) > 0) {
        contents.append(buf, read);
        if (contents.size() > MAX_POLICY_FILE_SIZE) {
            fclose(fp);
            error = "policy file '" + path + "' is too large";
            return RNP_ERROR_BAD_FORMAT;
        }
    }
    bool read_error = ferror(fp) != 0;
    fclose(fp);
    if (read_error) {
        error = "cannot read policy file '" + path + "'";
        return RNP_ERROR_READ;
    }
    rnp_result_t ret = parse_system_crypto_policy_text(contents, path, origin, rules, error);
    if (ret) {
        error = "policy file '" + path + "': " + error;
    }
    return ret;
}

void
apply_parsed_security_policy(SecurityProfile &profile, const ParsedSecurityPolicy &parsed)
{
    if (parsed.has_default_verdict) {
        profile.set_default_verdict(parsed.default_verdict);
    }
    if (parsed.has_eval_time) {
        profile.set_evaluation_time(parsed.eval_time);
    }
    for (const auto &rule : parsed.rules) {
        profile.add_rule(rule);
    }
}

bool
parse_policy_operation(const std::string &operation,
                       SecurityAction &   action,
                       std::string &      canonical)
{
    if ((operation == "sign") || (operation == "sign-data")) {
        action = SecurityAction::SignData;
        canonical = operation;
        return true;
    }
    if (operation == "sign-key") {
        action = SecurityAction::SignKey;
        canonical = operation;
        return true;
    }
    if ((operation == "verify") || (operation == "verify-data")) {
        action = SecurityAction::VerifyData;
        canonical = operation;
        return true;
    }
    if (operation == "verify-key") {
        action = SecurityAction::VerifyKey;
        canonical = operation;
        return true;
    }
    if (operation == "encrypt") {
        action = SecurityAction::Encrypt;
        canonical = operation;
        return true;
    }
    if (operation == "decrypt") {
        action = SecurityAction::Decrypt;
        canonical = operation;
        return true;
    }
    if ((operation == "generate-key") || (operation == "key-generation") ||
        (operation == "generate") || (operation == "keygen")) {
        action = SecurityAction::GenerateKey;
        canonical = "generate-key";
        return true;
    }
    return false;
}

bool
resolve_policy_algorithm(const std::string &algorithm,
                         FeatureType &      type,
                         int &              value,
                         std::string &      canonical)
{
    FeatureType resolved_type;
    std::string resolved_name;
    int feature = strength_algorithm_feature(algorithm.c_str(), resolved_type, resolved_name);
    if (!feature) {
        return false;
    }
    type = resolved_type;
    value = feature;
    canonical = resolved_name;
    return true;
}

bool
resolve_policy_subject_algorithm(const std::string &algorithm,
                                 SecuritySubject &  subject,
                                 std::string &      canonical)
{
    FeatureType type;
    int         value = 0;
    if (!resolve_policy_algorithm(algorithm, type, value, canonical)) {
        return false;
    }
    subject.type = type;
    subject.feature = value;
    subject.algorithm_name = canonical;
    return true;
}

namespace {

bool
explain_row_less(const std::string &a, const std::string &b)
{
    return a < b;
}

const char *
source_or_dash(const std::string &source)
{
    return source.empty() ? "-" : source.c_str();
}

void
append_decision_report(std::ostringstream &   out,
                       const SecurityProfile &profile,
                       uint64_t               time,
                       const std::string &    canonical_operation,
                       SecuritySubject &      subject)
{
    normalize_security_subject(subject);
    SecurityDecision    decision = profile.evaluate(subject, time);
    const SecurityRule *rule = decision.matched ? profile.find_rule(subject, time) : nullptr;
    out << "operation: " << canonical_operation << "\n";
    out << "time: " << time << "\n";
    std::string subject_text;
    if (!subject.algorithm_name.empty()) {
        subject_text =
          std::string(feature_type_name(subject.type)) + " " + subject.algorithm_name;
    } else {
        subject_text = feature_type_name(subject.type);
    }
    if (subject.bits) {
        subject_text += " bits=" + std::to_string(subject.bits);
    }
    if (subject.strength_set) {
        subject_text += " strength=" + std::to_string(subject.strength);
    }
    if (subject.curve) {
        subject_text += std::string(" curve=") + policy_curve_name(subject.curve);
    }
    if (subject.key_version) {
        subject_text += " version=" + std::to_string(subject.key_version);
    }
    if (subject.pqc_category) {
        subject_text += " pqc_category=" + std::to_string(subject.pqc_category);
    }
    if (subject.usage != SecurityUsage::Any) {
        subject_text += std::string(" usage=") + security_usage_name(subject.usage);
    }
    if (subject.integrity != IntegrityMode::Any) {
        subject_text += std::string(" integrity=") + integrity_mode_name(subject.integrity);
    }
    if (subject.seipd_version) {
        subject_text += " seipd_version=" + std::to_string(subject.seipd_version);
    }
    if (subject.s2k_type != 0xFF) {
        subject_text += std::string(" s2k_type=") + s2k_type_name(subject.s2k_type);
    }
    if (subject.s2k_iterations) {
        subject_text += " s2k_iterations=" + std::to_string(subject.s2k_iterations);
    }
    std::string context_text = subject_text;
    out << "subject: " << subject_text << "\n";
    if (!subject.algorithm_name.empty()) {
        out << "algorithm: " << subject.algorithm_name << "\n";
    }
    out << "type: " << feature_type_name(subject.type) << "\n";
    out << "decision: "
        << ((decision.verdict == SecurityVerdict::Deny) ? "rejected" : "allowed") << "\n";
    out << "verdict: " << security_verdict_name(decision.verdict) << "\n";
    out << "level: " << security_level_name(decision.level) << "\n";
    if (decision.matched) {
        out << "rule: "
            << (rule ?
                  security_rule_summary(*rule) :
                  std::string(feature_type_name(subject.type)) + " " + subject.algorithm_name)
            << "\n";
        out << "origin: " << rule_origin_name(decision.origin) << "\n";
        out << "source: " << source_or_dash(decision.source) << "\n";
    } else {
        out << "rule: none\n";
        out << "origin: none\n";
        out << "source: none\n";
    }
    (void) context_text;
}

} // namespace

bool
explain_security_policy_subject(const SecurityProfile &profile,
                                uint64_t               time,
                                const std::string &    operation,
                                SecuritySubject &      subject,
                                std::string &          report,
                                std::string &          error)
{
    SecurityAction action;
    std::string    canonical_operation;
    if (!parse_policy_operation(operation, action, canonical_operation)) {
        error = "unknown operation '" + operation +
                "'; expected sign, verify, encrypt, decrypt or generate-key";
        return false;
    }
    if (subject.action == SecurityAction::Any) {
        subject.action = action;
    } else if (subject.action != action) {
        /* the operation selects the action; the subject's action must agree */
        subject.action = action;
    }
    std::ostringstream out;
    append_decision_report(out, profile, time, canonical_operation, subject);
    report = out.str();
    return true;
}

bool
explain_security_policy(const SecurityProfile &profile,
                        uint64_t               time,
                        const std::string &    operation,
                        const std::string &    algorithm,
                        std::string &          report,
                        std::string &          error)
{
    SecurityAction action;
    std::string    canonical_operation;
    if (!parse_policy_operation(operation, action, canonical_operation)) {
        error = "unknown operation '" + operation +
                "'; expected sign, verify, encrypt, decrypt or generate-key";
        return false;
    }
    if (!algorithm.empty()) {
        SecuritySubject subject;
        subject.action = action;
        std::string canonical_alg;
        if (!resolve_policy_subject_algorithm(algorithm, subject, canonical_alg)) {
            error = "unknown algorithm '" + algorithm + "'";
            return false;
        }
        return explain_security_policy_subject(
          profile, time, operation, subject, report, error);
    }

    std::ostringstream out;
    out << "operation: " << canonical_operation << "\n";
    out << "time: " << time << "\n";
    std::set<std::string>    seen;
    std::vector<std::string> rows;
    for (const auto &rule : profile.rules()) {
        if (rule.from > time) {
            continue;
        }
        if (rule.until && (time >= rule.until)) {
            continue;
        }
        if ((rule.action != SecurityAction::Any) && (rule.action != action)) {
            continue;
        }
        std::ostringstream line;
        line << "  " << security_rule_summary(rule)
             << " origin=" << rule_origin_name(rule.origin)
             << " source=" << source_or_dash(rule.source);
        if (seen.insert(line.str()).second) {
            rows.push_back(line.str());
        }
    }
    std::sort(rows.begin(), rows.end(), explain_row_less);
    out << "rules in effect:\n";
    if (rows.empty()) {
        out << "  (none)\n";
    }
    for (const auto &row : rows) {
        out << row << "\n";
    }
    report = out.str();
    return true;
}

void
load_environment_security_policies(SecurityProfile &profile)
{
    last_policy_error.clear();

    auto load_file_layer =
      [&](const std::string &raw_path, RuleOrigin origin, bool optional = false) {
          std::string path = trim_copy(raw_path);
          if (path.empty()) {
              return;
          }
          ParsedSecurityPolicy parsed;
          std::string          error;
          rnp_result_t         ret = load_security_policy_file(path, origin, parsed, error);
          if (ret) {
              if (optional && (ret == RNP_ERROR_READ) &&
                  (error.rfind("cannot open policy file", 0) == 0)) {
                  return;
              }
              last_policy_error = error;
              RNP_LOG("%s", error.c_str());
              throw rnp_exception(static_cast<rnp_result_t>(ret), error);
          }
          apply_parsed_security_policy(profile, parsed);
      };

    /* Layer 1: system-wide policy file. RNP_SYSTEM_SECURITY_POLICY_FILE
     * overrides the compiled default path for tests and non-standard
     * installations; a missing default file is not an error. */
    std::string system_path;
    if (getenv_utf8("RNP_SYSTEM_SECURITY_POLICY_FILE", system_path) &&
        !trim_copy(system_path).empty()) {
        load_file_layer(system_path, RuleOrigin::System);
    } else {
        load_file_layer("/etc/rnp/security-policy.json", RuleOrigin::System, true);
    }

    /* Layer 1b: system crypto-policy configuration, mapped to locked System
     * rules. RNP_SYSTEM_CRYPTO_POLICY_FILE overrides the default path. */
    auto load_crypto_policy_layer = [&](const std::string &raw_path, bool optional) {
        std::string path = trim_copy(raw_path);
        if (path.empty()) {
            return;
        }
        std::vector<SecurityRule> rules;
        std::string               error;
        rnp_result_t              ret =
          load_system_crypto_policy_file(path, RuleOrigin::System, rules, error);
        if (ret) {
            if (optional && (ret == RNP_ERROR_READ) &&
                (error.rfind("cannot open policy file", 0) == 0)) {
                return;
            }
            last_policy_error = error;
            RNP_LOG("%s", error.c_str());
            throw rnp_exception(static_cast<rnp_result_t>(ret), error);
        }
        for (const auto &rule : rules) {
            profile.add_rule(rule);
        }
    };
    std::string crypto_path;
    if (getenv_utf8("RNP_SYSTEM_CRYPTO_POLICY_FILE", crypto_path) &&
        !trim_copy(crypto_path).empty()) {
        load_crypto_policy_layer(crypto_path, false);
    } else {
        load_crypto_policy_layer("/etc/rnp/system-crypto-policy.conf", true);
    }

    /* Layer 2: per-user policy file. */
    std::string user_path;
    if (getenv_utf8("RNP_USER_SECURITY_POLICY_FILE", user_path) &&
        !trim_copy(user_path).empty()) {
        load_file_layer(user_path, RuleOrigin::System);
    } else {
        std::string config_home;
        if (getenv_utf8("XDG_CONFIG_HOME", config_home) && !trim_copy(config_home).empty()) {
            user_path = trim_copy(config_home) + "/rnp/security-policy.json";
        } else {
            std::string home;
            if (getenv_utf8("HOME", home) && !trim_copy(home).empty()) {
                user_path = trim_copy(home) + "/.config/rnp/security-policy.json";
            }
        }
        if (!user_path.empty()) {
            load_file_layer(user_path, RuleOrigin::System, true);
        }
    }

    /* Layer 3: process environment policy variables. */
    std::string path;
    if (getenv_utf8("RNP_SECURITY_POLICY_FILE", path) && !trim_copy(path).empty()) {
        load_file_layer(path, RuleOrigin::Environment);
    }
    std::string value;
    if (getenv_utf8("RNP_SECURITY_POLICY", value) && !trim_copy(value).empty()) {
        value = trim_copy(value);
        ParsedSecurityPolicy parsed;
        std::string          error;
        rnp_result_t         ret;
        if (!value.empty() && (value[0] == '{')) {
            ret = parse_security_policy_json(
              value, RuleOrigin::Environment, "RNP_SECURITY_POLICY", parsed, error);
        } else {
            ret = load_security_policy_file(value, RuleOrigin::Environment, parsed, error);
        }
        if (ret) {
            error = "RNP_SECURITY_POLICY: " + error;
            last_policy_error = error;
            RNP_LOG("%s", error.c_str());
            throw rnp_exception(static_cast<rnp_result_t>(ret), error);
        }
        apply_parsed_security_policy(profile, parsed);
    }
}

void
load_environment_security_policy_vars(SecurityProfile &profile)
{
    load_environment_security_policies(profile);
}

} // namespace rnp
