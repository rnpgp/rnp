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

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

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

const registry::AlgInfo *
find_policy_algorithm(const std::string &name)
{
    const registry::AlgInfo *info = registry::find(name.c_str());
    if (info) {
        return info;
    }
    size_t                   count = 0;
    const registry::AlgInfo *algs = registry::algorithms(&count);
    for (size_t i = 0; i < count; i++) {
        if (str_case_eq(algs[i].name, name.c_str())) {
            return &algs[i];
        }
    }
    return NULL;
}

bool
alg_type_to_feature(registry::AlgType atype, FeatureType &type) noexcept
{
    switch (atype) {
    case registry::AlgType::Hash:
        type = FeatureType::Hash;
        return true;
    case registry::AlgType::SymmetricCipher:
        type = FeatureType::Cipher;
        return true;
    case registry::AlgType::PublicKey:
    case registry::AlgType::Kem:
        type = FeatureType::PublicKey;
        return true;
    case registry::AlgType::Aead:
        return false;
    }
    return false;
}

int
feature_value_for_algorithm(const registry::AlgInfo &info) noexcept
{
    int feature = registry::primary_id(info);
    if ((info.type == registry::AlgType::PublicKey || info.type == registry::AlgType::Kem) &&
        (feature == 0) && (strcmp(info.name, RNP_ALGNAME_PERSISTENT_SYMMETRIC) == 0)) {
        feature = PGP_PKA_PERSISTENT_SYMMETRIC;
    }
    return feature;
}

const char *
algorithm_name_for_feature(FeatureType type, int feature)
{
    switch (type) {
    case FeatureType::Hash:
        return registry::name_by_id(registry::AlgType::Hash, static_cast<unsigned>(feature));
    case FeatureType::Cipher:
        return registry::name_by_id(registry::AlgType::SymmetricCipher,
                                    static_cast<unsigned>(feature));
    case FeatureType::PublicKey:
        return registry::pk_name_by_id(static_cast<unsigned>(feature));
    }
    return NULL;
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

} // namespace

rnp_result_t
parse_security_policy_json(const std::string &        json_text,
                           RuleOrigin                 origin,
                           const std::string &        source,
                           std::vector<SecurityRule> &rules,
                           std::string &              error)
{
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
    for (auto it = doc.begin(); it != doc.end(); ++it) {
        if ((it.key() != "version") && (it.key() != "rules")) {
            error = "unknown top-level field '" + it.key() + "'";
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    if (doc.count("version")) {
        uint64_t version = 0;
        if (!get_uint_field(doc["version"], version) || (version != 1)) {
            error = "unsupported policy version (expected 1)";
            return RNP_ERROR_BAD_PARAMETERS;
        }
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

    std::vector<SecurityRule> parsed;
    size_t                    index = 0;
    for (const auto &item : json_rules) {
        index++;
        std::string prefix = "rule " + std::to_string(index) + ": ";
        if (!item.is_object()) {
            error = prefix + "rule must be a JSON object";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        for (auto it = item.begin(); it != item.end(); ++it) {
            const std::string &key = it.key();
            if ((key != "type") && (key != "algorithm") && (key != "action") &&
                (key != "level") && (key != "from") && (key != "override")) {
                error = prefix + "unknown field '" + key + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
        if (!item.count("algorithm") || !item["algorithm"].is_string() ||
            item["algorithm"].get_ref<const std::string &>().empty()) {
            error = prefix + "missing or invalid 'algorithm'";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        const std::string &      alg_name = item["algorithm"].get_ref<const std::string &>();
        const registry::AlgInfo *info = find_policy_algorithm(alg_name);
        if (!info) {
            error = prefix + "unknown algorithm '" + alg_name + "'";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        FeatureType alg_type;
        if (!alg_type_to_feature(info->type, alg_type)) {
            error = prefix + "algorithm '" + alg_name + "' cannot be used in a security rule";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (item.count("type")) {
            if (!item["type"].is_string()) {
                error = prefix + "'type' must be a string";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            const std::string &type_name = item["type"].get_ref<const std::string &>();
            FeatureType        declared;
            if (!parse_feature_type(type_name.c_str(), declared)) {
                error = prefix + "unknown type '" + type_name + "'";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (declared != alg_type) {
                error = prefix + "type '" + type_name + "' does not match algorithm '" +
                        alg_name + "'";
                return RNP_ERROR_BAD_PARAMETERS;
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
        if (!item.count("level") || !item["level"].is_string()) {
            error = prefix + "missing or invalid 'level'";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        SecurityLevel      level = SecurityLevel::Default;
        const std::string &level_name = item["level"].get_ref<const std::string &>();
        if (!parse_security_level(level_name.c_str(), level)) {
            error = prefix + "unknown level '" + level_name + "'";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        uint64_t from = 0;
        if (item.count("from") && !get_uint_field(item["from"], from)) {
            error = prefix + "'from' must be a non-negative integer";
            return RNP_ERROR_BAD_PARAMETERS;
        }
        bool is_override = false;
        if (item.count("override")) {
            if (!item["override"].is_boolean()) {
                error = prefix + "'override' must be a boolean";
                return RNP_ERROR_BAD_PARAMETERS;
            }
            is_override = item["override"].get<bool>();
        }
        SecurityRule rule(alg_type, feature_value_for_algorithm(*info), level, from, action);
        rule.override = is_override;
        rule.origin = origin;
        rule.source = source;
        parsed.push_back(rule);
    }
    rules.insert(rules.end(), parsed.begin(), parsed.end());
    return RNP_SUCCESS;
}

rnp_result_t
load_security_policy_file(const std::string &        path,
                          RuleOrigin                 origin,
                          std::vector<SecurityRule> &rules,
                          std::string &              error)
{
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
    rnp_result_t ret = parse_security_policy_json(contents, origin, path, rules, error);
    if (ret) {
        error = "policy file '" + path + "': " + error;
    }
    return ret;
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
    const registry::AlgInfo *info = find_policy_algorithm(algorithm);
    if (!info || !alg_type_to_feature(info->type, type)) {
        return false;
    }
    value = feature_value_for_algorithm(*info);
    canonical = info->name;
    return true;
}

namespace {

struct ExplainRow {
    FeatureType    type;
    std::string    algorithm;
    SecurityAction action;
    SecurityLevel  level;
    uint64_t       from;
    bool           override;
    RuleOrigin     origin;
    std::string    source;
    int            canonical_feature;
};

bool
explain_row_less(const ExplainRow &a, const ExplainRow &b)
{
    if (a.type != b.type) {
        return static_cast<int>(a.type) < static_cast<int>(b.type);
    }
    if (a.algorithm != b.algorithm) {
        return a.algorithm < b.algorithm;
    }
    if (a.action != b.action) {
        return static_cast<int>(a.action) < static_cast<int>(b.action);
    }
    if (a.from != b.from) {
        return a.from < b.from;
    }
    if (a.level != b.level) {
        return static_cast<int>(a.level) < static_cast<int>(b.level);
    }
    if (a.origin != b.origin) {
        return static_cast<int>(a.origin) < static_cast<int>(b.origin);
    }
    if (a.source != b.source) {
        return a.source < b.source;
    }
    return a.override < b.override;
}

const char *
source_or_dash(const std::string &source)
{
    return source.empty() ? "-" : source.c_str();
}

void
append_rule_line(std::ostringstream &out,
                 const char *        indent,
                 FeatureType         type,
                 const std::string & algorithm,
                 SecurityAction      action,
                 SecurityLevel       level,
                 uint64_t            from,
                 bool                override,
                 RuleOrigin          origin,
                 const std::string & source)
{
    out << indent << feature_type_name(type) << " " << algorithm
        << " action=" << security_action_name(action)
        << " level=" << security_level_name(level) << " from=" << from
        << " override=" << (override ? "yes" : "no") << " origin=" << rule_origin_name(origin)
        << " source=" << source_or_dash(source);
}

} // namespace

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
    std::ostringstream out;
    out << "operation: " << canonical_operation << "\n";
    out << "time: " << time << "\n";
    if (!algorithm.empty()) {
        FeatureType alg_type;
        int         alg_value = 0;
        std::string canonical_alg;
        if (!resolve_policy_algorithm(algorithm, alg_type, alg_value, canonical_alg)) {
            error = "unknown algorithm '" + algorithm + "'";
            return false;
        }
        SecurityDecision decision = profile.evaluate(alg_type, alg_value, time, action);
        out << "algorithm: " << canonical_alg << "\n";
        out << "type: " << feature_type_name(alg_type) << "\n";
        out << "decision: "
            << ((decision.level == SecurityLevel::Default) ? "allowed" : "rejected") << "\n";
        out << "level: " << security_level_name(decision.level) << "\n";
        if (decision.matched) {
            out << "rule: " << feature_type_name(alg_type) << " " << canonical_alg
                << " action=" << security_action_name(decision.rule_action)
                << " level=" << security_level_name(decision.level)
                << " from=" << decision.rule_from
                << " override=" << (decision.override ? "yes" : "no") << "\n";
            out << "origin: " << rule_origin_name(decision.origin) << "\n";
            out << "source: " << source_or_dash(decision.source) << "\n";
        } else {
            out << "rule: none\n";
            out << "origin: none\n";
            out << "source: none\n";
        }
        report = out.str();
        return true;
    }

    std::vector<ExplainRow> rows;
    std::set<std::string>   seen;
    for (const auto &rule : profile.rules()) {
        if (rule.from > time) {
            continue;
        }
        if ((rule.action != SecurityAction::Any) && (rule.action != action)) {
            continue;
        }
        int         canonical_feature = canonical_security_feature(rule.type, rule.feature);
        const char *alg_name = algorithm_name_for_feature(rule.type, canonical_feature);
        std::string alg = alg_name ? alg_name : "unknown";
        std::ostringstream key;
        key << static_cast<int>(rule.type) << "|" << canonical_feature << "|"
            << static_cast<int>(rule.action) << "|" << static_cast<int>(rule.level) << "|"
            << rule.from << "|" << (rule.override ? 1 : 0) << "|"
            << static_cast<int>(rule.origin) << "|" << rule.source;
        if (!seen.insert(key.str()).second) {
            continue;
        }
        ExplainRow row;
        row.type = rule.type;
        row.algorithm = alg;
        row.action = rule.action;
        row.level = rule.level;
        row.from = rule.from;
        row.override = rule.override;
        row.origin = rule.origin;
        row.source = rule.source;
        row.canonical_feature = canonical_feature;
        rows.push_back(row);
    }
    std::sort(rows.begin(), rows.end(), explain_row_less);
    out << "rules in effect:\n";
    if (rows.empty()) {
        out << "  (none)\n";
    }
    for (const auto &row : rows) {
        append_rule_line(out,
                         "  ",
                         row.type,
                         row.algorithm,
                         row.action,
                         row.level,
                         row.from,
                         row.override,
                         row.origin,
                         row.source);
        out << "\n";
    }
    report = out.str();
    return true;
}

void
load_environment_security_policies(SecurityProfile &profile)
{
    last_policy_error.clear();
    std::string path;
    if (getenv_utf8("RNP_SECURITY_POLICY_FILE", path) && !trim_copy(path).empty()) {
        std::vector<SecurityRule> rules;
        std::string               error;
        rnp_result_t              ret =
          load_security_policy_file(trim_copy(path), RuleOrigin::Environment, rules, error);
        if (ret) {
            error = "RNP_SECURITY_POLICY_FILE: " + error;
            last_policy_error = error;
            RNP_LOG("%s", error.c_str());
            throw rnp_exception(static_cast<rnp_result_t>(ret), error);
        }
        for (const auto &rule : rules) {
            profile.add_rule(rule);
        }
    }
    std::string value;
    if (getenv_utf8("RNP_SECURITY_POLICY", value) && !trim_copy(value).empty()) {
        value = trim_copy(value);
        std::vector<SecurityRule> rules;
        std::string               error;
        rnp_result_t              ret;
        if (!value.empty() && (value[0] == '{')) {
            ret = parse_security_policy_json(
              value, RuleOrigin::Environment, "RNP_SECURITY_POLICY", rules, error);
        } else {
            ret = load_security_policy_file(value, RuleOrigin::Environment, rules, error);
        }
        if (ret) {
            error = "RNP_SECURITY_POLICY: " + error;
            last_policy_error = error;
            RNP_LOG("%s", error.c_str());
            throw rnp_exception(static_cast<rnp_result_t>(ret), error);
        }
        for (const auto &rule : rules) {
            profile.add_rule(rule);
        }
    }
}

} // namespace rnp
