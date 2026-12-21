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

#include <gtest/gtest.h>
#include <set>
#include <string>
#include <vector>
#include <cstring>
#include "crypto/alg_registry.h"
#include "rnp_tests.h"
#include "sec_profile.hpp"
#include "support.h"

static rnp::SecurityRule
make_security_rule(rnp::FeatureType    type,
                   int                 feature,
                   rnp::SecurityLevel  level,
                   uint64_t            from,
                   rnp::SecurityAction action = rnp::SecurityAction::Any,
                   bool                override = false)
{
    rnp::SecurityRule rule(type, feature, level, from, action);
    rule.override = override;
    return rule;
}

static std::vector<rnp::SecurityRule>
expected_default_rules()
{
    std::vector<rnp::SecurityRule> rules;
    rules.push_back(make_security_rule(rnp::FeatureType::Hash,
                                       PGP_HASH_SHA1,
                                       rnp::SecurityLevel::Insecure,
                                       1547856000,
                                       rnp::SecurityAction::VerifyData));
    rules.push_back(make_security_rule(rnp::FeatureType::Hash,
                                       PGP_HASH_SHA1,
                                       rnp::SecurityLevel::Insecure,
                                       1705629600,
                                       rnp::SecurityAction::VerifyKey));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_MD5, rnp::SecurityLevel::Insecure, 1325376000));
    rules.push_back(make_security_rule(rnp::FeatureType::Cipher,
                                       PGP_SA_CAST5,
                                       rnp::SecurityLevel::Insecure,
                                       1727730000,
                                       rnp::SecurityAction::Encrypt));
    rules.push_back(make_security_rule(rnp::FeatureType::Cipher,
                                       PGP_SA_TRIPLEDES,
                                       rnp::SecurityLevel::Insecure,
                                       1727730000,
                                       rnp::SecurityAction::Encrypt));
    rules.push_back(make_security_rule(rnp::FeatureType::Cipher,
                                       PGP_SA_IDEA,
                                       rnp::SecurityLevel::Insecure,
                                       1727730000,
                                       rnp::SecurityAction::Encrypt));
    rules.push_back(make_security_rule(rnp::FeatureType::Cipher,
                                       PGP_SA_BLOWFISH,
                                       rnp::SecurityLevel::Insecure,
                                       1727730000,
                                       rnp::SecurityAction::Encrypt));
#if defined(ENABLE_CRYPTO_REFRESH)
    rules.push_back(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_RIPEMD, rnp::SecurityLevel::Insecure, 1705629600));
#endif
    rules.push_back(make_security_rule(rnp::FeatureType::Hash,
                                       PGP_HASH_SHA1,
                                       rnp::SecurityLevel::Insecure,
                                       1547856000,
                                       rnp::SecurityAction::SignData));
    rules.push_back(make_security_rule(rnp::FeatureType::Hash,
                                       PGP_HASH_SHA1,
                                       rnp::SecurityLevel::Insecure,
                                       1705629600,
                                       rnp::SecurityAction::SignKey));
    for (int feature : {PGP_PKA_RSA, PGP_PKA_RSA_ENCRYPT_ONLY, PGP_PKA_RSA_SIGN_ONLY}) {
        rules.push_back(make_security_rule(rnp::FeatureType::PublicKey,
                                           feature,
                                           rnp::SecurityLevel::Insecure,
                                           0,
                                           rnp::SecurityAction::Encrypt));
    }
    for (int feature : {PGP_PKA_ELGAMAL, PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN}) {
        rules.push_back(make_security_rule(rnp::FeatureType::PublicKey,
                                           feature,
                                           rnp::SecurityLevel::Insecure,
                                           0,
                                           rnp::SecurityAction::Encrypt));
    }
    return rules;
}

static std::vector<rnp::SecurityRule>
expected_fips_rules()
{
    std::vector<rnp::SecurityRule> rules = expected_default_rules();
    rules.push_back(make_security_rule(
      rnp::FeatureType::Cipher, PGP_SA_TWOFISH, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Cipher, PGP_SA_CAST5, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Cipher, PGP_SA_IDEA, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Cipher, PGP_SA_BLOWFISH, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Cipher, PGP_SA_SM4, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Cipher, PGP_SA_TRIPLEDES, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_MD5, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_SHA1, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_RIPEMD, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_SM3, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::PublicKey, PGP_PKA_EDDSA, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::PublicKey, PGP_PKA_SM2, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(
      rnp::FeatureType::PublicKey, PGP_PKA_ELGAMAL, rnp::SecurityLevel::Disabled, 0));
    rules.push_back(make_security_rule(rnp::FeatureType::PublicKey,
                                       PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN,
                                       rnp::SecurityLevel::Disabled,
                                       0));
    rules.push_back(make_security_rule(rnp::FeatureType::PublicKey,
                                       PGP_PKA_PERSISTENT_SYMMETRIC,
                                       rnp::SecurityLevel::Disabled,
                                       0));
    return rules;
}

static void
assert_profile_rules(const rnp::SecurityProfile &          profile,
                     const std::vector<rnp::SecurityRule> &expected)
{
    assert_int_equal(profile.size(), expected.size());
    for (size_t i = 0; i < expected.size(); i++) {
        assert_true(profile.rules()[i] == expected[i]);
    }
}

TEST_F(rnp_tests, test_security_profile_compiled_rule_sets)
{
    std::vector<rnp::SecurityRule> default_rules = expected_default_rules();
    std::vector<rnp::SecurityRule> fips_rules = expected_fips_rules();

    assert_profile_rules(rnp::compile_security_profile(rnp::BuiltinProfile::Default),
                         default_rules);
    assert_profile_rules(rnp::compile_security_profile(rnp::BuiltinProfile::Fips), fips_rules);
    assert_profile_rules(rnp::compile_security_profile(rnp::BuiltinProfile::Rfc4880),
                         default_rules);
    assert_profile_rules(rnp::compile_security_profile(rnp::BuiltinProfile::Rfc9580),
                         default_rules);
    assert_profile_rules(rnp::compile_security_profile(rnp::BuiltinProfile::Rfc9980),
                         default_rules);
    assert_profile_rules(rnp::compile_security_profile(rnp::BuiltinProfile::LibrePgp),
                         default_rules);

#if defined(RNP_FIPS_MODE)
    assert_profile_rules(global_ctx.profile, fips_rules);
#else
    assert_profile_rules(global_ctx.profile, default_rules);
#endif

    /* Table sanity: every rule row resolves to a registry algorithm and every
     * profile can be looked up by id. */
    size_t                         profile_count = 0;
    const rnp::BuiltinProfileSpec *profiles = rnp::builtin_profiles(&profile_count);
    assert_int_equal(profile_count, 6);
    std::set<std::string> names;
    for (size_t i = 0; i < profile_count; i++) {
        assert_true(names.insert(profiles[i].name).second);
        assert_true(rnp::builtin_profile_by_id(profiles[i].id) == &profiles[i]);
    }

    size_t                         rule_count = 0;
    const rnp::BuiltinProfileRule *rows = rnp::builtin_profile_rules(&rule_count);
    assert_greater_than((int) rule_count, 0);
    for (size_t i = 0; i < rule_count; i++) {
        assert_non_null(rnp::registry::find(rows[i].algorithm));
        assert_non_null(rnp::builtin_profile_by_id(rows[i].profile));
    }
}

TEST_F(rnp_tests, test_security_profile_precedence_and_overrides)
{
    auto def = rnp::compile_security_profile(rnp::BuiltinProfile::Default);
    /* Action-scoped lookup on the default profile. */
    assert_int_equal(def.level(rnp::FeatureType::Hash,
                               PGP_HASH_SHA1,
                               SHA1_DATA_FROM - 1,
                               rnp::SecurityAction::VerifyData),
                     rnp::SecurityLevel::Default);
    assert_int_equal(def.level(rnp::FeatureType::Hash,
                               PGP_HASH_SHA1,
                               SHA1_DATA_FROM,
                               rnp::SecurityAction::VerifyData),
                     rnp::SecurityLevel::Insecure);
    assert_int_equal(def.level(rnp::FeatureType::Hash,
                               PGP_HASH_SHA1,
                               SHA1_KEY_FROM - 1,
                               rnp::SecurityAction::VerifyKey),
                     rnp::SecurityLevel::Default);
    assert_int_equal(
      def.level(
        rnp::FeatureType::Hash, PGP_HASH_SHA1, SHA1_KEY_FROM, rnp::SecurityAction::VerifyKey),
      rnp::SecurityLevel::Insecure);

    /* FIPS Disabled rules win over time-based Insecure rules for every
     * timestamp and action. */
    auto           fips = rnp::compile_security_profile(rnp::BuiltinProfile::Fips);
    const uint64_t now = 1800000000;
    const uint64_t times[] = {0, MD5_FROM - 1, MD5_FROM, SHA1_KEY_FROM, now};
    struct {
        rnp::FeatureType type;
        int              feature;
    } disabled[] = {
      {rnp::FeatureType::Hash, PGP_HASH_MD5},
      {rnp::FeatureType::Hash, PGP_HASH_SHA1},
      {rnp::FeatureType::Hash, PGP_HASH_RIPEMD},
      {rnp::FeatureType::Cipher, PGP_SA_CAST5},
      {rnp::FeatureType::Cipher, PGP_SA_IDEA},
      {rnp::FeatureType::PublicKey, PGP_PKA_EDDSA},
      {rnp::FeatureType::PublicKey, PGP_PKA_ELGAMAL},
      {rnp::FeatureType::PublicKey, PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN},
    };
    const rnp::SecurityAction actions[] = {rnp::SecurityAction::Any,
                                           rnp::SecurityAction::VerifyKey,
                                           rnp::SecurityAction::VerifyData};
    for (const auto &entry : disabled) {
        for (uint64_t time : times) {
            for (auto action : actions) {
                assert_true(fips.has_rule(entry.type, entry.feature, time, action));
                assert_int_equal(fips.level(entry.type, entry.feature, time, action),
                                 rnp::SecurityLevel::Disabled);
                assert_int_equal(fips.get_rule(entry.type, entry.feature, time, action).level,
                                 rnp::SecurityLevel::Disabled);
            }
        }
    }

    /* A regular rule cannot relax a Disabled rule, regardless of time. */
    fips.add_rule(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_MD5, rnp::SecurityLevel::Default, MD5_FROM + 1));
    fips.add_rule(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_MD5, rnp::SecurityLevel::Insecure, now));
    assert_int_equal(
      fips.level(rnp::FeatureType::Hash, PGP_HASH_MD5, now, rnp::SecurityAction::VerifyData),
      rnp::SecurityLevel::Disabled);

    /* An explicit override relaxes it, for the matching action. */
    rnp::SecurityRule md5_override = make_security_rule(rnp::FeatureType::Hash,
                                                        PGP_HASH_MD5,
                                                        rnp::SecurityLevel::Default,
                                                        0,
                                                        rnp::SecurityAction::Any,
                                                        true);
    fips.add_rule(md5_override);
    assert_int_equal(
      fips.level(rnp::FeatureType::Hash, PGP_HASH_MD5, now, rnp::SecurityAction::Any),
      rnp::SecurityLevel::Default);
    assert_int_equal(
      fips.level(rnp::FeatureType::Hash, PGP_HASH_MD5, now, rnp::SecurityAction::VerifyData),
      rnp::SecurityLevel::Default);
    assert_true(fips.del_rule(md5_override));
    assert_int_equal(
      fips.level(rnp::FeatureType::Hash, PGP_HASH_MD5, now, rnp::SecurityAction::VerifyData),
      rnp::SecurityLevel::Disabled);

    /* A single-action override is more specific than a wildcard override for
     * a generic (Any) lookup; an explicit VerifyData lookup also prefers its
     * exact match. */
    rnp::SecurityProfile action_override;
    action_override.add_rule(make_security_rule(rnp::FeatureType::Hash,
                                                PGP_HASH_SHA256,
                                                rnp::SecurityLevel::Default,
                                                10,
                                                rnp::SecurityAction::Any,
                                                true));
    action_override.add_rule(make_security_rule(rnp::FeatureType::Hash,
                                                PGP_HASH_SHA256,
                                                rnp::SecurityLevel::Insecure,
                                                100,
                                                rnp::SecurityAction::VerifyData,
                                                true));
    assert_int_equal(
      action_override.level(
        rnp::FeatureType::Hash, PGP_HASH_SHA256, 1000, rnp::SecurityAction::Any),
      rnp::SecurityLevel::Insecure);
    assert_int_equal(
      action_override.level(
        rnp::FeatureType::Hash, PGP_HASH_SHA256, 1000, rnp::SecurityAction::VerifyData),
      rnp::SecurityLevel::Insecure);

    /* Stricter level wins when matching rules have the same timestamp. */
    rnp::SecurityProfile tie;
    tie.add_rule(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityLevel::Default, 100));
    tie.add_rule(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityLevel::Insecure, 100));
    assert_int_equal(tie.level(rnp::FeatureType::Hash, PGP_HASH_SHA256, 100),
                     rnp::SecurityLevel::Insecure);
}

TEST_F(rnp_tests, test_security_profile_aliases)
{
    struct {
        const char *        name;
        rnp::BuiltinProfile id;
    } cases[] = {
      {"default", rnp::BuiltinProfile::Default},
      {"fips", rnp::BuiltinProfile::Fips},
      {"rfc4880", rnp::BuiltinProfile::Rfc4880},
      {"compatibility", rnp::BuiltinProfile::Rfc4880},
      {"rfc9580", rnp::BuiltinProfile::Rfc9580},
      {"performance", rnp::BuiltinProfile::Rfc9580},
      {"rfc9980", rnp::BuiltinProfile::Rfc9980},
      {"security", rnp::BuiltinProfile::Rfc9980},
      {"librepgp", rnp::BuiltinProfile::LibrePgp},
      {"librepgp-compatibility", rnp::BuiltinProfile::LibrePgp},
      {"v5", rnp::BuiltinProfile::LibrePgp},
    };
    for (const auto &entry : cases) {
        const rnp::BuiltinProfileSpec *profile = rnp::find_builtin_profile(entry.name);
        assert_non_null(profile);
        assert_int_equal(profile->id, entry.id);
    }
    assert_null(rnp::find_builtin_profile("no-such-profile"));
    assert_null(rnp::find_builtin_profile(NULL));

    /* encrypt-key selection accepts all standard names and aliases */
    for (const char *name : {"default",
                             "compatibility",
                             "performance",
                             "security",
                             "rfc4880",
                             "rfc9580",
                             "rfc9980",
                             "librepgp",
                             "librepgp-compatibility",
                             "v5"}) {
        assert_non_null(rnp::find_builtin_profile_for(name, rnp::ProfileUsageEncrypt));
    }

    /* generate-key keeps "default" as a legacy alias of rfc4880 */
    const rnp::BuiltinProfileSpec *gen_default =
      rnp::find_builtin_profile_for("default", rnp::ProfileUsageGenerateKey);
    assert_non_null(gen_default);
    assert_string_equal(gen_default->name, "rfc4880");
    assert_string_equal(gen_default->generate_primary, RNP_ALGNAME_RSA);
    assert_string_equal(gen_default->generate_subkey, RNP_ALGNAME_RSA);
    assert_int_equal(gen_default->generate_primary_bits, 4096);
    assert_true(gen_default->generate_requires_userid);

    const rnp::BuiltinProfileSpec *gen_compat =
      rnp::find_builtin_profile_for("compatibility", rnp::ProfileUsageGenerateKey);
    assert_non_null(gen_compat);
    assert_int_equal(gen_compat->id, rnp::BuiltinProfile::Rfc4880);

    const rnp::BuiltinProfileSpec *gen_9580 =
      rnp::find_builtin_profile_for("performance", rnp::ProfileUsageGenerateKey);
    assert_non_null(gen_9580);
    assert_int_equal(gen_9580->id, rnp::BuiltinProfile::Rfc9580);
    assert_true(gen_9580->generate_v6);

    const rnp::BuiltinProfileSpec *gen_9980 =
      rnp::find_builtin_profile_for("security", rnp::ProfileUsageGenerateKey);
    assert_non_null(gen_9980);
    assert_int_equal(gen_9980->id, rnp::BuiltinProfile::Rfc9980);
    assert_true(gen_9980->generate_v6);

    /* FIPS is a policy profile, not an rnpsop generation/encryption preset */
    assert_null(rnp::find_builtin_profile_for("fips", rnp::ProfileUsageEncrypt));
    assert_null(rnp::find_builtin_profile_for("fips", rnp::ProfileUsageGenerateKey));
}

TEST_F(rnp_tests, test_security_profile_policy_status)
{
    assert_int_equal(rnp::builtin_policy_status("MD5"), rnp::ShippedPolicyStatus::Insecure);
    assert_int_equal(rnp::builtin_policy_status("CAST5"), rnp::ShippedPolicyStatus::Insecure);
    assert_int_equal(rnp::builtin_policy_status("DSA"), rnp::ShippedPolicyStatus::Deprecated);
    assert_int_equal(rnp::builtin_policy_status("EDDSA"),
                     rnp::ShippedPolicyStatus::Deprecated);
    assert_int_equal(rnp::builtin_policy_status("ELGAMAL"),
                     rnp::ShippedPolicyStatus::Insecure);
    assert_int_equal(rnp::builtin_policy_status("AES256"), rnp::ShippedPolicyStatus::Default);
    assert_int_equal(rnp::builtin_policy_status(NULL), rnp::ShippedPolicyStatus::Default);

    assert_true(rnp::builtin_fips_prohibited("MD5"));
    assert_true(rnp::builtin_fips_prohibited("SHA1"));
    assert_true(rnp::builtin_fips_prohibited("EDDSA"));
    assert_true(rnp::builtin_fips_prohibited("ELGAMAL"));
    assert_true(rnp::builtin_fips_prohibited("SM2"));
    assert_false(rnp::builtin_fips_prohibited("AES256"));
    assert_false(rnp::builtin_fips_prohibited("ECDSA"));
    assert_false(rnp::builtin_fips_prohibited(NULL));

    /* The status for every registry row agrees with the compiled FIPS profile. */
    auto   fips = rnp::compile_security_profile(rnp::BuiltinProfile::Fips);
    size_t count = 0;
    const rnp::registry::AlgInfo *algs = rnp::registry::algorithms(&count);
    for (size_t i = 0; i < count; i++) {
        const rnp::registry::AlgInfo &info = algs[i];
        rnp::FeatureType              feature = rnp::FeatureType::Hash;
        bool                          mapped = true;
        switch (info.type) {
        case rnp::registry::AlgType::SymmetricCipher:
            feature = rnp::FeatureType::Cipher;
            break;
        case rnp::registry::AlgType::Hash:
            feature = rnp::FeatureType::Hash;
            break;
        case rnp::registry::AlgType::PublicKey:
        case rnp::registry::AlgType::Kem:
            feature = rnp::FeatureType::PublicKey;
            break;
        case rnp::registry::AlgType::Aead:
            mapped = false;
            break;
        }
        bool disabled = false;
        if (mapped) {
            for (size_t c = 0; (c < rnp::registry::MAX_CODES) && info.codes[c].spec; c++) {
                int feature_id = info.codes[c].code;
                if ((feature == rnp::FeatureType::PublicKey) && (feature_id == 0) &&
                    (strcmp(info.name, RNP_ALGNAME_PERSISTENT_SYMMETRIC) == 0)) {
                    feature_id = PGP_PKA_PERSISTENT_SYMMETRIC;
                }
                if (fips.has_rule(feature, feature_id, 0) &&
                    (fips.level(feature, feature_id, 0) == rnp::SecurityLevel::Disabled)) {
                    disabled = true;
                }
            }
        }
        assert_int_equal(disabled, rnp::builtin_fips_prohibited(info.name));
    }
}
