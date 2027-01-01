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
#include "sec_policy.hpp"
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

static rnp::SecurityRule
warn_rule(rnp::FeatureType    type,
          int                 feature,
          uint64_t            from,
          rnp::SecurityAction action,
          uint64_t            created_before,
          uint32_t            min_strength = 0,
          rnp::SecurityUsage  usage = rnp::SecurityUsage::Any)
{
    rnp::SecurityRule rule(type, feature, rnp::SecurityLevel::Insecure, from, action);
    rule.verdict = rnp::SecurityVerdict::Warn;
    rule.created_before = created_before;
    rule.min_strength = min_strength;
    rule.usage = usage;
    return rule;
}

static std::vector<rnp::SecurityRule>
expected_default_rules()
{
    std::vector<rnp::SecurityRule> rules;
    {
        auto rule = make_security_rule(rnp::FeatureType::Hash,
                                       PGP_HASH_SHA1,
                                       rnp::SecurityLevel::Insecure,
                                       1547856000,
                                       rnp::SecurityAction::VerifyData);
        rule.created_after = 1547856000;
        rules.push_back(rule);
    }
    {
        auto rule = make_security_rule(rnp::FeatureType::Hash,
                                       PGP_HASH_SHA1,
                                       rnp::SecurityLevel::Insecure,
                                       1705629600,
                                       rnp::SecurityAction::VerifyKey);
        rule.created_after = 1705629600;
        rules.push_back(rule);
    }
    rules.push_back(warn_rule(
      rnp::FeatureType::Hash, PGP_HASH_SHA1, 0, rnp::SecurityAction::VerifyData, 1547856000));
    rules.push_back(warn_rule(
      rnp::FeatureType::Hash, PGP_HASH_SHA1, 0, rnp::SecurityAction::VerifyKey, 1705629600));
    rules.push_back(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_MD5, rnp::SecurityLevel::Insecure, 1325376000));
    rules.push_back(warn_rule(
      rnp::FeatureType::Hash, PGP_HASH_MD5, 0, rnp::SecurityAction::VerifyData, 1325376000));
    rules.push_back(warn_rule(
      rnp::FeatureType::Hash, PGP_HASH_MD5, 0, rnp::SecurityAction::VerifyKey, 1325376000));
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
    rules.push_back(warn_rule(rnp::FeatureType::Hash,
                              PGP_HASH_RIPEMD,
                              0,
                              rnp::SecurityAction::VerifyData,
                              1705629600));
    rules.push_back(warn_rule(
      rnp::FeatureType::Hash, PGP_HASH_RIPEMD, 0, rnp::SecurityAction::VerifyKey, 1705629600));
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
    {
        rnp::SecurityRule rule(rnp::FeatureType::Hash, -1, rnp::SecurityLevel::Insecure);
        rule.min_strength = 256;
        rule.usage = rnp::SecurityUsage::SignatureV6;
        rules.push_back(rule);
    }
    {
        rnp::SecurityRule rule(rnp::FeatureType::Integrity,
                               -1,
                               rnp::SecurityLevel::Disabled,
                               0,
                               rnp::SecurityAction::Decrypt);
        rule.integrity = rnp::IntegrityMode::None;
        rules.push_back(rule);
    }
    rules.push_back(warn_rule(rnp::FeatureType::Hash,
                              PGP_HASH_MD5,
                              0,
                              rnp::SecurityAction::Decrypt,
                              0,
                              0,
                              rnp::SecurityUsage::S2kKdf));
    rules.push_back(warn_rule(rnp::FeatureType::Hash,
                              PGP_HASH_SHA1,
                              0,
                              rnp::SecurityAction::Decrypt,
                              0,
                              0,
                              rnp::SecurityUsage::S2kKdf));
#if defined(ENABLE_CRYPTO_REFRESH)
    rules.push_back(warn_rule(rnp::FeatureType::Hash,
                              PGP_HASH_RIPEMD,
                              0,
                              rnp::SecurityAction::Decrypt,
                              0,
                              0,
                              rnp::SecurityUsage::S2kKdf));
#endif
    static const rnp::KeyUsage audit_usages[] = {rnp::KeyUsage::Sign,
                                                 rnp::KeyUsage::Certify,
                                                 rnp::KeyUsage::Encrypt,
                                                 rnp::KeyUsage::Authenticate,
                                                 rnp::KeyUsage::Audit};
    for (auto usage : audit_usages) {
        {
            rnp::SecurityRule rule(
              rnp::FeatureType::PublicKey, -1, rnp::SecurityLevel::Insecure);
            rule.key_usage = usage;
            rule.descriptor_only = true;
            rule.min_bits = 2048;
            rules.push_back(rule);
        }
        {
            rnp::SecurityRule rule(
              rnp::FeatureType::PublicKey, -1, rnp::SecurityLevel::Insecure);
            rule.verdict = rnp::SecurityVerdict::Warn;
            rule.key_usage = usage;
            rule.descriptor_only = true;
            rule.min_bits = 3072;
            rules.push_back(rule);
        }
    }
    for (int curve : {PGP_CURVE_BP256, PGP_CURVE_P256K1, PGP_CURVE_SM2_P_256}) {
        rnp::SecurityRule rule(rnp::FeatureType::PublicKey, -1, rnp::SecurityLevel::Insecure);
        rule.verdict = rnp::SecurityVerdict::Warn;
        rule.key_usage = rnp::KeyUsage::Audit;
        rule.descriptor_only = true;
        rule.curve = curve;
        rules.push_back(rule);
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
    for (auto s2k : {rnp::S2K_TYPE_SIMPLE,
                     rnp::S2K_TYPE_SALTED,
                     rnp::S2K_TYPE_ARGON2,
                     rnp::S2K_TYPE_EXPERIMENTAL}) {
        auto rule =
          make_security_rule(rnp::FeatureType::S2k, -1, rnp::SecurityLevel::Disabled, 0);
        rule.s2k_type = static_cast<uint8_t>(s2k);
        rules.push_back(rule);
    }
    {
        rnp::SecurityRule rule(rnp::FeatureType::PublicKey,
                               -1,
                               rnp::SecurityLevel::Insecure,
                               0,
                               rnp::SecurityAction::GenerateKey);
        rule.min_strength = 112;
        rules.push_back(rule);
    }
    for (auto action : {rnp::SecurityAction::SignData,
                        rnp::SecurityAction::SignKey,
                        rnp::SecurityAction::Encrypt}) {
        rnp::SecurityRule rule(rnp::FeatureType::Hash,
                               -1,
                               rnp::SecurityLevel::Insecure,
                               rnp::SEC_TIME_2031_01_01,
                               action);
        if (action == rnp::SecurityAction::Encrypt) {
            rule.type = rnp::FeatureType::Cipher;
        }
        rule.min_strength = 128;
        rules.push_back(rule);
    }
    for (auto action : {rnp::SecurityAction::VerifyData,
                        rnp::SecurityAction::VerifyKey,
                        rnp::SecurityAction::Decrypt}) {
        rnp::SecurityRule rule(rnp::FeatureType::Hash,
                               -1,
                               rnp::SecurityLevel::Insecure,
                               rnp::SEC_TIME_2031_01_01,
                               action);
        if (action == rnp::SecurityAction::Decrypt) {
            rule.type = rnp::FeatureType::Cipher;
        }
        rule.verdict = rnp::SecurityVerdict::Warn;
        rule.min_strength = 128;
        rules.push_back(rule);
    }
    {
        rnp::SecurityRule rule(rnp::FeatureType::PublicKey,
                               -1,
                               rnp::SecurityLevel::Insecure,
                               rnp::SEC_TIME_2031_01_01);
        rule.verdict = rnp::SecurityVerdict::Warn;
        rule.pqc_class = rnp::PqcClass::Classical;
        rules.push_back(rule);
    }
    {
        rnp::SecurityRule rule(rnp::FeatureType::PublicKey,
                               -1,
                               rnp::SecurityLevel::Disabled,
                               rnp::SEC_TIME_2036_01_01);
        rule.pqc_class = rnp::PqcClass::Classical;
        rules.push_back(rule);
    }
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
    assert_profile_rules(rnp::compile_security_profile(rnp::BuiltinProfile::Compat2026),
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
        if (rows[i].algorithm) {
            assert_non_null(rnp::registry::find(rows[i].algorithm));
        }
        assert_non_null(rnp::builtin_profile_by_id(rows[i].profile));
    }
}

TEST_F(rnp_tests, test_security_fips_s2k_policy)
{
    const uint64_t now = 1800000000;
    auto           fips = rnp::compile_security_profile(rnp::BuiltinProfile::Fips);

    /* Non-approved S2K mechanisms are Disabled at all times for key
     * protection (encrypt) and decryption. */
    for (auto s2k : {rnp::S2K_TYPE_SIMPLE,
                     rnp::S2K_TYPE_SALTED,
                     rnp::S2K_TYPE_ARGON2,
                     rnp::S2K_TYPE_EXPERIMENTAL}) {
        for (auto action : {rnp::SecurityAction::Encrypt,
                            rnp::SecurityAction::Decrypt,
                            rnp::SecurityAction::Any}) {
            auto decision = rnp::check_s2k_subject(fips, s2k, 0, action, now);
            EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Deny);
            EXPECT_EQ(decision.level, rnp::SecurityLevel::Disabled);
            EXPECT_EQ(decision.origin, rnp::RuleOrigin::Fips);
            EXPECT_EQ(decision.source, "fips");
            EXPECT_FALSE(decision.override);
        }
    }

    /* Iterated-and-salted S2K is the approved mechanism, subject to the S2K
     * KDF hash being an approved hash. */
    for (auto action : {rnp::SecurityAction::Encrypt, rnp::SecurityAction::Decrypt}) {
        EXPECT_EQ(
          rnp::check_s2k_subject(fips, rnp::S2K_TYPE_ITERATED, 65536, action, now).verdict,
          rnp::SecurityVerdict::Allow);
    }
    EXPECT_EQ(
      rnp::check_hash_subject(
        fips, PGP_HASH_SHA256, rnp::SecurityAction::Encrypt, rnp::SecurityUsage::S2kKdf, now)
        .verdict,
      rnp::SecurityVerdict::Allow);
    EXPECT_EQ(
      rnp::check_hash_subject(
        fips, PGP_HASH_SHA1, rnp::SecurityAction::Decrypt, rnp::SecurityUsage::S2kKdf, now)
        .verdict,
      rnp::SecurityVerdict::Deny);
    EXPECT_EQ(
      rnp::check_hash_subject(
        fips, PGP_HASH_MD5, rnp::SecurityAction::Encrypt, rnp::SecurityUsage::S2kKdf, now)
        .verdict,
      rnp::SecurityVerdict::Deny);

    /* An explicit override relaxes the denial for its subject only. */
    rnp::SecurityRule allow_argon2(rnp::FeatureType::S2k, -1, rnp::SecurityLevel::Default);
    allow_argon2.s2k_type = rnp::S2K_TYPE_ARGON2;
    allow_argon2.verdict = rnp::SecurityVerdict::Allow;
    allow_argon2.override = true;
    allow_argon2.origin = rnp::RuleOrigin::AdminSet;
    allow_argon2.source = "test";
    fips.add_rule(allow_argon2);
    EXPECT_EQ(
      rnp::check_s2k_subject(fips, rnp::S2K_TYPE_ARGON2, 0, rnp::SecurityAction::Encrypt, now)
        .verdict,
      rnp::SecurityVerdict::Allow);
    EXPECT_EQ(
      rnp::check_s2k_subject(fips, rnp::S2K_TYPE_SIMPLE, 0, rnp::SecurityAction::Encrypt, now)
        .verdict,
      rnp::SecurityVerdict::Deny);

    /* FFI subject evaluation with the named FIPS policy and a policy-file
     * override for Argon2. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    char *err = NULL;
    assert_rnp_success(rnp_ffi_apply_security_profile(
      ffi, "fips", RNP_SECURITY_ORIGIN_ADMIN_SET, "test-fips", &err));
    assert_null(err);
    auto evaluate =
      [&](const char *s2k_type, const char *operation, uint32_t *verdict, char **origin) {
          rnp_security_subject_t subject{};
          subject.type = "s2k";
          subject.s2k_type = s2k_type;
          subject.operation = operation;
          *verdict = RNP_SECURITY_VERDICT_ALLOW;
          assert_rnp_success(rnp_security_evaluate_subject(
            ffi, &subject, now, verdict, NULL, NULL, origin, NULL));
      };
    uint32_t verdict = 0;
    char *   origin = NULL;
    evaluate("argon2", "encrypt", &verdict, &origin);
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_DENY);
    /* Rules from the named FIPS profile keep the built-in fips origin. */
    EXPECT_STREQ(origin, "fips");
    rnp_buffer_destroy(origin);
    evaluate("iterated", "decrypt", &verdict, &origin);
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_ALLOW);
    rnp_buffer_destroy(origin);
    evaluate("experimental", "decrypt", &verdict, &origin);
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_DENY);
    rnp_buffer_destroy(origin);

    const char *override_policy =
      "{\"version\":2,\"rules\":[{\"kind\":\"s2k\",\"type\":\"argon2\","
      "\"verdict\":\"allow\",\"override\":true}]}";
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, override_policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "override.json", &err));
    assert_null(err);
    evaluate("argon2", "encrypt", &verdict, &origin);
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_ALLOW);
    rnp_buffer_destroy(origin);
    evaluate("argon2", "decrypt", &verdict, &origin);
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_ALLOW);
    rnp_buffer_destroy(origin);
    rnp_ffi_destroy(ffi);
}

static std::vector<uint8_t>
export_secret_key(rnp_key_handle_t key)
{
    std::vector<uint8_t> result;
    rnp_output_t         output = NULL;
    EXPECT_EQ(rnp_output_to_memory(&output, 0), RNP_SUCCESS);
    EXPECT_EQ(rnp_key_export(key, output, RNP_KEY_EXPORT_SECRET), RNP_SUCCESS);
    uint8_t *buf = NULL;
    size_t   len = 0;
    EXPECT_EQ(rnp_output_memory_get_buf(output, &buf, &len, false), RNP_SUCCESS);
    if (buf && len) {
        result.assign(buf, buf + len);
    }
    rnp_output_destroy(output);
    return result;
}

/* Import a secret key protected with a mechanism the FIPS profile rejects,
 * verify that unlocking/unprotecting is refused, then load an explicit override
 * rule and verify that the same operations succeed. */
static void
check_rejected_fips_s2k_key(const std::string &         fingerprint,
                            const std::vector<uint8_t> &blob,
                            const char *                override_policy)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    char *err = NULL;
#if !defined(RNP_FIPS_MODE)
    assert_rnp_success(rnp_ffi_apply_security_profile(
      ffi, "fips", RNP_SECURITY_ORIGIN_ADMIN_SET, "test-fips", &err));
    assert_null(err);
#endif
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, blob.data(), blob.size(), true));
    assert_rnp_success(rnp_import_keys(
      ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "fingerprint", fingerprint.c_str(), &key));
    assert_non_null(key);
    assert_int_equal(rnp_key_unlock(key, "password"), RNP_ERROR_DEPRECATED_ALGORITHM);
    assert_int_equal(rnp_key_unprotect(key, "password"), RNP_ERROR_DEPRECATED_ALGORITHM);
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, override_policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "override.json", &err));
    assert_null(err);
    assert_rnp_success(rnp_key_unlock(key, "password"));
    assert_rnp_success(rnp_key_lock(key));
    assert_rnp_success(rnp_key_unprotect(key, "password"));
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_security_fips_s2k_key_enforcement)
{
    /* Fixture keys protected with mechanisms the FIPS profile rejects. The
     * fixture FFI carries explicit override rules so the keys can be created
     * in FIPS and non-FIPS builds alike; the checking FFIs start without them. */
    rnp_ffi_t fixture = NULL;
    assert_rnp_success(rnp_ffi_create(&fixture, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(fixture, ffi_string_password_provider, (void *) "password"));
    const char *fixture_policy =
      "{\"version\":2,\"rules\":["
      "{\"kind\":\"s2k\",\"type\":\"simple\",\"verdict\":\"allow\",\"override\":true},"
      "{\"kind\":\"s2k\",\"type\":\"salted\",\"verdict\":\"allow\",\"override\":true},"
      "{\"kind\":\"s2k\",\"type\":\"argon2\",\"verdict\":\"allow\",\"override\":true},"
      "{\"type\":\"hash\",\"algorithm\":\"SHA1\",\"verdict\":\"allow\",\"override\":true}"
      "]}";
    char *err = NULL;
    assert_rnp_success(rnp_load_security_policy_json(
      fixture, fixture_policy, RNP_SECURITY_ORIGIN_ADMIN_SET, "fixture.json", &err));
    assert_null(err);
    rnp_key_handle_t fixture_key = NULL;
    assert_rnp_success(
      rnp_generate_key_ec(fixture, "NIST P-256", "fips-s2k@test", NULL, &fixture_key));
    char *fp = NULL;
    assert_rnp_success(rnp_key_get_fprint(fixture_key, &fp));
    assert_non_null(fp);
    std::string fingerprint(fp);
    rnp_buffer_destroy(fp);

    rnp_protection_params_t simple = {};
    simple.cipher = "AES256";
    simple.hash = "SHA256";
    simple.s2k_type = "Simple";
    assert_rnp_success(rnp_key_protect_ex(fixture_key, "password", &simple));
    auto simple_blob = export_secret_key(fixture_key);
    assert_false(simple_blob.empty());

    rnp_protection_params_t salted = simple;
    salted.s2k_type = "Salted";
    assert_rnp_success(rnp_key_protect_ex(fixture_key, "password", &salted));
    auto salted_blob = export_secret_key(fixture_key);
    assert_false(salted_blob.empty());

    assert_rnp_success(rnp_key_protect(fixture_key, "password", "AES256", NULL, "SHA1", 0));
    auto sha1_blob = export_secret_key(fixture_key);
    assert_false(sha1_blob.empty());

#if defined(ENABLE_CRYPTO_REFRESH)
    rnp_protection_params_t argon2 = {};
    argon2.cipher = "AES256";
    argon2.aead_alg = "GCM";
    argon2.s2k_type = "Argon2";
    argon2.argon2_t = 1;
    argon2.argon2_p = 1;
    argon2.argon2_m_kib = 8192;
    assert_rnp_success(rnp_key_protect_ex(fixture_key, "password", &argon2));
    auto argon2_blob = export_secret_key(fixture_key);
    assert_false(argon2_blob.empty());
#endif
    rnp_key_handle_destroy(fixture_key);
    rnp_ffi_destroy(fixture);

    check_rejected_fips_s2k_key(
      fingerprint,
      simple_blob,
      "{\"version\":2,\"rules\":[{\"kind\":\"s2k\",\"type\":\"simple\","
      "\"verdict\":\"allow\",\"override\":true}]}");
    check_rejected_fips_s2k_key(
      fingerprint,
      salted_blob,
      "{\"version\":2,\"rules\":[{\"kind\":\"s2k\",\"type\":\"salted\","
      "\"verdict\":\"allow\",\"override\":true}]}");
    check_rejected_fips_s2k_key(
      fingerprint,
      sha1_blob,
      "{\"version\":2,\"rules\":[{\"type\":\"hash\",\"algorithm\":\"SHA1\","
      "\"verdict\":\"allow\",\"override\":true}]}");
#if defined(ENABLE_CRYPTO_REFRESH)
    check_rejected_fips_s2k_key(
      fingerprint,
      argon2_blob,
      "{\"version\":2,\"rules\":[{\"kind\":\"s2k\",\"type\":\"argon2\","
      "\"verdict\":\"allow\",\"override\":true}]}");
#endif

    /* Accepted and rejected protection paths on a clean FIPS profile. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
#if !defined(RNP_FIPS_MODE)
    assert_rnp_success(rnp_ffi_apply_security_profile(
      ffi, "fips", RNP_SECURITY_ORIGIN_ADMIN_SET, "test-fips", &err));
    assert_null(err);
#endif
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_generate_key_ec(ffi, "NIST P-256", "fips-s2k-ok@test", NULL, &key));
    /* Accepted: iterated-and-salted S2K with AES-256 and SHA-256. */
    assert_rnp_success(rnp_key_protect(key, "password", "AES256", NULL, "SHA256", 0));
    assert_rnp_success(rnp_key_unlock(key, "password"));
    assert_rnp_success(rnp_key_lock(key));
    assert_rnp_success(rnp_key_unprotect(key, "password"));
    /* Rejected: non-approved S2K KDF hash and S2K mechanisms. */
    assert_int_equal(rnp_key_protect(key, "password", "AES256", NULL, "SHA1", 0),
                     RNP_ERROR_DEPRECATED_ALGORITHM);
    assert_rnp_success(rnp_key_protect(key, "password", "AES256", NULL, "SHA256", 0));
    rnp_protection_params_t params = {};
    params.cipher = "AES256";
    params.hash = "SHA256";
    params.s2k_type = "Simple";
    assert_int_equal(rnp_key_protect_ex(key, "password", &params),
                     RNP_ERROR_DEPRECATED_ALGORITHM);
    params.s2k_type = "Salted";
    assert_int_equal(rnp_key_protect_ex(key, "password", &params),
                     RNP_ERROR_DEPRECATED_ALGORITHM);
#if defined(ENABLE_CRYPTO_REFRESH)
    params.s2k_type = "Argon2";
    params.aead_alg = "GCM";
    params.argon2_t = 1;
    params.argon2_p = 1;
    params.argon2_m_kib = 8192;
    assert_int_equal(rnp_key_protect_ex(key, "password", &params),
                     RNP_ERROR_DEPRECATED_ALGORITHM);
#endif
    /* The rejected re-protection attempts left the key unchanged. */
    assert_rnp_success(rnp_key_unlock(key, "password"));
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_security_fips_s2k_skesk)
{
#if !defined(ENABLE_CRYPTO_REFRESH)
    GTEST_SKIP() << "Argon2 SKESK requires ENABLE_CRYPTO_REFRESH";
#else
    /* RFC 9580 A.12.1: Argon2 SKESK protected with the password "password".
     * The FIPS profile refuses the Argon2 S2K on decryption; an explicit
     * override rule re-enables it. */
    const char *password = "password";
    const char *vector = "data/RFC9580/A.12.1.v4-skesk-argon2-aes128.asc";
    auto        decrypt = [&](const char *override_policy) {
        rnp_ffi_t ffi = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        assert_rnp_success(
          rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) password));
        char *err = NULL;
#if !defined(RNP_FIPS_MODE)
        assert_rnp_success(rnp_ffi_apply_security_profile(
          ffi, "fips", RNP_SECURITY_ORIGIN_ADMIN_SET, "test-fips", &err));
        assert_null(err);
#endif
        if (override_policy) {
            assert_rnp_success(rnp_load_security_policy_json(
              ffi, override_policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "override.json", &err));
            assert_null(err);
        }
        rnp_input_t     input = NULL;
        rnp_output_t    output = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(rnp_input_from_path(&input, vector));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
        rnp_result_t ret = rnp_op_verify_execute(verify);
        if (override_policy) {
            assert_rnp_success(ret);
            uint8_t *buf = NULL;
            size_t   len = 0;
            assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
            assert_int_equal(len, 13);
            std::string plain(reinterpret_cast<const char *>(buf), len);
            assert_string_equal(plain.c_str(), "Hello, world!");
        } else {
            assert_rnp_failure(ret);
        }
        rnp_op_verify_destroy(verify);
        rnp_output_destroy(output);
        rnp_input_destroy(input);
        rnp_ffi_destroy(ffi);
    };
    decrypt(NULL);
    /* The RFC 9580 A.12.1 Argon2 SKESK vector requests m = 2^21 KiB (2 GiB),
     * which does not fit in a 32-bit address space. The policy-denial path
     * above is still exercised there; only the success path needs 64-bit. */
    if (sizeof(size_t) > 4) {
        decrypt("{\"version\":2,\"rules\":[{\"kind\":\"s2k\",\"type\":\"argon2\","
                "\"verdict\":\"allow\",\"override\":true}]}");
    }
#endif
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
      {"librepgp", rnp::BuiltinProfile::Rfc4880},
      {"librepgp-compatibility", rnp::BuiltinProfile::Rfc4880},
      {"v5", rnp::BuiltinProfile::Rfc4880},
      {"draft-dkg-openpgp-compat-2026-02", rnp::BuiltinProfile::Compat2026},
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

    const rnp::BuiltinProfileSpec *gen_compat2026 = rnp::find_builtin_profile_for(
      "draft-dkg-openpgp-compat-2026-02", rnp::ProfileUsageGenerateKey);
    assert_non_null(gen_compat2026);
    assert_int_equal(gen_compat2026->id, rnp::BuiltinProfile::Compat2026);
    assert_false(gen_compat2026->generate_v6);
    assert_string_equal(gen_compat2026->generate_primary, RNP_ALGNAME_ECDSA);
    assert_string_equal(gen_compat2026->generate_primary_curve, "NIST P-384");
    assert_string_equal(gen_compat2026->generate_subkey, RNP_ALGNAME_ECDH);
    assert_string_equal(gen_compat2026->generate_subkey_curve, "NIST P-384");
    assert_string_equal(gen_compat2026->generate_extra_subkey, RNP_ALGNAME_KYBER768_X25519);
    assert_string_equal(gen_compat2026->generate_hash, "SHA384");
    assert_string_equal(gen_compat2026->generate_pref_cipher, "AES256");
    assert_string_equal(gen_compat2026->generate_pref_aead, "OCB");
    assert_true(gen_compat2026->generate_seipdv2);
    assert_int_equal(gen_compat2026->generate_expiration, 730u * 86400u);
    assert_int_equal(gen_compat2026->generate_expire_by, rnp::SEC_TIME_2030_01_01);
    /* This profile is generation-only, not an encryption preset. */
    assert_null(rnp::find_builtin_profile_for("draft-dkg-openpgp-compat-2026-02",
                                              rnp::ProfileUsageEncrypt));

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

TEST_F(rnp_tests, test_security_profile_origins_and_decisions)
{
    auto def = rnp::compile_security_profile(rnp::BuiltinProfile::Default);
    bool found_sha1 = false;
    for (const auto &rule : def.rules()) {
        assert_int_equal(rule.origin, rnp::RuleOrigin::Builtin);
        assert_string_equal(rule.source.c_str(), "default");
        if ((rule.type == rnp::FeatureType::Hash) && (rule.feature == PGP_HASH_SHA1) &&
            (rule.action == rnp::SecurityAction::VerifyData)) {
            found_sha1 = true;
        }
    }
    assert_true(found_sha1);

    auto fips = rnp::compile_security_profile(rnp::BuiltinProfile::Fips);
    bool found_fips_md5 = false;
    bool found_default_sha1 = false;
    for (const auto &rule : fips.rules()) {
        if (rule.origin == rnp::RuleOrigin::Fips) {
            assert_string_equal(rule.source.c_str(), "fips");
            if ((rule.type == rnp::FeatureType::Hash) && (rule.feature == PGP_HASH_MD5)) {
                found_fips_md5 = true;
            }
        } else {
            assert_int_equal(rule.origin, rnp::RuleOrigin::Builtin);
            assert_string_equal(rule.source.c_str(), "default");
            if ((rule.type == rnp::FeatureType::Hash) && (rule.feature == PGP_HASH_SHA1) &&
                (rule.action == rnp::SecurityAction::VerifyData)) {
                found_default_sha1 = true;
            }
        }
    }
    assert_true(found_fips_md5);
    assert_true(found_default_sha1);

    /* level() records the decision with the firing rule's origin; evaluate()
     * does not. */
    rnp::SecurityProfile profile;
    profile.add_rule(make_security_rule(
      rnp::FeatureType::Hash, PGP_HASH_MD5, rnp::SecurityLevel::Insecure, 1325376000));
    assert_int_equal(profile.decisions().size(), 0);
    auto eval = profile.evaluate(
      rnp::FeatureType::Hash, PGP_HASH_MD5, 1800000000, rnp::SecurityAction::SignData);
    assert_true(eval.matched);
    assert_int_equal(eval.level, rnp::SecurityLevel::Insecure);
    assert_int_equal(eval.origin, rnp::RuleOrigin::Builtin);
    assert_int_equal(profile.decisions().size(), 0);
    assert_int_equal(
      profile.level(
        rnp::FeatureType::Hash, PGP_HASH_MD5, 1800000000, rnp::SecurityAction::SignData),
      rnp::SecurityLevel::Insecure);
    assert_int_equal(profile.decisions().size(), 1);
    const auto decision = profile.decisions().back();
    assert_true(decision.matched);
    assert_int_equal(decision.action, rnp::SecurityAction::SignData);
    assert_int_equal(decision.rule_action, rnp::SecurityAction::Any);
    assert_int_equal(decision.level, rnp::SecurityLevel::Insecure);
    assert_int_equal(decision.rule_from, 1325376000u);
    profile.clear_decisions();
    assert_int_equal(profile.decisions().size(), 0);

    /* Preset rules carry the requested origin and source. */
    rnp::SecurityProfile preset;
    assert_true(preset.set_preset(
      rnp::SecurityPreset::Classical, rnp::RuleOrigin::Environment, "test-preset"));
    assert_greater_than((int) preset.rules().size(), 0);
    for (const auto &rule : preset.rules()) {
        assert_int_equal(rule.origin, rnp::RuleOrigin::Environment);
        assert_string_equal(rule.source.c_str(), "test-preset");
    }
}

TEST_F(rnp_tests, test_security_policy_parse_and_errors)
{
    const char *valid =
      "{\"version\":1,\"rules\":["
      "{\"type\":\"cipher\",\"algorithm\":\"CAST5\",\"action\":\"encrypt\","
      "\"level\":\"prohibited\",\"from\":1727730000},"
      "{\"algorithm\":\"MD5\",\"action\":\"sign-data\",\"level\":\"default\","
      "\"override\":true},"
      "{\"algorithm\":\"RSA\",\"action\":\"generate-key\",\"level\":\"insecure\"}]}";
    std::vector<rnp::SecurityRule> rules;
    std::string                    error;
    assert_rnp_success(rnp::parse_security_policy_json(
      valid, rnp::RuleOrigin::PolicyFile, "test.json", rules, error));
    assert_true(error.empty());
    assert_int_equal(rules.size(), 3);
    assert_int_equal(rules[0].type, rnp::FeatureType::Cipher);
    assert_int_equal(rules[0].feature, PGP_SA_CAST5);
    assert_int_equal(rules[0].action, rnp::SecurityAction::Encrypt);
    assert_int_equal(rules[0].level, rnp::SecurityLevel::Disabled);
    assert_int_equal(rules[0].from, 1727730000u);
    assert_int_equal(rules[0].origin, rnp::RuleOrigin::PolicyFile);
    assert_string_equal(rules[0].source.c_str(), "test.json");
    assert_int_equal(rules[1].type, rnp::FeatureType::Hash);
    assert_int_equal(rules[1].feature, PGP_HASH_MD5);
    assert_true(rules[1].override);
    assert_int_equal(rules[1].level, rnp::SecurityLevel::Default);
    assert_int_equal(rules[2].type, rnp::FeatureType::PublicKey);
    assert_int_equal(rules[2].feature, PGP_PKA_RSA);
    assert_int_equal(rules[2].action, rnp::SecurityAction::GenerateKey);
    assert_int_equal(rules[2].level, rnp::SecurityLevel::Insecure);

    struct BadCase {
        const char *json;
        const char *expected;
    } bad[] = {
      {"{\"rules\":[{\"algorithm\":\"BOGUS\",\"level\":\"insecure\"}]}", "unknown algorithm"},
      {"{\"rules\":[{\"algorithm\":\"MD5\",\"level\":\"bogus\"}]}", "unknown level"},
      {"{\"rules\":[{\"algorithm\":\"MD5\",\"level\":\"insecure\",\"action\":\"bogus\"}]}",
       "unknown action"},
      {"{\"rules\":[{\"algorithm\":\"MD5\",\"level\":\"insecure\",\"bogus\":1}]}",
       "unknown field"},
      {"{\"rules\":[{\"algorithm\":\"MD5\",\"level\":\"insecure\",\"type\":\"cipher\"}]}",
       "does not match"},
      {"{\"rules\":[{\"algorithm\":\"MD5\",\"level\":\"insecure\",\"type\":\"bogus\"}]}",
       "unknown type"},
      {"{\"version\":3,\"rules\":[]}", "unsupported policy version"},
      {"{\"rules\":{}}", "must be an array"},
      {"{\"rules\":[]", "invalid JSON"},
      {"{\"bogus\":1,\"rules\":[]}", "unknown top-level field"},
      {"{\"rules\":[\"x\"]}", "must be a JSON object"},
      {"{\"rules\":[{\"algorithm\":\"MD5\",\"level\":\"insecure\",\"from\":-1}]}",
       "'from' must be"},
      {"{\"rules\":[{\"algorithm\":\"MD5\",\"level\":\"insecure\",\"override\":\"yes\"}]}",
       "'override' must be"},
      {"{\"rules\":[{\"algorithm\":\"MD5\"}]}", "missing or invalid 'level'"},
      {"{\"rules\":[{\"level\":\"insecure\"}]}", "missing or invalid 'algorithm'"},
      {"[]", "must be a JSON object"},
    };
    for (const auto &entry : bad) {
        std::vector<rnp::SecurityRule> parsed;
        std::string                    err;
        assert_rnp_failure(rnp::parse_security_policy_json(
          entry.json, rnp::RuleOrigin::PolicyFile, "bad.json", parsed, err));
        EXPECT_NE(err.find(entry.expected), std::string::npos) << entry.json << " -> " << err;
        EXPECT_TRUE(parsed.empty()) << entry.json;
    }

    std::string                    path = rnp::path::append(m_dir, "missing-policy.json");
    std::vector<rnp::SecurityRule> loaded;
    assert_rnp_failure(
      rnp::load_security_policy_file(path, rnp::RuleOrigin::PolicyFile, loaded, error));
    EXPECT_NE(error.find("cannot open policy file"), std::string::npos);
}

TEST_F(rnp_tests, test_ffi_security_policy_file)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    char *policy_err = NULL;
    assert_rnp_success(rnp_get_last_security_policy_error(&policy_err));
    assert_non_null(policy_err);
    assert_string_equal(policy_err, "");
    rnp_buffer_destroy(policy_err);
    assert_rnp_failure(rnp_get_last_security_policy_error(NULL));
    size_t initial = 0;
    assert_rnp_success(rnp_get_security_rule_count(ffi, &initial));

    const char *policy =
      "{\"version\":1,\"rules\":["
      "{\"algorithm\":\"CAST5\",\"action\":\"encrypt\",\"level\":\"prohibited\"},"
      "{\"type\":\"hash\",\"algorithm\":\"MD5\",\"action\":\"sign-data\","
      "\"level\":\"default\",\"override\":true},"
      "{\"algorithm\":\"RSA\",\"action\":\"generate-key\",\"level\":\"prohibited\"},"
      "{\"algorithm\":\"MD5\",\"action\":\"encrypt\",\"level\":\"default\","
      "\"override\":true},"
      "{\"algorithm\":\"AES128\",\"action\":\"encrypt\",\"level\":\"prohibited\"}]}";
    std::string path = rnp::path::append(m_dir, "policy.json");
    str_to_file(path, policy);
    char *error = NULL;
    assert_rnp_success(rnp_load_security_policy_file(ffi, path.c_str(), &error));
    assert_null(error);
    size_t count = 0;
    assert_rnp_success(rnp_get_security_rule_count(ffi, &count));
    assert_int_equal(count, initial + 5);

    const uint64_t now = 1800000000;
    uint32_t       flags = RNP_SECURITY_ENCRYPT;
    uint32_t       level = RNP_SECURITY_DEFAULT;
    uint64_t       from = 0;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_SYMM_ALG, "CAST5", now, &flags, &from, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);
    flags = RNP_SECURITY_DECRYPT;
    level = RNP_SECURITY_DEFAULT;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_SYMM_ALG, "CAST5", now, &flags, &from, &level));
#if defined(RNP_FIPS_MODE)
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);
#else
    assert_int_equal(level, RNP_SECURITY_DEFAULT);
#endif

    flags = RNP_SECURITY_SIGN_DATA;
    level = RNP_SECURITY_DEFAULT;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_HASH_ALG, "MD5", now, &flags, &from, &level));
    assert_int_equal(level, RNP_SECURITY_DEFAULT);
    assert_int_equal(flags & RNP_SECURITY_OVERRIDE, RNP_SECURITY_OVERRIDE);
    flags = RNP_SECURITY_VERIFY_DATA;
    level = RNP_SECURITY_DEFAULT;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_HASH_ALG, "MD5", now, &flags, &from, &level));
#if defined(RNP_FIPS_MODE)
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);
#else
    assert_int_equal(level, RNP_SECURITY_INSECURE);
#endif

    flags = RNP_SECURITY_GENERATE_KEY;
    level = RNP_SECURITY_DEFAULT;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_PK_ALG, "RSA", now, &flags, &from, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);

    flags = RNP_SECURITY_ENCRYPT;
    level = RNP_SECURITY_DEFAULT;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_SYMM_ALG, "AES128", now, &flags, &from, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);

    /* Rule origins: the built-in rows stay in place and the policy rules are
     * tagged with the policy-file origin and source path. */
    size_t policy_rules = 0;
    for (size_t idx = 0; idx < count; idx++) {
        char *origin = NULL;
        char *source = NULL;
        assert_rnp_success(rnp_get_security_rule_origin_at(ffi, idx, &origin, &source));
        assert_non_null(origin);
        assert_non_null(source);
        std::string orig(origin);
        std::string src(source);
        rnp_buffer_destroy(origin);
        rnp_buffer_destroy(source);
        if (orig == "policy-file") {
            policy_rules++;
            assert_string_equal(src.c_str(), path.c_str());
        } else {
#if defined(RNP_FIPS_MODE)
            /* The FIPS-profile rows carry the FIPS origin and source. */
            assert_true((orig == "built-in" && src == "default") ||
                        (orig == "fips" && src == "fips"));
#else
            assert_string_equal(orig.c_str(), "built-in");
            assert_string_equal(src.c_str(), "default");
#endif
        }
    }
    assert_int_equal(policy_rules, 5);
    assert_rnp_failure(rnp_get_security_rule_origin_at(ffi, count, NULL, NULL));

    /* Invalid policy files are rejected and leave the profile unchanged. */
    const char *bad_rules[] = {
      "{\"rules\":[{\"algorithm\":\"BOGUS\",\"level\":\"insecure\"}]}",
      "{\"rules\":[{\"algorithm\":\"MD5\",\"level\":\"bogus\"}]}",
      "{\"rules\":[{\"algorithm\":\"MD5\",\"level\":\"insecure\",\"action\":\"bogus\"}]}",
      "{\"rules\":",
    };
    const char *bad_expected[] = {
      "unknown algorithm", "unknown level", "unknown action", "invalid JSON"};
    for (size_t i = 0; i < 4; i++) {
        std::string bad_path = rnp::path::append(m_dir, "bad-policy.json");
        str_to_file(bad_path, bad_rules[i]);
        char *err = NULL;
        assert_rnp_failure(rnp_load_security_policy_file(ffi, bad_path.c_str(), &err));
        assert_non_null(err);
        EXPECT_NE(std::string(err).find(bad_expected[i]), std::string::npos) << err;
        rnp_buffer_destroy(err);
        size_t after = 0;
        assert_rnp_success(rnp_get_security_rule_count(ffi, &after));
        assert_int_equal(after, count);
    }

    /* Adding rules with an explicit origin and preset tagging. */
    assert_rnp_failure(rnp_add_security_rule_with_origin(ffi,
                                                         RNP_FEATURE_PK_ALG,
                                                         "ECDSA",
                                                         RNP_SECURITY_SIGN_DATA,
                                                         0,
                                                         RNP_SECURITY_DEFAULT,
                                                         RNP_SECURITY_ORIGIN_BUILTIN,
                                                         "test"));
    assert_rnp_success(rnp_add_security_rule_with_origin(ffi,
                                                         RNP_FEATURE_PK_ALG,
                                                         "ECDSA",
                                                         RNP_SECURITY_SIGN_DATA,
                                                         0,
                                                         RNP_SECURITY_DEFAULT,
                                                         RNP_SECURITY_ORIGIN_ADMIN_SET,
                                                         "admin-test"));
    assert_rnp_success(rnp_get_security_rule_count(ffi, &count));
    char *origin = NULL;
    char *source = NULL;
    assert_rnp_success(rnp_get_security_rule_origin_at(ffi, count - 1, &origin, &source));
    assert_string_equal(origin, "admin-set");
    assert_string_equal(source, "admin-test");
    rnp_buffer_destroy(origin);
    rnp_buffer_destroy(source);
    origin = NULL;
    source = NULL;

    size_t before_preset = count;
    assert_rnp_failure(rnp_ffi_set_security_preset_with_origin(
      ffi, RNP_SECURITY_PRESET_CLASSICAL, RNP_SECURITY_ORIGIN_BUILTIN, "test"));
    assert_rnp_success(rnp_ffi_set_security_preset_with_origin(ffi,
                                                               RNP_SECURITY_PRESET_CLASSICAL,
                                                               RNP_SECURITY_ORIGIN_ENVIRONMENT,
                                                               "--security-profile"));
    assert_rnp_success(rnp_get_security_rule_count(ffi, &count));
    assert_greater_than((int) count, (int) before_preset);
    bool found_env = false;
    for (size_t idx = before_preset; idx < count; idx++) {
        assert_rnp_success(rnp_get_security_rule_origin_at(ffi, idx, &origin, &source));
        if ((std::string(origin) == "environment") &&
            (std::string(source) == "--security-profile")) {
            found_env = true;
        }
        rnp_buffer_destroy(origin);
        rnp_buffer_destroy(source);
        origin = NULL;
        source = NULL;
    }
    assert_true(found_env);

    /* The loaded policy tightens AES128 encryption and loosens MD5 for the
     * encryption action, as observed by an actual operation check. */
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    const char * data = "policy operation test";
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) data, strlen(data), true));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_failure(rnp_op_encrypt_add_password(op, "password", "SHA256", 0, "AES128"));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password", "MD5", 0, "AES256"));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_security_policy_explain_matrix)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(ffi, 1800000000));

    const char *policy =
      "{\"version\":1,\"rules\":["
      "{\"algorithm\":\"CAST5\",\"action\":\"decrypt\",\"level\":\"prohibited\"}]}";
    std::string path = rnp::path::append(m_dir, "explain-policy.json");
    str_to_file(path, policy);
    char *error = NULL;
    assert_rnp_success(rnp_load_security_policy_file(ffi, path.c_str(), &error));
    assert_null(error);
    assert_rnp_success(rnp_add_security_rule_with_origin(ffi,
                                                         RNP_FEATURE_PK_ALG,
                                                         "RSA",
                                                         RNP_SECURITY_GENERATE_KEY,
                                                         0,
                                                         RNP_SECURITY_PROHIBITED,
                                                         RNP_SECURITY_ORIGIN_ADMIN_SET,
                                                         "admin-test"));
    assert_rnp_success(
      rnp_add_security_rule_with_origin(ffi,
                                        RNP_FEATURE_HASH_ALG,
                                        "SHA1",
                                        RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_DATA,
                                        1800000000,
                                        RNP_SECURITY_DEFAULT,
                                        RNP_SECURITY_ORIGIN_ENVIRONMENT,
                                        "--allow-weak-hash"));

    struct ExplainRow {
        const char *operation;
        const char *algorithm;
        const char *decision;
        const char *level;
        const char *origin;
    };
    ExplainRow rows[] = {
#if defined(RNP_FIPS_MODE)
        {"sign", "MD5", "rejected", "prohibited", "fips"},
        {"verify", "MD5", "rejected", "prohibited", "fips"},
        {"encrypt", "CAST5", "rejected", "prohibited", "fips"},
#else
        {"sign", "MD5", "rejected", "insecure", "built-in"},
        {"verify", "MD5", "rejected", "insecure", "built-in"},
        {"encrypt", "CAST5", "rejected", "insecure", "built-in"},
#endif
        {"decrypt", "CAST5", "rejected", "prohibited", "policy-file"},
        {"generate-key", "RSA", "rejected", "prohibited", "admin-set"},
        {"sign", "SHA1", "allowed", "default", "environment"},
    };
    for (const auto &row : rows) {
        char *report = NULL;
        char *err = NULL;
        assert_rnp_success(
          rnp_explain_security_policy(ffi, row.operation, row.algorithm, &report, &err));
        assert_null(err);
        assert_non_null(report);
        std::string text(report);
        rnp_buffer_destroy(report);
        std::string label = std::string(row.operation) + "/" + row.algorithm + ": ";
        EXPECT_NE(text.find("operation: "), std::string::npos) << label << text;
        EXPECT_NE(text.find(std::string("algorithm: ") + row.algorithm), std::string::npos)
          << label << text;
        EXPECT_NE(text.find(std::string("decision: ") + row.decision), std::string::npos)
          << label << text;
        EXPECT_NE(text.find(std::string("level: ") + row.level), std::string::npos)
          << label << text;
        EXPECT_NE(text.find(std::string("origin: ") + row.origin), std::string::npos)
          << label << text;
        EXPECT_NE(text.find("rule: "), std::string::npos) << label << text;
    }

    char *report = NULL;
    char *err = NULL;
    assert_rnp_success(rnp_explain_security_policy(ffi, "encrypt", NULL, &report, &err));
    assert_null(err);
    assert_non_null(report);
    std::string listed(report);
    rnp_buffer_destroy(report);
    EXPECT_NE(listed.find("rules in effect:"), std::string::npos);
    EXPECT_NE(listed.find("origin=built-in"), std::string::npos);
    EXPECT_NE(listed.find("CAST5"), std::string::npos);

    assert_rnp_failure(rnp_explain_security_policy(ffi, "bogus", NULL, &report, &err));
    assert_non_null(err);
    EXPECT_NE(std::string(err).find("unknown operation"), std::string::npos);
    rnp_buffer_destroy(err);
    err = NULL;
    assert_rnp_failure(rnp_explain_security_policy(ffi, "encrypt", "BOGUS", &report, &err));
    assert_non_null(err);
    EXPECT_NE(std::string(err).find("unknown algorithm"), std::string::npos);
    rnp_buffer_destroy(err);
    assert_rnp_failure(rnp_explain_security_policy(NULL, "encrypt", NULL, &report, &err));
    assert_rnp_failure(rnp_explain_security_policy(ffi, NULL, NULL, &report, &err));
    assert_rnp_failure(rnp_explain_security_policy(ffi, "encrypt", NULL, NULL, &err));

    /* Decisions are recorded for actual checks, with rule origin. */
    size_t before = 0;
    assert_rnp_success(rnp_get_security_decision_count(ffi, &before));
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    const char * data = "decision test";
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) data, strlen(data), true));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_failure(rnp_op_encrypt_add_password(op, "password", "SHA256", 0, "CAST5"));
    size_t after = 0;
    assert_rnp_success(rnp_get_security_decision_count(ffi, &after));
    assert_greater_than((int) after, (int) before);
    bool found_encrypt_rejection = false;
    for (size_t idx = before; idx < after; idx++) {
        char *       operation = NULL;
        char *       type = NULL;
        char *       algorithm = NULL;
        char *       origin = NULL;
        char *       source = NULL;
        uint32_t     level = RNP_SECURITY_DEFAULT;
        uint32_t     flags = 0;
        uint64_t     from = 0;
        rnp_result_t ret = rnp_get_security_decision_at(
          ffi, idx, &operation, &type, &algorithm, &level, &from, &flags, &origin, &source);
        assert_rnp_success(ret);
#if defined(RNP_FIPS_MODE)
        if (operation && algorithm && (std::string(operation) == "encrypt") &&
            (std::string(algorithm) == "CAST5") && (level == RNP_SECURITY_PROHIBITED) &&
            origin && (std::string(origin) == "fips")) {
            found_encrypt_rejection = true;
            assert_string_equal(type, "symmetric");
            assert_string_equal(origin, "fips");
            assert_string_equal(source, "fips");
            assert_int_equal(from, 0u);
        }
#else
        if (operation && algorithm && (std::string(operation) == "encrypt") &&
            (std::string(algorithm) == "CAST5") && (level == RNP_SECURITY_INSECURE)) {
            found_encrypt_rejection = true;
            assert_string_equal(type, "symmetric");
            assert_string_equal(origin, "built-in");
            assert_string_equal(source, "default");
            assert_int_equal(from, 1727730000u);
            assert_int_equal(flags & RNP_SECURITY_ENCRYPT, RNP_SECURITY_ENCRYPT);
        }
#endif
        rnp_buffer_destroy(operation);
        rnp_buffer_destroy(type);
        rnp_buffer_destroy(algorithm);
        rnp_buffer_destroy(origin);
        rnp_buffer_destroy(source);
    }
    assert_true(found_encrypt_rejection);
    assert_rnp_failure(rnp_get_security_decision_at(
      ffi, after, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL));
    assert_rnp_failure(rnp_get_security_decision_count(NULL, NULL));
    assert_rnp_failure(rnp_get_security_decision_count(ffi, NULL));

    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    /* Key generation rejection records the admin-set rule. */
    size_t gen_before = 0;
    assert_rnp_success(rnp_get_security_decision_count(ffi, &gen_before));
    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "RSA"));
    assert_int_equal(rnp_op_generate_execute(gen), RNP_ERROR_DEPRECATED_ALGORITHM);
    size_t gen_after = 0;
    assert_rnp_success(rnp_get_security_decision_count(ffi, &gen_after));
    bool found_generate = false;
    for (size_t idx = gen_before; idx < gen_after; idx++) {
        char *       operation = NULL;
        char *       algorithm = NULL;
        char *       origin = NULL;
        uint32_t     level = RNP_SECURITY_DEFAULT;
        rnp_result_t ret = rnp_get_security_decision_at(
          ffi, idx, &operation, NULL, &algorithm, &level, NULL, NULL, &origin, NULL);
        assert_rnp_success(ret);
        if (operation && algorithm && (std::string(operation) == "generate-key") &&
            (std::string(algorithm) == "RSA") && (level == RNP_SECURITY_PROHIBITED)) {
            found_generate = true;
            assert_string_equal(origin, "admin-set");
        }
        rnp_buffer_destroy(operation);
        rnp_buffer_destroy(algorithm);
        rnp_buffer_destroy(origin);
    }
    assert_true(found_generate);
    rnp_op_generate_destroy(gen);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_security_policy_environment)
{
    const char *      old_env = getenv("RNP_SECURITY_POLICY");
    const bool        had_env = old_env != NULL;
    const std::string saved = had_env ? old_env : "";

    const char *policy = "{\"rules\":[{\"algorithm\":\"CAST5\",\"action\":\"encrypt\","
                         "\"level\":\"prohibited\"}]}";
    setenv("RNP_SECURITY_POLICY", policy, 1);
    rnp_ffi_t    ffi = NULL;
    rnp_result_t ret = rnp_ffi_create(&ffi, "GPG", "GPG");
    if (had_env) {
        setenv("RNP_SECURITY_POLICY", saved.c_str(), 1);
    } else {
        unsetenv("RNP_SECURITY_POLICY");
    }
    assert_rnp_success(ret);
    assert_non_null(ffi);

    uint32_t flags = RNP_SECURITY_ENCRYPT;
    uint32_t level = RNP_SECURITY_DEFAULT;
    assert_rnp_success(rnp_get_security_rule(
      ffi, RNP_FEATURE_SYMM_ALG, "CAST5", 1800000000, &flags, NULL, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);

    size_t count = 0;
    assert_rnp_success(rnp_get_security_rule_count(ffi, &count));
    bool found_env = false;
    for (size_t idx = 0; idx < count; idx++) {
        char *origin = NULL;
        char *source = NULL;
        assert_rnp_success(rnp_get_security_rule_origin_at(ffi, idx, &origin, &source));
        if ((std::string(origin) == "environment") &&
            (std::string(source) == "RNP_SECURITY_POLICY")) {
            found_env = true;
        }
        rnp_buffer_destroy(origin);
        rnp_buffer_destroy(source);
    }
    assert_true(found_env);
    rnp_ffi_destroy(ffi);

    /* An invalid environment policy fails creation and reports a clear error. */
    const char *bad_policy = "{\"rules\":[{\"algorithm\":\"BOGUS\",\"level\":\"insecure\"}]}";
    setenv("RNP_SECURITY_POLICY", bad_policy, 1);
    ffi = NULL;
    ret = rnp_ffi_create(&ffi, "GPG", "GPG");
    if (had_env) {
        setenv("RNP_SECURITY_POLICY", saved.c_str(), 1);
    } else {
        unsetenv("RNP_SECURITY_POLICY");
    }
    assert_rnp_failure(ret);
    assert_null(ffi);
    char *err = NULL;
    assert_rnp_success(rnp_get_last_security_policy_error(&err));
    assert_non_null(err);
    EXPECT_NE(std::string(err).find("unknown algorithm 'BOGUS'"), std::string::npos);
    rnp_buffer_destroy(err);
}

TEST_F(rnp_tests, test_security_policy_v2_aead_seipd_version_encrypt)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(
      rnp_generate_key_ec(ffi, "NIST P-256", "seipd-policy@test", NULL, &key));

    char *      err = NULL;
    const char *deny_v1 =
      "{\"version\":2,\"rules\":[{\"type\":\"integrity\",\"mode\":\"aead\","
      "\"seipd_version\":1,\"action\":\"encrypt\",\"verdict\":\"deny\"}]}";
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, deny_v1, RNP_SECURITY_ORIGIN_POLICY_FILE, "seipd-deny.json", &err));
    assert_null(err);

    auto encrypt_once = [&](rnp_result_t &result) -> void {
        const char *     data = "seipd version policy test";
        rnp_input_t      input = NULL;
        rnp_output_t     output = NULL;
        rnp_op_encrypt_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data, strlen(data), true));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
        assert_rnp_success(rnp_op_encrypt_set_aead(op, "OCB"));
        result = rnp_op_encrypt_execute(op);
        rnp_op_encrypt_destroy(op);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
    };

    /* Default recipient AEAD encryption emits SEIPD version 1, so the rule must fire. */
    rnp_result_t result = RNP_SUCCESS;
    encrypt_once(result);
    assert_int_equal(result, RNP_ERROR_BAD_PARAMETERS);

    /* An explicit override allows the same subject and the operation succeeds. */
    const char *allow_v1 =
      "{\"version\":2,\"rules\":[{\"type\":\"integrity\",\"mode\":\"aead\","
      "\"seipd_version\":1,\"action\":\"encrypt\",\"verdict\":\"allow\","
      "\"override\":true}]}";
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, allow_v1, RNP_SECURITY_ORIGIN_POLICY_FILE, "seipd-allow.json", &err));
    assert_null(err);
    encrypt_once(result);
    assert_rnp_success(result);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_security_policy_v2_key_usage_operations)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(
      rnp_generate_key_ec(ffi, "NIST P-256", "usage-policy@test", NULL, &key));

    auto sign_once = [&](std::vector<uint8_t> *signed_out, rnp_result_t &result) -> void {
        const char *  data = "key usage policy test";
        rnp_input_t   input = NULL;
        rnp_output_t  output = NULL;
        rnp_op_sign_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data, strlen(data), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
        result = rnp_op_sign_add_signature(op, key, NULL);
        if (!result) {
            assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
            result = rnp_op_sign_execute(op);
        }
        if (!result && signed_out) {
            uint8_t *buf = NULL;
            size_t   len = 0;
            assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
            signed_out->assign(buf, buf + len);
        }
        rnp_op_sign_destroy(op);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
    };

    auto verify_once = [&](const std::vector<uint8_t> &msg, rnp_result_t &result) -> void {
        rnp_input_t     vin = NULL;
        rnp_output_t    vout = NULL;
        rnp_op_verify_t op = NULL;
        assert_rnp_success(rnp_input_from_memory(&vin, msg.data(), msg.size(), false));
        assert_rnp_success(rnp_output_to_memory(&vout, 0));
        assert_rnp_success(rnp_op_verify_create(&op, ffi, vin, vout));
        result = rnp_op_verify_execute(op);
        rnp_op_verify_destroy(op);
        rnp_input_destroy(vin);
        rnp_output_destroy(vout);
    };

    auto encrypt_once = [&](rnp_result_t &result) -> void {
        const char *     data = "key usage encryption test";
        rnp_input_t      input = NULL;
        rnp_output_t     output = NULL;
        rnp_op_encrypt_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data, strlen(data), true));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        result = rnp_op_encrypt_add_recipient(op, key);
        if (!result) {
            result = rnp_op_encrypt_execute(op);
        }
        rnp_op_encrypt_destroy(op);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
    };

    std::vector<uint8_t> signed_msg;
    rnp_result_t         result = RNP_SUCCESS;
    sign_once(&signed_msg, result);
    assert_rnp_success(result);
    assert_false(signed_msg.empty());
    verify_once(signed_msg, result);
    assert_rnp_success(result);
    encrypt_once(result);
    assert_rnp_success(result);

    /* Deny the sign and encrypt key usages for public keys. */
    char *      err = NULL;
    const char *policy =
      "{\"version\":2,\"rules\":["
      "{\"type\":\"public-key\",\"key_usage\":\"sign\",\"verdict\":\"deny\"},"
      "{\"type\":\"public-key\",\"key_usage\":\"encrypt\",\"verdict\":\"deny\"}]}";
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "key-usage-deny.json", &err));
    assert_null(err);

    sign_once(NULL, result);
    assert_int_equal(result, RNP_ERROR_NO_SUITABLE_KEY);
    verify_once(signed_msg, result);
    assert_rnp_failure(result);
    encrypt_once(result);
    assert_int_equal(result, RNP_ERROR_DEPRECATED_ALGORITHM);

    /* Key generation for a denied usage is refused too. */
    rnp_key_handle_t denied_key = NULL;
    assert_int_equal(
      rnp_generate_key_ec(ffi, "NIST P-256", "denied-usage@test", NULL, &denied_key),
      RNP_ERROR_DEPRECATED_ALGORITHM);
    assert_null(denied_key);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}
