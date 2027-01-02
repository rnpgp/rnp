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
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "crypto/alg_registry.h"
#include "rnp_tests.h"
#include "sec_policy.hpp"
#include "sec_profile.hpp"
#include "support.h"

namespace {

rnp::SecurityDecision
check_hash(const rnp::SecurityProfile &profile,
           pgp_hash_alg_t              halg,
           rnp::SecurityAction         action,
           uint64_t                    now)
{
    return rnp::check_hash_subject(profile, halg, action, rnp::SecurityUsage::Any, now);
}

rnp::SecurityDecision
check_aead(const rnp::SecurityProfile &profile,
           pgp_aead_alg_t              alg,
           rnp::SecurityAction         action,
           uint64_t                    now)
{
    rnp::SecuritySubject subject;
    subject.type = rnp::FeatureType::Aead;
    subject.feature = static_cast<int>(alg);
    subject.action = action;
    return profile.check(subject, now);
}

rnp::SecurityDecision
check_integrity(const rnp::SecurityProfile &profile,
                rnp::IntegrityMode          mode,
                rnp::SecurityAction         action,
                uint64_t                    now)
{
    rnp::SecuritySubject subject;
    subject.type = rnp::FeatureType::Integrity;
    subject.integrity = mode;
    subject.action = action;
    return profile.check(subject, now);
}

std::vector<uint8_t>
export_key_blob(rnp_key_handle_t key, uint32_t flags)
{
    std::vector<uint8_t> result;
    rnp_output_t         output = NULL;
    EXPECT_EQ(rnp_output_to_memory(&output, 0), RNP_SUCCESS);
    EXPECT_EQ(rnp_key_export(key, output, flags), RNP_SUCCESS);
    uint8_t *buf = NULL;
    size_t   len = 0;
    EXPECT_EQ(rnp_output_memory_get_buf(output, &buf, &len, false), RNP_SUCCESS);
    if (buf && len) {
        result.assign(buf, buf + len);
    }
    rnp_output_destroy(output);
    return result;
}

void
import_key_blob(rnp_ffi_t ffi, const std::vector<uint8_t> &blob, uint32_t flags)
{
    rnp_input_t input = NULL;
    ASSERT_EQ(rnp_input_from_memory(&input, blob.data(), blob.size(), true), RNP_SUCCESS);
    ASSERT_EQ(rnp_load_keys(ffi, "GPG", input, flags), RNP_SUCCESS);
    rnp_input_destroy(input);
}

std::vector<uint8_t>
sign_detached(rnp_ffi_t ffi, rnp_key_handle_t key, const char *hash, const std::string &data)
{
    std::vector<uint8_t> sig;
    rnp_input_t          input = NULL;
    rnp_output_t         output = NULL;
    rnp_op_sign_t        op = NULL;
    EXPECT_EQ(rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), true),
              RNP_SUCCESS);
    EXPECT_EQ(rnp_output_to_memory(&output, 0), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_detached_create(&op, ffi, input, output), RNP_SUCCESS);
    rnp_op_sign_signature_t sigp = NULL;
    EXPECT_EQ(rnp_op_sign_add_signature(op, key, &sigp), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_signature_set_hash(sigp, hash), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_execute(op), RNP_SUCCESS);
    uint8_t *buf = NULL;
    size_t   len = 0;
    EXPECT_EQ(rnp_output_memory_get_buf(output, &buf, &len, false), RNP_SUCCESS);
    if (buf && len) {
        sig.assign(buf, buf + len);
    }
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return sig;
}

rnp_result_t
verify_detached(rnp_ffi_t ffi, const std::vector<uint8_t> &sig, const std::string &data)
{
    rnp_input_t     input = NULL;
    rnp_input_t     siginput = NULL;
    rnp_op_verify_t verify = NULL;
    rnp_result_t    ret =
      rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), true);
    EXPECT_EQ(ret, RNP_SUCCESS);
    ret = rnp_input_from_memory(&siginput, sig.data(), sig.size(), true);
    EXPECT_EQ(ret, RNP_SUCCESS);
    ret = rnp_op_verify_detached_create(&verify, ffi, input, siginput);
    EXPECT_EQ(ret, RNP_SUCCESS);
    ret = rnp_op_verify_execute(verify);
    if (!ret) {
        size_t                    sigcount = 0;
        rnp_op_verify_signature_t vsig = NULL;
        EXPECT_EQ(rnp_op_verify_get_signature_count(verify, &sigcount), RNP_SUCCESS);
        EXPECT_EQ(sigcount, 1U);
        if (sigcount == 1) {
            EXPECT_EQ(rnp_op_verify_get_signature_at(verify, 0, &vsig), RNP_SUCCESS);
            ret = rnp_op_verify_signature_get_status(vsig);
        }
    }
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_input_destroy(siginput);
    return ret;
}

std::vector<uint8_t>
encrypt_to_password(rnp_ffi_t          ffi,
                    const std::string &data,
                    const char *       hash,
                    const char *       cipher,
                    const char *       aead = NULL)
{
    std::vector<uint8_t> encrypted;
    rnp_input_t          input = NULL;
    rnp_output_t         output = NULL;
    rnp_op_encrypt_t     op = NULL;
    EXPECT_EQ(rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), true),
              RNP_SUCCESS);
    EXPECT_EQ(rnp_output_to_memory(&output, 0), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_encrypt_create(&op, ffi, input, output), RNP_SUCCESS);
    if (aead) {
        EXPECT_EQ(rnp_op_encrypt_set_aead(op, aead), RNP_SUCCESS);
    }
    EXPECT_EQ(rnp_op_encrypt_set_cipher(op, cipher), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_encrypt_add_password(op, "password", hash, 0, cipher), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_encrypt_execute(op), RNP_SUCCESS);
    uint8_t *buf = NULL;
    size_t   len = 0;
    EXPECT_EQ(rnp_output_memory_get_buf(output, &buf, &len, false), RNP_SUCCESS);
    if (buf && len) {
        encrypted.assign(buf, buf + len);
    }
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return encrypted;
}

rnp_result_t
decrypt_message(rnp_ffi_t ffi, const std::vector<uint8_t> &encrypted, std::string &plaintext)
{
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;
    plaintext.clear();
    rnp_result_t ret = rnp_input_from_memory(&input, encrypted.data(), encrypted.size(), true);
    EXPECT_EQ(ret, RNP_SUCCESS);
    ret = rnp_output_to_memory(&output, 0);
    EXPECT_EQ(ret, RNP_SUCCESS);
    ret = rnp_op_verify_create(&verify, ffi, input, output);
    EXPECT_EQ(ret, RNP_SUCCESS);
    ret = rnp_op_verify_execute(verify);
    if (ret == RNP_SUCCESS) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        EXPECT_EQ(rnp_output_memory_get_buf(output, &buf, &len, false), RNP_SUCCESS);
        if (buf && len) {
            plaintext.assign(reinterpret_cast<const char *>(buf), len);
        }
    }
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return ret;
}

std::string
get_fingerprint(rnp_key_handle_t key)
{
    char *fp = NULL;
    EXPECT_EQ(rnp_key_get_fprint(key, &fp), RNP_SUCCESS);
    std::string result(fp ? fp : "");
    rnp_buffer_destroy(fp);
    return result;
}

} // namespace

TEST_F(rnp_tests, test_security_devs_rule_matrix)
{
    const uint64_t now = 1800000000;
    auto           profile = rnp::compile_security_profile(rnp::BuiltinProfile::DeVs);

    /* Every row compiled from the de-vs profile must deny a subject it
     * matches when evaluated on its own, and the row must carry the de-vs
     * source. The compiled profile also includes the base default rows, some
     * of which carry an equally strict action-specific deny (for example the
     * unprotected-integrity rule); those may win the same-subject ranking
     * while still denying the subject. */
    rnp::SecurityProfile only_devs;
    for (const auto &rule : profile.rules()) {
        if (rule.source == "de-vs") {
            only_devs.add_rule(rule);
        }
    }
    size_t checked = 0;
    for (const auto &rule : only_devs.rules()) {
        EXPECT_EQ(rule.verdict, rnp::SecurityVerdict::Deny) << rule.source;
        EXPECT_EQ(rule.level, rnp::SecurityLevel::Disabled);
        rnp::SecuritySubject subject;
        subject.type = rule.type;
        subject.feature = rule.feature;
        subject.action = rule.action;
        if (rule.type == rnp::FeatureType::PublicKey) {
            if (rule.feature < 0) {
                subject.curve = rule.curve;
            } else if (rule.min_bits) {
                subject.bits = rule.min_bits - 1;
            }
            if (rule.curve) {
                subject.curve = rule.curve;
            }
        } else if (rule.type == rnp::FeatureType::S2k) {
            subject.s2k_type = rule.s2k_type;
        } else if (rule.type == rnp::FeatureType::Integrity) {
            subject.integrity = rule.integrity;
        }
        rnp::SecurityDecision decision = only_devs.check(subject, now);
        EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Deny)
          << rnp::security_rule_summary(rule);
        EXPECT_TRUE(decision.matched);
        EXPECT_EQ(decision.source, "de-vs");
        EXPECT_EQ(profile.check(subject, now).verdict, rnp::SecurityVerdict::Deny);
        checked++;
    }
    ASSERT_GT(checked, 0U);

    /* Approved hashes: SHA-2 family of at least 256 bits. */
    for (auto alg : {PGP_HASH_SHA256, PGP_HASH_SHA384, PGP_HASH_SHA512}) {
        for (auto action : {rnp::SecurityAction::SignData,
                            rnp::SecurityAction::VerifyData,
                            rnp::SecurityAction::Encrypt,
                            rnp::SecurityAction::Decrypt}) {
            EXPECT_EQ(check_hash(profile, alg, action, now).verdict,
                      rnp::SecurityVerdict::Allow);
        }
    }
    for (auto alg : {PGP_HASH_MD5,
                     PGP_HASH_SHA1,
                     PGP_HASH_SHA224,
                     PGP_HASH_RIPEMD,
                     PGP_HASH_SHA3_256,
                     PGP_HASH_SHA3_512,
                     PGP_HASH_SM3}) {
        auto decision = check_hash(profile, alg, rnp::SecurityAction::SignData, now);
        EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Deny);
        EXPECT_EQ(decision.source, "de-vs");
    }

    /* Approved ciphers: AES-128/192/256. */
    for (auto alg : {PGP_SA_AES_128, PGP_SA_AES_192, PGP_SA_AES_256}) {
        for (auto action : {rnp::SecurityAction::Encrypt, rnp::SecurityAction::Decrypt}) {
            EXPECT_EQ(rnp::check_cipher_subject(profile, alg, action, now).verdict,
                      rnp::SecurityVerdict::Allow);
        }
    }
    for (auto alg : {PGP_SA_IDEA,
                     PGP_SA_TRIPLEDES,
                     PGP_SA_CAST5,
                     PGP_SA_BLOWFISH,
                     PGP_SA_TWOFISH,
                     PGP_SA_CAMELLIA_128,
                     PGP_SA_CAMELLIA_192,
                     PGP_SA_CAMELLIA_256}) {
        auto decision =
          rnp::check_cipher_subject(profile, alg, rnp::SecurityAction::Encrypt, now);
        EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Deny);
        EXPECT_EQ(decision.source, "de-vs");
    }

    /* Approved public-key algorithms and curves. */
    struct pk_case {
        pgp_pubkey_alg_t     alg;
        uint32_t             bits;
        pgp_curve_t          curve;
        rnp::SecurityAction  action;
        rnp::SecurityVerdict verdict;
    } pk_cases[] = {
      {PGP_PKA_ECDSA,
       0,
       PGP_CURVE_NIST_P_256,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_ECDSA,
       0,
       PGP_CURVE_NIST_P_384,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_ECDSA,
       0,
       PGP_CURVE_NIST_P_521,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_ECDSA,
       0,
       PGP_CURVE_BP256,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_ECDSA,
       0,
       PGP_CURVE_BP384,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_ECDSA,
       0,
       PGP_CURVE_BP512,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_ECDH,
       0,
       PGP_CURVE_NIST_P_256,
       rnp::SecurityAction::Encrypt,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_ECDH,
       0,
       PGP_CURVE_BP512,
       rnp::SecurityAction::Encrypt,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_RSA,
       3072,
       PGP_CURVE_UNKNOWN,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_RSA,
       4096,
       PGP_CURVE_UNKNOWN,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_RSA,
       2048,
       PGP_CURVE_UNKNOWN,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Deny},
      {PGP_PKA_RSA,
       1024,
       PGP_CURVE_UNKNOWN,
       rnp::SecurityAction::Encrypt,
       rnp::SecurityVerdict::Deny},
      {PGP_PKA_ECDSA,
       0,
       PGP_CURVE_P256K1,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Deny},
      {PGP_PKA_ECDSA,
       0,
       PGP_CURVE_SM2_P_256,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Deny},
      {PGP_PKA_ECDH,
       0,
       PGP_CURVE_ED25519,
       rnp::SecurityAction::Encrypt,
       rnp::SecurityVerdict::Deny},
      {PGP_PKA_ECDH,
       0,
       PGP_CURVE_25519,
       rnp::SecurityAction::Encrypt,
       rnp::SecurityVerdict::Deny},
      {PGP_PKA_ECDH,
       0,
       PGP_CURVE_NIST_P_256,
       rnp::SecurityAction::Encrypt,
       rnp::SecurityVerdict::Allow},
      {PGP_PKA_EDDSA,
       0,
       PGP_CURVE_UNKNOWN,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Deny},
      {PGP_PKA_DSA,
       3072,
       PGP_CURVE_UNKNOWN,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Deny},
      {PGP_PKA_ELGAMAL,
       3072,
       PGP_CURVE_UNKNOWN,
       rnp::SecurityAction::Encrypt,
       rnp::SecurityVerdict::Deny},
      {PGP_PKA_SM2,
       256,
       PGP_CURVE_SM2_P_256,
       rnp::SecurityAction::SignData,
       rnp::SecurityVerdict::Deny},
    };
    for (const auto &c : pk_cases) {
        rnp::SecurityVerdict verdict =
          rnp::check_public_key_subject(profile, c.alg, c.bits, c.curve, 4, c.action, now);
        EXPECT_EQ(verdict, c.verdict)
          << rnp::registry::pk_name_by_id(c.alg) << " curve=" << c.curve;
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    EXPECT_EQ(rnp::check_public_key_subject(profile,
                                            PGP_PKA_ED25519,
                                            256,
                                            PGP_CURVE_ED25519,
                                            6,
                                            rnp::SecurityAction::SignData,
                                            now),
              rnp::SecurityVerdict::Deny);
    EXPECT_EQ(
      rnp::check_public_key_subject(
        profile, PGP_PKA_X25519, 256, PGP_CURVE_25519, 6, rnp::SecurityAction::Encrypt, now),
      rnp::SecurityVerdict::Deny);
    EXPECT_EQ(
      rnp::check_public_key_subject(
        profile, PGP_PKA_ED448, 448, PGP_CURVE_ED448, 6, rnp::SecurityAction::SignData, now),
      rnp::SecurityVerdict::Deny);
    EXPECT_EQ(
      rnp::check_public_key_subject(
        profile, PGP_PKA_X448, 448, PGP_CURVE_448, 6, rnp::SecurityAction::Encrypt, now),
      rnp::SecurityVerdict::Deny);
#endif

    /* AEAD modes: TR-03116-4 requires CFB+MDC, so all RFC 9580 AEAD modes
     * (EAX, OCB, GCM) are denied. */
    for (auto alg : {PGP_AEAD_EAX, PGP_AEAD_OCB, PGP_AEAD_GCM}) {
        auto decision = check_aead(profile, alg, rnp::SecurityAction::Encrypt, now);
        EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Deny);
        EXPECT_EQ(decision.source, "de-vs");
    }

    /* S2K: iterated-and-salted only. */
    for (auto action : {rnp::SecurityAction::Encrypt, rnp::SecurityAction::Decrypt}) {
        EXPECT_EQ(
          rnp::check_s2k_subject(profile, rnp::S2K_TYPE_ITERATED, 65536, action, now).verdict,
          rnp::SecurityVerdict::Allow);
        for (auto s2k : {rnp::S2K_TYPE_SIMPLE,
                         rnp::S2K_TYPE_SALTED,
                         rnp::S2K_TYPE_ARGON2,
                         rnp::S2K_TYPE_EXPERIMENTAL}) {
            auto decision = rnp::check_s2k_subject(profile, s2k, 0, action, now);
            EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Deny);
            EXPECT_EQ(decision.source, "de-vs");
        }
    }

    /* Integrity: MDC (or authenticated AEAD) required; no integrity denied. */
    for (auto mode : {rnp::IntegrityMode::Mdc, rnp::IntegrityMode::Aead}) {
        EXPECT_EQ(check_integrity(profile, mode, rnp::SecurityAction::Decrypt, now).verdict,
                  rnp::SecurityVerdict::Allow);
    }
    EXPECT_EQ(
      check_integrity(profile, rnp::IntegrityMode::None, rnp::SecurityAction::Decrypt, now)
        .verdict,
      rnp::SecurityVerdict::Deny);

    /* Preset selection and replacement, and locked system rules surviving a
     * preset change and a rule clear. */
    rnp::SecurityProfile alias_profile;
    std::string          alias_error;
    ASSERT_TRUE(
      alias_profile.apply_named_policy("bsi", rnp::RuleOrigin::AdminSet, "bsi", alias_error));
    EXPECT_EQ(
      check_hash(alias_profile, PGP_HASH_SHA1, rnp::SecurityAction::SignData, now).verdict,
      rnp::SecurityVerdict::Deny);

    rnp::SecurityProfile preset;
    ASSERT_TRUE(preset.set_preset(
      rnp::SecurityPreset::DeVs, rnp::RuleOrigin::Environment, "--security-profile"));
    EXPECT_STREQ(preset.preset_name(), "de-vs");
    EXPECT_EQ(check_hash(preset, PGP_HASH_SHA1, rnp::SecurityAction::SignData, now).verdict,
              rnp::SecurityVerdict::Deny);
    rnp::SecurityRule locked(rnp::FeatureType::Cipher, -1, rnp::SecurityLevel::Disabled);
    locked.verdict = rnp::SecurityVerdict::Deny;
    locked.locked = true;
    locked.source = "system.conf";
    preset.add_rule(locked);
    ASSERT_TRUE(
      preset.set_preset(rnp::SecurityPreset::Hybrid, rnp::RuleOrigin::Builtin, NULL));
    EXPECT_EQ(check_hash(preset, PGP_HASH_SHA1, rnp::SecurityAction::SignData, now).verdict,
              rnp::SecurityVerdict::Allow);
    EXPECT_EQ(
      rnp::check_cipher_subject(preset, PGP_SA_AES_256, rnp::SecurityAction::Encrypt, now)
        .verdict,
      rnp::SecurityVerdict::Deny);
    preset.clear_rules();
    EXPECT_EQ(
      rnp::check_cipher_subject(preset, PGP_SA_AES_256, rnp::SecurityAction::Encrypt, now)
        .verdict,
      rnp::SecurityVerdict::Deny);
    EXPECT_EQ(preset.size(), 1U);
}

TEST_F(rnp_tests, test_security_devs_ffi_enforcement)
{
    const std::string data = "de-vs enforcement payload";
    rnp_ffi_t         ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    char *err = NULL;
    assert_rnp_success(rnp_ffi_apply_security_profile(
      ffi, "de-vs", RNP_SECURITY_ORIGIN_ADMIN_SET, "de-vs-test", &err));
    assert_null(err);

    /* Rule inspection through the FFI. */
    uint32_t flags = 0;
    uint64_t from = 0;
    uint32_t level = RNP_SECURITY_DEFAULT;
    assert_rnp_success(rnp_get_security_rule(
      ffi, RNP_FEATURE_HASH_ALG, "SHA1", 1800000000, &flags, &from, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);
    assert_rnp_success(rnp_get_security_rule(
      ffi, RNP_FEATURE_SYMM_ALG, "CAST5", 1800000000, &flags, &from, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);
    assert_rnp_success(rnp_get_security_rule(
      ffi, RNP_FEATURE_HASH_ALG, "SHA256", 1800000000, &flags, &from, &level));
    assert_int_equal(level, RNP_SECURITY_DEFAULT);
    {
        rnp_security_subject_t subject{};
        subject.type = "public-key";
        subject.algorithm = "RSA";
        subject.operation = "sign";
        subject.bits = 2048;
        uint32_t verdict = RNP_SECURITY_VERDICT_ALLOW;
        uint32_t sub_level = RNP_SECURITY_DEFAULT;
        char *   origin = NULL;
        char *   source = NULL;
        assert_rnp_success(rnp_security_evaluate_subject(
          ffi, &subject, 1800000000, &verdict, &sub_level, NULL, &origin, &source));
        assert_int_equal(verdict, RNP_SECURITY_VERDICT_DENY);
        assert_int_equal(sub_level, RNP_SECURITY_PROHIBITED);
        assert_string_equal(origin, "admin-set");
        rnp_buffer_destroy(origin);
        rnp_buffer_destroy(source);
        subject.bits = 3072;
        verdict = RNP_SECURITY_VERDICT_ALLOW;
        assert_rnp_success(rnp_security_evaluate_subject(
          ffi, &subject, 1800000000, &verdict, NULL, NULL, NULL, NULL));
        assert_int_equal(verdict, RNP_SECURITY_VERDICT_ALLOW);
    }

    /* Key generation follows the profile: ECDSA P-256 is approved; RSA 2048,
     * secp256k1 and EdDSA are not. */
    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(gen, 2048));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "weak-rsa@test"));
    assert_int_equal(rnp_op_generate_execute(gen), RNP_ERROR_DEPRECATED_ALGORITHM);
    rnp_op_generate_destroy(gen);
    gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "secp256k1"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "k1@test"));
    assert_int_equal(rnp_op_generate_execute(gen), RNP_ERROR_DEPRECATED_ALGORITHM);
    rnp_op_generate_destroy(gen);
    gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "EDDSA"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "eddsa@test"));
    assert_int_equal(rnp_op_generate_execute(gen), RNP_ERROR_DEPRECATED_ALGORITHM);
    rnp_op_generate_destroy(gen);

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_generate_key_ex(
      ffi, "ECDSA", "ECDH", 0, 0, "NIST P-256", "NIST P-256", "devs@test", NULL, &key));
    assert_non_null(key);

    /* Signing: SHA-256 succeeds, SHA-1 is refused. */
    {
        rnp_input_t   input = NULL;
        rnp_output_t  output = NULL;
        rnp_op_sign_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), true));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_hash(op, "SHA1"));
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
        assert_int_equal(rnp_op_sign_execute(op), RNP_ERROR_SIG_WEAK_HASH);
        rnp_op_sign_destroy(op);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
    }
    auto sig = sign_detached(ffi, key, "SHA256", data);
    assert_false(sig.empty());
    assert_rnp_success(verify_detached(ffi, sig, data));

    /* Verification of a SHA-1 signature and of an RSA-2048 signature made
     * outside the profile is refused after importing the public keys. */
    {
        rnp_ffi_t loose = NULL;
        assert_rnp_success(rnp_ffi_create(&loose, "GPG", "GPG"));
        assert_rnp_success(
          rnp_add_security_rule(loose,
                                RNP_FEATURE_HASH_ALG,
                                "SHA1",
                                RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_DATA,
                                0,
                                RNP_SECURITY_DEFAULT));
        /* RSA-3072 is approved by the profile, so a SHA-1 signature made with
         * it isolates the hash rule on verification; the same key verifies
         * with SHA-256. */
        rnp_key_handle_t loose_rsa_strong = NULL;
        assert_rnp_success(rnp_generate_key_ex(loose,
                                               "RSA",
                                               NULL,
                                               3072,
                                               0,
                                               NULL,
                                               NULL,
                                               "loose-rsa3072@test",
                                               NULL,
                                               &loose_rsa_strong));
        import_key_blob(ffi,
                        export_key_blob(loose_rsa_strong, RNP_KEY_EXPORT_PUBLIC),
                        RNP_LOAD_SAVE_PUBLIC_KEYS);
        auto sha1_sig = sign_detached(loose, loose_rsa_strong, "SHA1", data);
        assert_false(sha1_sig.empty());
        assert_rnp_failure(verify_detached(ffi, sha1_sig, data));
        auto strong_sig = sign_detached(loose, loose_rsa_strong, "SHA256", data);
        assert_false(strong_sig.empty());
        assert_rnp_success(verify_detached(ffi, strong_sig, data));
        rnp_key_handle_destroy(loose_rsa_strong);

        rnp_key_handle_t loose_rsa = NULL;
        assert_rnp_success(rnp_generate_key_ex(
          loose, "RSA", NULL, 2048, 0, NULL, NULL, "loose-rsa@test", NULL, &loose_rsa));
        auto rsa_sig = sign_detached(loose, loose_rsa, "SHA256", data);
        assert_false(rsa_sig.empty());
        import_key_blob(
          ffi, export_key_blob(loose_rsa, RNP_KEY_EXPORT_PUBLIC), RNP_LOAD_SAVE_PUBLIC_KEYS);
        assert_rnp_failure(verify_detached(ffi, rsa_sig, data));
        rnp_key_handle_destroy(loose_rsa);

        /* Use a loose key to produce a weak-S2K protected secret key for
         * the key-protection check below. */
        rnp_protection_params_t simple = {};
        simple.cipher = "AES256";
        simple.hash = "SHA256";
        simple.s2k_type = "Simple";
        rnp_key_handle_t loose_ec = NULL;
        assert_rnp_success(
          rnp_generate_key_ec(loose, "NIST P-256", "weak-s2k@test", NULL, &loose_ec));
        assert_rnp_success(rnp_key_protect_ex(loose_ec, "password", &simple));
        std::string weak_fp = get_fingerprint(loose_ec);
        auto        weak_blob = export_key_blob(loose_ec, RNP_KEY_EXPORT_SECRET);
        import_key_blob(ffi, weak_blob, RNP_LOAD_SAVE_SECRET_KEYS);
        rnp_key_handle_t weak_key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "fingerprint", weak_fp.c_str(), &weak_key));
        assert_non_null(weak_key);
        assert_int_equal(rnp_key_unlock(weak_key, "password"), RNP_ERROR_DEPRECATED_ALGORITHM);
        rnp_key_handle_destroy(weak_key);
        rnp_key_handle_destroy(loose_ec);
        rnp_ffi_destroy(loose);
    }

    /* Recipient encryption and decryption with the approved ECDH P-256 key. */
    std::vector<uint8_t> recipient_msg;
    {
        rnp_input_t      input = NULL;
        rnp_output_t     output = NULL;
        rnp_op_encrypt_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), true));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
        assert_rnp_success(rnp_op_encrypt_execute(op));
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        recipient_msg.assign(buf, buf + len);
        rnp_op_encrypt_destroy(op);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
    }
    std::string plain;
    assert_rnp_success(decrypt_message(ffi, recipient_msg, plain));
    assert_string_equal(plain.c_str(), data.c_str());

    /* Password encryption: approved cipher/hash and OCB AEAD succeed; CAST5
     * and SHA-1 are refused. */
    auto pw_msg = encrypt_to_password(ffi, data, "SHA256", "AES256");
    assert_false(pw_msg.empty());
    assert_rnp_success(decrypt_message(ffi, pw_msg, plain));
    assert_string_equal(plain.c_str(), data.c_str());

    /* AEAD modes are denied by the de-vs matrix: OCB encryption is refused. */
    {
        rnp_input_t      ainput = NULL;
        rnp_output_t     aoutput = NULL;
        rnp_op_encrypt_t aop = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&ainput, (const uint8_t *) data.data(), data.size(), true));
        assert_rnp_success(rnp_output_to_memory(&aoutput, 0));
        assert_rnp_success(rnp_op_encrypt_create(&aop, ffi, ainput, aoutput));
        assert_rnp_success(rnp_op_encrypt_set_aead(aop, "OCB"));
        assert_rnp_success(rnp_op_encrypt_set_cipher(aop, "AES256"));
        assert_rnp_success(
          rnp_op_encrypt_add_password(aop, "password", "SHA256", 0, "AES256"));
        assert_int_equal(rnp_op_encrypt_execute(aop), RNP_ERROR_BAD_PARAMETERS);
        rnp_op_encrypt_destroy(aop);
        rnp_input_destroy(ainput);
        rnp_output_destroy(aoutput);
    }

    {
        rnp_input_t      input = NULL;
        rnp_output_t     output = NULL;
        rnp_op_encrypt_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), true));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        assert_int_equal(rnp_op_encrypt_add_password(op, "password", "SHA256", 0, "CAST5"),
                         RNP_ERROR_BAD_PARAMETERS);
        assert_int_equal(rnp_op_encrypt_add_password(op, "password", "SHA1", 0, "AES256"),
                         RNP_ERROR_BAD_PARAMETERS);
        rnp_op_encrypt_destroy(op);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
    }

    /* Decryption of a CAST5 ciphertext produced outside the profile is
     * refused; an AES-256 ciphertext decrypts. */
    {
        rnp_ffi_t loose_enc = NULL;
        assert_rnp_success(rnp_ffi_create(&loose_enc, "GPG", "GPG"));
        /* Remove the default CAST5 encrypt rule on the producer FFI. */
        assert_rnp_success(rnp_remove_security_rule(
          loose_enc, RNP_FEATURE_SYMM_ALG, "CAST5", 0, RNP_SECURITY_REMOVE_ALL, 0, NULL));
        auto cast5_msg = encrypt_to_password(loose_enc, data, "SHA256", "CAST5");
        assert_false(cast5_msg.empty());
        auto aes_msg = encrypt_to_password(loose_enc, data, "SHA256", "AES256");
        assert_rnp_failure(decrypt_message(ffi, cast5_msg, plain));
        assert_rnp_success(decrypt_message(ffi, aes_msg, plain));
        assert_string_equal(plain.c_str(), data.c_str());
        rnp_ffi_destroy(loose_enc);
    }

    /* Key protection (S2K creation): iterated SHA-256 succeeds; SHA-1,
     * simple, salted and Argon2 S2K are refused. */
    assert_rnp_success(rnp_key_protect(key, "password", "AES256", NULL, "SHA256", 0));
    assert_rnp_success(rnp_key_unlock(key, "password"));
    assert_rnp_success(rnp_key_lock(key));
    assert_rnp_success(rnp_key_unprotect(key, "password"));
    assert_rnp_success(rnp_key_protect(key, "password", "AES256", NULL, "SHA256", 0));
    rnp_key_lock(key);
    assert_int_equal(rnp_key_protect(key, "password", "AES256", NULL, "SHA1", 0),
                     RNP_ERROR_DEPRECATED_ALGORITHM);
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

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);

    /* The preset constant selects the same matrix. */
    rnp_ffi_t preset_ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&preset_ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_security_preset(preset_ffi, RNP_SECURITY_PRESET_DE_VS));
    assert_rnp_success(rnp_get_security_rule(
      preset_ffi, RNP_FEATURE_HASH_ALG, "SHA1", 1800000000, &flags, &from, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);
    assert_rnp_success(rnp_get_security_rule(
      preset_ffi, RNP_FEATURE_SYMM_ALG, "AES256", 1800000000, &flags, &from, &level));
    assert_int_equal(level, RNP_SECURITY_DEFAULT);
    assert_rnp_success(rnp_ffi_set_security_preset(preset_ffi, RNP_SECURITY_PRESET_HYBRID));
    assert_rnp_success(rnp_get_security_rule(
      preset_ffi, RNP_FEATURE_HASH_ALG, "SHA1", 1800000000, &flags, &from, &level));
    assert_int_not_equal(level, RNP_SECURITY_PROHIBITED);
    rnp_ffi_destroy(preset_ffi);
}

TEST_F(rnp_tests, test_security_system_crypto_policy)
{
    const uint64_t now = 1800000000;

    /* Valid configuration: minimum strength, allow/deny lists and locked
     * rules with system origin and file path source. */
    const std::string config = "# distro policy\n"
                               "locked = true\n"
                               "min_strength = 112\n"
                               "allow-hash = SHA256, SHA384\n"
                               "deny-cipher = AES256\n"
                               "allow-curve = NIST P-256, brainpoolP256r1\n"
                               "allow-s2k = iterated\n"
                               "allow-integrity = mdc\n"
                               "allow-aead = OCB\n";
    std::vector<rnp::SecurityRule> rules;
    std::string                    error;
    assert_rnp_success(rnp::parse_system_crypto_policy_text(
      config, "/etc/rnp/system-crypto-policy.conf", rnp::RuleOrigin::System, rules, error));
    assert_true(error.empty());
    assert_false(rules.empty());
    for (const auto &rule : rules) {
        EXPECT_EQ(rule.origin, rnp::RuleOrigin::System);
        EXPECT_EQ(rule.source, "/etc/rnp/system-crypto-policy.conf");
        EXPECT_TRUE(rule.locked);
    }
    rnp::SecurityProfile profile;
    for (const auto &rule : rules) {
        profile.add_rule(rule);
    }
    EXPECT_EQ(check_hash(profile, PGP_HASH_SHA1, rnp::SecurityAction::SignData, now).verdict,
              rnp::SecurityVerdict::Deny);
    EXPECT_EQ(check_hash(profile, PGP_HASH_SHA256, rnp::SecurityAction::SignData, now).verdict,
              rnp::SecurityVerdict::Allow);
    EXPECT_EQ(check_hash(profile, PGP_HASH_SHA512, rnp::SecurityAction::SignData, now).verdict,
              rnp::SecurityVerdict::Deny); /* not in allow-hash */
    EXPECT_EQ(
      rnp::check_cipher_subject(profile, PGP_SA_AES_256, rnp::SecurityAction::Encrypt, now)
        .verdict,
      rnp::SecurityVerdict::Deny); /* explicit deny-cipher */
    EXPECT_EQ(
      rnp::check_cipher_subject(profile, PGP_SA_AES_128, rnp::SecurityAction::Encrypt, now)
        .verdict,
      rnp::SecurityVerdict::Allow); /* de-vs allows AES */
    EXPECT_EQ(rnp::check_public_key_subject(profile,
                                            PGP_PKA_ECDSA,
                                            0,
                                            PGP_CURVE_NIST_P_256,
                                            4,
                                            rnp::SecurityAction::SignData,
                                            now),
              rnp::SecurityVerdict::Allow);
    EXPECT_EQ(rnp::check_public_key_subject(profile,
                                            PGP_PKA_ECDSA,
                                            0,
                                            PGP_CURVE_NIST_P_384,
                                            4,
                                            rnp::SecurityAction::SignData,
                                            now),
              rnp::SecurityVerdict::Deny); /* not in allow-curve */
    EXPECT_EQ(rnp::check_s2k_subject(
                profile, rnp::S2K_TYPE_ITERATED, 65536, rnp::SecurityAction::Encrypt, now)
                .verdict,
              rnp::SecurityVerdict::Allow);
    EXPECT_EQ(rnp::check_s2k_subject(
                profile, rnp::S2K_TYPE_SIMPLE, 0, rnp::SecurityAction::Encrypt, now)
                .verdict,
              rnp::SecurityVerdict::Deny);
    EXPECT_EQ(
      check_integrity(profile, rnp::IntegrityMode::Mdc, rnp::SecurityAction::Decrypt, now)
        .verdict,
      rnp::SecurityVerdict::Allow);
    EXPECT_EQ(
      check_integrity(profile, rnp::IntegrityMode::Aead, rnp::SecurityAction::Decrypt, now)
        .verdict,
      rnp::SecurityVerdict::Deny);
    EXPECT_EQ(check_aead(profile, PGP_AEAD_OCB, rnp::SecurityAction::Encrypt, now).verdict,
              rnp::SecurityVerdict::Allow);
    EXPECT_EQ(check_aead(profile, PGP_AEAD_GCM, rnp::SecurityAction::Encrypt, now).verdict,
              rnp::SecurityVerdict::Deny);
    {
        rnp::SecuritySubject weak;
        weak.type = rnp::FeatureType::Any;
        weak.strength = 80;
        weak.strength_set = true;
        auto decision = profile.check(weak, now);
        EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Deny);
        EXPECT_EQ(decision.source, "/etc/rnp/system-crypto-policy.conf");
    }

    /* A single curve name containing spaces is accepted without commas. */
    {
        std::vector<rnp::SecurityRule> curve_rules;
        std::string                    curve_error;
        assert_rnp_success(rnp::parse_system_crypto_policy_text("allow-curve = NIST P-256\n",
                                                                "curve.conf",
                                                                rnp::RuleOrigin::System,
                                                                curve_rules,
                                                                curve_error));
        rnp::SecurityProfile curve_profile;
        for (const auto &rule : curve_rules) {
            curve_profile.add_rule(rule);
        }
        EXPECT_EQ(rnp::check_public_key_subject(curve_profile,
                                                PGP_PKA_ECDSA,
                                                0,
                                                PGP_CURVE_NIST_P_256,
                                                4,
                                                rnp::SecurityAction::SignData,
                                                now),
                  rnp::SecurityVerdict::Allow);
        EXPECT_EQ(rnp::check_public_key_subject(curve_profile,
                                                PGP_PKA_ECDSA,
                                                0,
                                                PGP_CURVE_NIST_P_384,
                                                4,
                                                rnp::SecurityAction::SignData,
                                                now),
                  rnp::SecurityVerdict::Deny);
    }

    /* Parse diagnostics. */
    struct bad_case {
        const char *text;
        const char *needle;
    } bad_cases[] = {
      {"profile\n", "expected key = value"},
      {"bogus = value\n", "unknown policy key"},
      {"profile = no-such-profile\n", "unknown profile"},
      {"locked = maybe\n", "invalid boolean"},
      {"min_strength = 0\n", "invalid min_strength"},
      {"allow-hash = AES256\n", "unknown hash algorithm"},
      {"deny-cipher = BOGUS\n", "unknown cipher algorithm"},
      {"allow-curve = no-such-curve\n", "unknown curve algorithm"},
      {"allow-integrity = bogus\n", "unknown integrity algorithm"},
      {"allow-s2k = bogus\n", "unknown s2k algorithm"},
    };
    for (const auto &bad : bad_cases) {
        std::vector<rnp::SecurityRule> scratch;
        std::string                    err;
        rnp_result_t                   ret = rnp::parse_system_crypto_policy_text(
          bad.text, "bad.conf", rnp::RuleOrigin::System, scratch, err);
        EXPECT_NE(ret, RNP_SUCCESS);
        EXPECT_NE(err.find(bad.needle), std::string::npos) << bad.text << " -> " << err;
        EXPECT_TRUE(scratch.empty());
    }

    /* FFI loader: locked rules, precedence over later policy files, removal
     * attempts and explain output including locked=yes. */
    const std::string locked_path = rnp::path::append(m_dir, "system-policy.conf");
    str_to_file(locked_path, "profile = de-vs\nlocked = true\ndeny-cipher = AES256\n");
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_failure(rnp_load_system_crypto_policy_file(NULL, locked_path.c_str(), NULL));
    assert_rnp_failure(rnp_load_system_crypto_policy_file(ffi, NULL, NULL));
    char *err = NULL;
    assert_rnp_success(rnp_load_system_crypto_policy_file(ffi, locked_path.c_str(), &err));
    assert_null(err);
    char *report = NULL;
    assert_rnp_success(rnp_explain_security_policy(ffi, "encrypt", "AES256", &report, &err));
    assert_null(err);
    assert_non_null(report);
    {
        std::string text(report);
        EXPECT_NE(text.find("decision: rejected"), std::string::npos) << text;
        EXPECT_NE(text.find("locked=yes"), std::string::npos) << text;
        EXPECT_NE(text.find("origin: system"), std::string::npos) << text;
        EXPECT_NE(text.find(locked_path), std::string::npos) << text;
    }
    rnp_buffer_destroy(report);

    /* A later JSON override and a named preset cannot relax the locked rule. */
    assert_rnp_success(rnp_load_security_policy_json(
      ffi,
      "{\"version\":2,\"rules\":[{\"type\":\"cipher\",\"algorithm\":\"AES256\","
      "\"action\":\"encrypt\",\"verdict\":\"allow\",\"override\":true}]}",
      RNP_SECURITY_ORIGIN_POLICY_FILE,
      "override.json",
      &err));
    assert_null(err);
    assert_rnp_success(rnp_explain_security_policy(ffi, "encrypt", "AES256", &report, &err));
    EXPECT_NE(std::string(report).find("decision: rejected"), std::string::npos);
    rnp_buffer_destroy(report);
    assert_rnp_success(rnp_ffi_apply_security_profile(
      ffi, "hybrid", RNP_SECURITY_ORIGIN_ADMIN_SET, "test", &err));
    assert_null(err);
    assert_rnp_success(rnp_explain_security_policy(ffi, "encrypt", "AES256", &report, &err));
    EXPECT_NE(std::string(report).find("decision: rejected"), std::string::npos);
    rnp_buffer_destroy(report);

    /* Clearing all rules and targeted removal preserve locked rules. */
    size_t removed = 0;
    assert_rnp_success(rnp_remove_security_rule(ffi, NULL, NULL, 0, 0, 0, &removed));
    assert_rnp_success(rnp_remove_security_rule(
      ffi, RNP_FEATURE_SYMM_ALG, "AES256", 0, RNP_SECURITY_REMOVE_ALL, 0, &removed));
    size_t count = 0;
    assert_rnp_success(rnp_get_security_rule_count(ffi, &count));
    assert_true(count > 0U);
    assert_rnp_success(rnp_explain_security_policy(ffi, "encrypt", "AES256", &report, &err));
    EXPECT_NE(std::string(report).find("decision: rejected"), std::string::npos);
    rnp_buffer_destroy(report);

    /* Missing and malformed files return diagnostics. */
    const std::string missing = rnp::path::append(m_dir, "does-not-exist.conf");
    assert_int_equal(rnp_load_system_crypto_policy_file(ffi, missing.c_str(), &err),
                     RNP_ERROR_READ);
    assert_non_null(err);
    EXPECT_NE(std::string(err).find("cannot open policy file"), std::string::npos);
    rnp_buffer_destroy(err);
    err = NULL;
    const std::string bad_path = rnp::path::append(m_dir, "bad-system-policy.conf");
    str_to_file(bad_path, "bogus = value\n");
    assert_int_equal(rnp_load_system_crypto_policy_file(ffi, bad_path.c_str(), &err),
                     RNP_ERROR_BAD_FORMAT);
    assert_non_null(err);
    EXPECT_NE(std::string(err).find("bad-system-policy.conf"), std::string::npos);
    rnp_buffer_destroy(err);
    err = NULL;
    str_to_file(bad_path, "profile = bogus\n");
    assert_int_equal(rnp_load_system_crypto_policy_file(ffi, bad_path.c_str(), &err),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_non_null(err);
    rnp_buffer_destroy(err);
    rnp_ffi_destroy(ffi);

    /* locked = false allows a later policy override and clear. */
    const std::string unlocked_path = rnp::path::append(m_dir, "unlocked-policy.conf");
    str_to_file(unlocked_path, "locked = false\ndeny-cipher = AES256\n");
    rnp_ffi_t uffi = NULL;
    assert_rnp_success(rnp_ffi_create(&uffi, "GPG", "GPG"));
    assert_rnp_success(rnp_load_system_crypto_policy_file(uffi, unlocked_path.c_str(), &err));
    assert_null(err);
    assert_rnp_success(rnp_explain_security_policy(uffi, "encrypt", "AES256", &report, &err));
    EXPECT_NE(std::string(report).find("decision: rejected"), std::string::npos);
    rnp_buffer_destroy(report);
    assert_rnp_success(rnp_load_security_policy_json(
      uffi,
      "{\"version\":2,\"rules\":[{\"type\":\"cipher\",\"algorithm\":\"AES256\","
      "\"action\":\"encrypt\",\"verdict\":\"allow\",\"override\":true}]}",
      RNP_SECURITY_ORIGIN_POLICY_FILE,
      "override.json",
      &err));
    assert_null(err);
    assert_rnp_success(rnp_explain_security_policy(uffi, "encrypt", "AES256", &report, &err));
    EXPECT_NE(std::string(report).find("decision: allowed"), std::string::npos);
    rnp_buffer_destroy(report);
    assert_rnp_success(rnp_remove_security_rule(
      uffi, RNP_FEATURE_SYMM_ALG, "AES256", 0, RNP_SECURITY_REMOVE_ALL, 0, NULL));
    assert_rnp_success(rnp_explain_security_policy(uffi, "encrypt", "AES256", &report, &err));
    EXPECT_NE(std::string(report).find("decision: allowed"), std::string::npos);
    rnp_buffer_destroy(report);
    rnp_ffi_destroy(uffi);

    /* Environment auto-load of the system crypto-policy configuration. */
    const std::string env_path = rnp::path::append(m_dir, "env-system-policy.conf");
    str_to_file(env_path, "locked = true\ndeny-cipher = AES256\n");
    const char *      old_env = getenv("RNP_SYSTEM_CRYPTO_POLICY_FILE");
    const bool        had_env = old_env != NULL;
    const std::string saved_env = had_env ? old_env : "";
    setenv("RNP_SYSTEM_CRYPTO_POLICY_FILE", env_path.c_str(), 1);
    rnp_ffi_t    effi = NULL;
    rnp_result_t create_ret = rnp_ffi_create(&effi, "GPG", "GPG");
    if (had_env) {
        setenv("RNP_SYSTEM_CRYPTO_POLICY_FILE", saved_env.c_str(), 1);
    } else {
        unsetenv("RNP_SYSTEM_CRYPTO_POLICY_FILE");
    }
    assert_rnp_success(create_ret);
    assert_non_null(effi);
    assert_rnp_success(rnp_explain_security_policy(effi, "encrypt", "AES256", &report, &err));
    {
        std::string text(report);
        EXPECT_NE(text.find("decision: rejected"), std::string::npos) << text;
        EXPECT_NE(text.find("locked=yes"), std::string::npos) << text;
        EXPECT_NE(text.find("origin: system"), std::string::npos) << text;
    }
    rnp_buffer_destroy(report);
    rnp_ffi_destroy(effi);

    /* An invalid environment policy file fails context creation with a
     * diagnostic. */
    str_to_file(env_path, "profile = bogus\n");
    setenv("RNP_SYSTEM_CRYPTO_POLICY_FILE", env_path.c_str(), 1);
    effi = NULL;
    create_ret = rnp_ffi_create(&effi, "GPG", "GPG");
    if (had_env) {
        setenv("RNP_SYSTEM_CRYPTO_POLICY_FILE", saved_env.c_str(), 1);
    } else {
        unsetenv("RNP_SYSTEM_CRYPTO_POLICY_FILE");
    }
    assert_rnp_failure(create_ret);
    assert_null(effi);
    char *last_err = NULL;
    assert_rnp_success(rnp_get_last_security_policy_error(&last_err));
    assert_non_null(last_err);
    EXPECT_NE(std::string(last_err).find("env-system-policy.conf"), std::string::npos);
    rnp_buffer_destroy(last_err);
}
