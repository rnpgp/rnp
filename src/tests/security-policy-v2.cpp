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
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <rnp/rnp.h>
#include "rnp_tests.h"
#include "support.h"
#include "crypto/alg_registry.h"
#include "sec_profile.hpp"
#include "sec_policy.hpp"
#include "sec_strength.hpp"
#include "rnpkeys/audit.h"

namespace {

rnp::SecuritySubject
make_subject(rnp::FeatureType    type,
             int                 feature,
             rnp::SecurityAction action = rnp::SecurityAction::Any)
{
    rnp::SecuritySubject subject;
    subject.type = type;
    subject.feature = feature;
    subject.action = action;
    return subject;
}

rnp::SecurityRule
make_rule(rnp::FeatureType     type,
          int                  feature,
          rnp::SecurityVerdict verdict,
          rnp::SecurityAction  action = rnp::SecurityAction::Any)
{
    rnp::SecurityRule rule(type, feature, rnp::SecurityLevel::Insecure, 0, action);
    rule.verdict = verdict;
    if (verdict == rnp::SecurityVerdict::Allow) {
        rule.level = rnp::SecurityLevel::Default;
    }
    return rule;
}

void
write_text_file(const std::string &path, const std::string &contents)
{
    str_to_file(path, contents.c_str());
}

bool
import_without_overrides(rnp_ffi_t ffi, const std::string &path)
{
    rnp_input_t input = NULL;
    if (rnp_input_from_path(&input, path.c_str())) {
        return false;
    }
    bool res = !rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL);
    rnp_input_destroy(input);
    return res;
}

bool
has_audit_finding(const rnp::audit::KeyReport &report,
                  const std::string &          check,
                  rnp::audit::Severity         severity)
{
    for (const auto &finding : report.findings) {
        if ((finding.check == check) && (finding.severity == severity)) {
            return true;
        }
    }
    return false;
}

rnp_result_t
sign_memory(rnp_ffi_t             ffi,
            rnp_key_handle_t      key,
            const char *          hash,
            const std::string &   msg,
            std::vector<uint8_t> &out)
{
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t op = NULL;
    if (rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false) ||
        rnp_output_to_memory(&output, 0) || rnp_op_sign_create(&op, ffi, input, output) ||
        rnp_op_sign_set_hash(op, hash) || rnp_op_sign_add_signature(op, key, NULL)) {
        return RNP_ERROR_GENERIC;
    }
    rnp_result_t ret = rnp_op_sign_execute(op);
    if (!ret) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        if (!rnp_output_memory_get_buf(output, &buf, &len, false) && len) {
            out.assign(buf, buf + len);
        }
    }
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return ret;
}

rnp_result_t
export_public_key(rnp_key_handle_t key, std::vector<uint8_t> &out)
{
    rnp_output_t output = NULL;
    if (rnp_output_to_memory(&output, 0) ||
        rnp_key_export(key, output, RNP_KEY_EXPORT_PUBLIC) || rnp_output_finish(output)) {
        rnp_output_destroy(output);
        return RNP_ERROR_GENERIC;
    }
    uint8_t *    buf = NULL;
    size_t       len = 0;
    rnp_result_t ret = rnp_output_memory_get_buf(output, &buf, &len, false);
    if (!ret && len) {
        out.assign(buf, buf + len);
    }
    rnp_output_destroy(output);
    return ret;
}

struct VerifyOutcome {
    rnp_result_t             ret{RNP_SUCCESS};
    rnp_result_t             sig_status{RNP_SUCCESS};
    size_t                   op_findings{0};
    size_t                   sig_findings{0};
    std::vector<std::string> verdicts;
    std::vector<std::string> algorithms;
    std::vector<std::string> origins;
    std::vector<std::string> sources;
};

VerifyOutcome
verify_memory(rnp_ffi_t ffi, const std::vector<uint8_t> &signed_data)
{
    VerifyOutcome   outcome;
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;
    if (rnp_input_from_memory(&input, signed_data.data(), signed_data.size(), false) ||
        rnp_output_to_memory(&output, 0) ||
        rnp_op_verify_create(&verify, ffi, input, output)) {
        outcome.ret = RNP_ERROR_GENERIC;
        return outcome;
    }
    outcome.ret = rnp_op_verify_execute(verify);
    size_t sigcount = 0;
    if (!rnp_op_verify_get_signature_count(verify, &sigcount) && sigcount) {
        rnp_op_verify_signature_t sig = NULL;
        if (!rnp_op_verify_get_signature_at(verify, 0, &sig) && sig) {
            outcome.sig_status = rnp_op_verify_signature_get_status(sig);
            if (!rnp_op_verify_signature_get_findings_count(sig, &outcome.sig_findings)) {
                for (size_t i = 0; i < outcome.sig_findings; i++) {
                    char *verdict = NULL;
                    char *alg = NULL;
                    char *origin = NULL;
                    char *source = NULL;
                    if (!rnp_op_verify_signature_get_finding_at(
                          sig, i, NULL, &alg, NULL, &verdict, NULL, &origin, &source)) {
                        outcome.verdicts.push_back(verdict ? verdict : "");
                        outcome.algorithms.push_back(alg ? alg : "");
                        outcome.origins.push_back(origin ? origin : "");
                        outcome.sources.push_back(source ? source : "");
                    }
                    rnp_buffer_destroy(verdict);
                    rnp_buffer_destroy(alg);
                    rnp_buffer_destroy(origin);
                    rnp_buffer_destroy(source);
                }
            }
        }
    }
    if (!rnp_op_verify_get_findings_count(verify, &outcome.op_findings)) {
        /* per-operation findings include the per-signature ones */
    }
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return outcome;
}

} // namespace

TEST_F(rnp_tests, test_strength_model_hashes)
{
    /* SP 800-57 Table 3 / SP 800-107 / FIPS 202. */
    assert_int_equal(rnp::hash_collision_strength_bits(PGP_HASH_MD5), 0);
    assert_int_equal(rnp::hash_preimage_strength_bits(PGP_HASH_MD5), 128);
    assert_int_equal(rnp::hash_collision_strength_bits(PGP_HASH_SHA1), 79);
    assert_true(rnp::hash_collision_strength_bits(PGP_HASH_SHA1) < 80);
    assert_int_equal(rnp::hash_preimage_strength_bits(PGP_HASH_SHA1), 160);
    assert_int_equal(rnp::hash_second_preimage_strength_bits(PGP_HASH_SHA1), 160);
    assert_int_equal(rnp::hash_collision_strength_bits(PGP_HASH_RIPEMD), 80);
    assert_int_equal(rnp::hash_collision_strength_bits(PGP_HASH_SHA224), 112);
    assert_int_equal(rnp::hash_collision_strength_bits(PGP_HASH_SHA256), 128);
    assert_int_equal(rnp::hash_collision_strength_bits(PGP_HASH_SHA384), 192);
    assert_int_equal(rnp::hash_collision_strength_bits(PGP_HASH_SHA512), 256);
    assert_int_equal(rnp::hash_preimage_strength_bits(PGP_HASH_SHA256), 256);
    assert_int_equal(rnp::hash_collision_strength_bits(PGP_HASH_SHA3_256), 128);
    assert_int_equal(rnp::hash_collision_strength_bits(PGP_HASH_SHA3_512), 256);

    /* per-use strengths */
    assert_int_equal(
      rnp::hash_use_strength_bits(PGP_HASH_SHA1, rnp::SecurityUsage::SignatureData), 79);
    assert_int_equal(
      rnp::hash_use_strength_bits(PGP_HASH_SHA1, rnp::SecurityUsage::SignatureKey), 160);
    assert_int_equal(
      rnp::hash_use_strength_bits(PGP_HASH_SHA1, rnp::SecurityUsage::SignatureV6), 160);
    assert_int_equal(
      rnp::hash_use_strength_bits(PGP_HASH_SHA1, rnp::SecurityUsage::Fingerprint), 79);
    assert_int_equal(rnp::hash_use_strength_bits(PGP_HASH_SHA1, rnp::SecurityUsage::EcdhKdf),
                     160);
    assert_int_equal(rnp::hash_use_strength_bits(PGP_HASH_SHA1, rnp::SecurityUsage::S2kKdf),
                     160);
    assert_int_equal(rnp::hash_use_strength_bits(PGP_HASH_SHA1, rnp::SecurityUsage::Hmac),
                     160);
    assert_int_equal(
      rnp::hash_use_strength_bits(PGP_HASH_SHA1, rnp::SecurityUsage::RandomBitGeneration),
      160);
    assert_int_equal(
      rnp::hash_use_strength_bits(PGP_HASH_SHA256, rnp::SecurityUsage::SignatureData), 128);
    assert_int_equal(
      rnp::hash_use_strength_bits(PGP_HASH_SHA256, rnp::SecurityUsage::SignatureV6), 256);
    assert_int_equal(rnp::hash_use_strength_bits(PGP_HASH_SHA256, rnp::SecurityUsage::Hmac),
                     256);

    /* name-based facts including non-OpenPGP hashes and XOFs */
    assert_int_equal(rnp::hash_collision_strength_by_name("SHA-512/224"), 112);
    assert_int_equal(rnp::hash_collision_strength_by_name("SHA-512/256"), 128);
    assert_int_equal(rnp::hash_collision_strength_by_name("SHA3-224"), 112);
    assert_int_equal(rnp::hash_collision_strength_by_name("SHA3-384"), 192);
    assert_int_equal(rnp::hash_collision_strength_by_name("SHAKE128", 256), 128);
    assert_int_equal(rnp::hash_preimage_strength_by_name("SHAKE128", 256), 128);
    assert_int_equal(rnp::hash_collision_strength_by_name("SHAKE128", 128), 64);
    assert_int_equal(rnp::hash_preimage_strength_by_name("SHAKE128", 128), 128);
    assert_int_equal(rnp::hash_collision_strength_by_name("SHAKE256", 512), 256);
    assert_int_equal(rnp::hash_preimage_strength_by_name("SHAKE256", 512), 256);
    assert_int_equal(rnp::hash_collision_strength_by_name("SHAKE128"), 128);
    assert_int_equal(rnp::hash_collision_strength_by_name("MD5"), 0);
}

TEST_F(rnp_tests, test_strength_model_symmetric_and_public_key)
{
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_AES_128), 128);
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_AES_192), 192);
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_AES_256), 256);
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_CAST5), 128);
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_IDEA), 128);
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_BLOWFISH), 128);
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_CAMELLIA_128), 128);
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_TWOFISH), 256);
    /* 3TDEA is 112 bits, 2TDEA is 80 bits, not the key length */
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_TRIPLEDES), 112);
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_TRIPLEDES, 192), 112);
    assert_int_equal(rnp::symmetric_strength_bits(PGP_SA_TRIPLEDES, 128), 80);
    /* 64-bit blocks carry the ~2^32-block birthday bound */
    assert_int_equal(rnp::symmetric_block_size_bits(PGP_SA_CAST5), 64);
    assert_int_equal(rnp::symmetric_block_size_bits(PGP_SA_TRIPLEDES), 64);
    assert_int_equal(rnp::symmetric_block_size_bits(PGP_SA_AES_128), 128);

    /* RSA E(L) from FIPS 140-3 IG D.B with the Table 2 canonical rows */
    assert_int_equal(rnp::rsa_strength_bits(1024), 80);
    assert_int_equal(rnp::rsa_strength_bits(1536), 96);
    assert_int_equal(rnp::rsa_strength_bits(2048), 112);
    assert_int_equal(rnp::rsa_strength_bits(3072), 128);
    assert_int_equal(rnp::rsa_strength_bits(4096), 152);
    assert_int_equal(rnp::rsa_strength_bits(6144), 176);
    assert_int_equal(rnp::rsa_strength_bits(7680), 192);
    assert_int_equal(rnp::rsa_strength_bits(8192), 200);
    assert_int_equal(rnp::rsa_strength_bits(15360), 256);
    EXPECT_NEAR(rnp::rsa_security_strength_double(2048), 110.12, 0.1);
    EXPECT_NEAR(rnp::rsa_security_strength_double(7680), 196.25, 0.1);

    /* FFC: min(E(L), N/2) */
    assert_int_equal(rnp::ffc_strength_bits(1024, 160), 80);
    assert_int_equal(rnp::ffc_strength_bits(2048, 224), 112);
    assert_int_equal(rnp::ffc_strength_bits(2048, 256), 112);
    assert_int_equal(rnp::ffc_strength_bits(3072, 256), 128);
    assert_int_equal(rnp::ffc_strength_bits(7680, 384), 192);
    assert_int_equal(rnp::ffc_strength_bits(15360, 512), 256);
    assert_int_equal(rnp::ffc_strength_bits(2048, 0), 112);

    /* ECC: strength follows the order length, not the field size */
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_NIST_P_256), 128);
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_NIST_P_384), 192);
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_NIST_P_521), 256);
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_ED25519), 128);
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_25519), 128);
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_BP256), 128);
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_BP384), 192);
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_BP512), 256);
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_P256K1), 128);
    assert_int_equal(rnp::ecc_strength_bits(PGP_CURVE_SM2_P_256), 128);
    assert_int_equal(rnp::ecc_strength_by_name("NIST P-224"), 112);
    assert_int_equal(rnp::ecc_strength_by_name("secp224r1"), 112);
    assert_int_equal(rnp::ecc_strength_by_name("Ed448"), 224);
    assert_int_equal(rnp::ecc_strength_by_name("Curve448"), 224);
    assert_int_equal(rnp::ecc_strength_by_name("X448"), 224);
    assert_int_equal(rnp::ecc_strength_by_name("X25519"), 128);

    /* PQC categories and composite strength = minimum of components */
    assert_int_equal(rnp::pqc_category_strength_bits(1), 128);
    assert_int_equal(rnp::pqc_category_strength_bits(2), 128);
    assert_int_equal(rnp::pqc_category_strength_bits(3), 192);
    assert_int_equal(rnp::pqc_category_strength_bits(4), 192);
    assert_int_equal(rnp::pqc_category_strength_bits(5), 256);
    assert_int_equal(rnp::pqc_category_strength_bits(0), 0);

    struct CompositeCase {
        const char *name;
        uint32_t    strength;
        uint8_t     category;
    } composites[] = {
      {"ML-DSA-65+ED25519", 128, 3},
      {"ML-DSA-87+ED448", 224, 5},
      {"ML-DSA-65+ECDSA-P384", 192, 3},
      {"ML-DSA-87+ECDSA-P521", 256, 5},
      {"ML-DSA-65+ECDSA-BP384", 192, 3},
      {"ML-DSA-87+ECDSA-BP512", 256, 5},
      {"ML-KEM-768+X25519", 128, 3},
      {"ML-KEM-1024+X448", 224, 5},
      {"ML-KEM-768+ECDH-P384", 192, 3},
      {"ML-KEM-1024+ECDH-P521", 256, 5},
      {"ML-KEM-768+ECDH-BP384", 192, 3},
      {"ML-KEM-1024+ECDH-BP512", 256, 5},
      {"SLH-DSA-SHAKE-128s", 128, 1},
      {"SLH-DSA-SHAKE-256s", 256, 5},
    };
    for (const auto &entry : composites) {
        const rnp::registry::AlgInfo *info = rnp::registry::find(entry.name);
        ASSERT_NE(info, nullptr) << entry.name;
        pgp_pubkey_alg_t alg = static_cast<pgp_pubkey_alg_t>(rnp::registry::primary_id(*info));
        EXPECT_EQ(rnp::public_key_pqc_category(alg), entry.category) << entry.name;
        EXPECT_EQ(rnp::public_key_strength_bits(alg), entry.strength) << entry.name;
    }
    const rnp::CompositeComponent *components = nullptr;
    assert_int_equal(rnp::composite_components("ML-DSA-65+ED25519", components), 2);
    assert_non_null(components);
    EXPECT_STREQ(components[0].name, "ML-DSA-65");
    EXPECT_EQ(components[0].pqc_category, 3);
    EXPECT_EQ(components[0].strength, 192);
    EXPECT_STREQ(components[1].name, "ED25519");
    EXPECT_EQ(components[1].strength, 128);

    /* standalone PQC parameter sets and component algorithm names */
    rnp::FeatureType type = rnp::FeatureType::Any;
    std::string      canonical;
    int              feature = rnp::strength_algorithm_feature("ML-DSA-44", type, canonical);
    ASSERT_NE(feature, 0);
    EXPECT_EQ(type, rnp::FeatureType::PublicKey);
    EXPECT_EQ(rnp::public_key_strength_by_feature(feature), 128);
    feature = rnp::strength_algorithm_feature("ML-KEM-768", type, canonical);
    ASSERT_NE(feature, 0);
    EXPECT_EQ(rnp::public_key_strength_by_feature(feature), 192);
    feature = rnp::strength_algorithm_feature("ML-KEM-1024", type, canonical);
    ASSERT_NE(feature, 0);
    EXPECT_EQ(rnp::public_key_strength_by_feature(feature), 256);
    feature = rnp::strength_algorithm_feature("ML-KEM-512", type, canonical);
    ASSERT_NE(feature, 0);
    EXPECT_EQ(rnp::public_key_strength_by_feature(feature), 128);
    feature = rnp::strength_algorithm_feature("ML-DSA-87", type, canonical);
    ASSERT_NE(feature, 0);
    EXPECT_EQ(rnp::public_key_strength_by_feature(feature), 256);

    /* suite-level minimum rules */
    assert_int_equal(rnp::signature_strength(112, 128), 112);
    assert_int_equal(rnp::signature_strength(128, 79), 79);
    assert_int_equal(rnp::signature_strength(0, 128), 128);
    // key establishment: min(key est, symmetric)
    assert_int_equal(rnp::key_establishment_strength(112, 128), 112);
    assert_int_equal(rnp::key_establishment_strength(256, 128), 128);
    assert_int_equal(rnp::key_establishment_strength(0, 128), 128);

    /* subject normalization fills derived attributes */
    rnp::SecuritySubject subject;
    subject.type = rnp::FeatureType::Hash;
    subject.feature = PGP_HASH_SHA1;
    subject.usage = rnp::SecurityUsage::SignatureData;
    rnp::normalize_security_subject(subject);
    EXPECT_TRUE(subject.strength_set);
    EXPECT_EQ(subject.strength, 79u);
    EXPECT_EQ(subject.bits, 160u);

    subject = rnp::SecuritySubject();
    subject.type = rnp::FeatureType::Cipher;
    subject.feature = PGP_SA_CAST5;
    rnp::normalize_security_subject(subject);
    EXPECT_TRUE(subject.strength_set);
    EXPECT_EQ(subject.bits, 128u);
    EXPECT_EQ(subject.strength, 128u);

    subject = rnp::SecuritySubject();
    subject.type = rnp::FeatureType::PublicKey;
    subject.feature = PGP_PKA_RSA;
    subject.bits = 2048;
    rnp::normalize_security_subject(subject);
    EXPECT_TRUE(subject.strength_set);
    EXPECT_EQ(subject.strength, 112u);

    /* Without a key size the strength of a variable-size algorithm is unknown. */
    subject = rnp::SecuritySubject();
    subject.type = rnp::FeatureType::PublicKey;
    subject.feature = PGP_PKA_RSA;
    rnp::normalize_security_subject(subject);
    EXPECT_FALSE(subject.strength_set);

    subject = rnp::SecuritySubject();
    subject.type = rnp::FeatureType::PublicKey;
    subject.feature = PGP_PKA_ECDSA;
    subject.curve = PGP_CURVE_NIST_P_384;
    rnp::normalize_security_subject(subject);
    EXPECT_TRUE(subject.strength_set);
    EXPECT_EQ(subject.strength, 192u);

    subject = rnp::SecuritySubject();
    subject.type = rnp::FeatureType::PublicKey;
    subject.algorithm_name = "ML-DSA-65+ED25519";
    rnp::normalize_security_subject(subject);
    EXPECT_TRUE(subject.strength_set);
    EXPECT_EQ(subject.strength, 128u);
    EXPECT_EQ(subject.pqc_category, 3u);

    subject = rnp::SecuritySubject();
    subject.type = rnp::FeatureType::PublicKey;
    subject.algorithm_name = "ML-DSA-65";
    rnp::normalize_security_subject(subject);
    EXPECT_EQ(subject.strength, 192u);
    EXPECT_EQ(subject.pqc_category, 3u);
}

TEST_F(rnp_tests, test_security_rule_predicates_and_precedence)
{
    rnp::SecurityProfile profile;
    {
        auto rule =
          make_rule(rnp::FeatureType::PublicKey, PGP_PKA_RSA, rnp::SecurityVerdict::Deny);
        rule.bits_lt = 1024;
        profile.add_rule(rule);
    }
    rnp::SecuritySubject rsa = make_subject(rnp::FeatureType::PublicKey, PGP_PKA_RSA);
    rsa.bits = 768;
    EXPECT_EQ(profile.evaluate(rsa, 100).verdict, rnp::SecurityVerdict::Deny);
    rsa.bits = 1024;
    EXPECT_EQ(profile.evaluate(rsa, 100).verdict, rnp::SecurityVerdict::Allow);
    rsa.bits = 0;
    EXPECT_EQ(profile.evaluate(rsa, 100).verdict, rnp::SecurityVerdict::Allow);

    /* curve, version, strength, usage, key usage, integrity, S2K and creation */
    rnp::SecurityProfile facet;
    {
        auto rule =
          make_rule(rnp::FeatureType::PublicKey, PGP_PKA_ECDSA, rnp::SecurityVerdict::Deny);
        rule.curve = PGP_CURVE_NIST_P_256;
        rule.key_version = 4;
        facet.add_rule(rule);
    }
    rnp::SecuritySubject ecc = make_subject(rnp::FeatureType::PublicKey, PGP_PKA_ECDSA);
    ecc.curve = PGP_CURVE_NIST_P_256;
    ecc.key_version = 4;
    EXPECT_EQ(facet.evaluate(ecc, 0).verdict, rnp::SecurityVerdict::Deny);
    ecc.key_version = 6;
    EXPECT_EQ(facet.evaluate(ecc, 0).verdict, rnp::SecurityVerdict::Allow);

    rnp::SecurityProfile strength_profile;
    {
        auto rule = make_rule(rnp::FeatureType::Any, -1, rnp::SecurityVerdict::Deny);
        rule.min_strength = 112;
        strength_profile.add_rule(rule);
    }
    rnp::SecuritySubject strong = make_subject(rnp::FeatureType::Cipher, PGP_SA_AES_128);
    strong.strength = 128;
    strong.strength_set = true;
    EXPECT_EQ(strength_profile.evaluate(strong, 0).verdict, rnp::SecurityVerdict::Allow);
    strong.strength = 80;
    EXPECT_EQ(strength_profile.evaluate(strong, 0).verdict, rnp::SecurityVerdict::Deny);
    strong.strength_set = false;
    strong.strength = 0;
    EXPECT_EQ(strength_profile.evaluate(strong, 0).verdict, rnp::SecurityVerdict::Allow);

    rnp::SecurityProfile usage_profile;
    {
        auto rule =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA1, rnp::SecurityVerdict::Warn);
        rule.usage = rnp::SecurityUsage::SignatureKey;
        usage_profile.add_rule(rule);
    }
    rnp::SecuritySubject hash = make_subject(rnp::FeatureType::Hash, PGP_HASH_SHA1);
    hash.usage = rnp::SecurityUsage::SignatureData;
    EXPECT_EQ(usage_profile.evaluate(hash, 0).verdict, rnp::SecurityVerdict::Allow);
    hash.usage = rnp::SecurityUsage::SignatureKey;
    EXPECT_EQ(usage_profile.evaluate(hash, 0).verdict, rnp::SecurityVerdict::Warn);

    rnp::SecurityProfile integrity_profile;
    {
        rnp::SecurityRule rule(rnp::FeatureType::Integrity,
                               -1,
                               rnp::SecurityLevel::Disabled,
                               0,
                               rnp::SecurityAction::Decrypt);
        rule.integrity = rnp::IntegrityMode::None;
        integrity_profile.add_rule(rule);
    }
    rnp::SecuritySubject integrity;
    integrity.type = rnp::FeatureType::Integrity;
    integrity.action = rnp::SecurityAction::Decrypt;
    integrity.integrity = rnp::IntegrityMode::None;
    EXPECT_EQ(integrity_profile.evaluate(integrity, 0).verdict, rnp::SecurityVerdict::Deny);
    integrity.integrity = rnp::IntegrityMode::Mdc;
    EXPECT_EQ(integrity_profile.evaluate(integrity, 0).verdict, rnp::SecurityVerdict::Allow);

    rnp::SecurityProfile s2k_profile;
    {
        auto rule = make_rule(rnp::FeatureType::S2k, -1, rnp::SecurityVerdict::Warn);
        rule.s2k_type = 0;
        rule.min_s2k_iterations = 65536;
        s2k_profile.add_rule(rule);
    }
    rnp::SecuritySubject s2k;
    s2k.type = rnp::FeatureType::S2k;
    s2k.s2k_type = 0;
    s2k.s2k_iterations = 1024;
    EXPECT_EQ(s2k_profile.evaluate(s2k, 0).verdict, rnp::SecurityVerdict::Warn);
    s2k.s2k_iterations = 1 << 20;
    EXPECT_EQ(s2k_profile.evaluate(s2k, 0).verdict, rnp::SecurityVerdict::Allow);

    rnp::SecurityProfile created_profile;
    {
        auto before =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA1, rnp::SecurityVerdict::Warn);
        before.created_before = 1000;
        created_profile.add_rule(before);
        auto after =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA1, rnp::SecurityVerdict::Deny);
        after.created_after = 1000;
        created_profile.add_rule(after);
    }
    rnp::SecuritySubject sig = make_subject(rnp::FeatureType::Hash, PGP_HASH_SHA1);
    sig.created = 999;
    EXPECT_EQ(created_profile.evaluate(sig, 5000).verdict, rnp::SecurityVerdict::Warn);
    sig.created = 1000;
    EXPECT_EQ(created_profile.evaluate(sig, 5000).verdict, rnp::SecurityVerdict::Deny);
    sig.created = 0;
    EXPECT_EQ(created_profile.evaluate(sig, 5000).verdict, rnp::SecurityVerdict::Deny);

    /* time windows: from/until */
    rnp::SecurityProfile window;
    {
        auto rule =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Deny);
        rule.from = 100;
        rule.until = 200;
        window.add_rule(rule);
    }
    rnp::SecuritySubject sha256 = make_subject(rnp::FeatureType::Hash, PGP_HASH_SHA256);
    EXPECT_EQ(window.evaluate(sha256, 99).verdict, rnp::SecurityVerdict::Allow);
    EXPECT_EQ(window.evaluate(sha256, 100).verdict, rnp::SecurityVerdict::Deny);
    EXPECT_EQ(window.evaluate(sha256, 199).verdict, rnp::SecurityVerdict::Deny);
    EXPECT_EQ(window.evaluate(sha256, 200).verdict, rnp::SecurityVerdict::Allow);

    /* specificity before verdict, then deny > warn > allow */
    rnp::SecurityProfile precedence;
    precedence.add_rule(make_rule(rnp::FeatureType::Any, -1, rnp::SecurityVerdict::Deny));
    {
        auto specific = make_rule(rnp::FeatureType::PublicKey,
                                  PGP_PKA_RSA,
                                  rnp::SecurityVerdict::Warn,
                                  rnp::SecurityAction::Encrypt);
        precedence.add_rule(specific);
    }
    rnp::SecuritySubject rsa_enc =
      make_subject(rnp::FeatureType::PublicKey, PGP_PKA_RSA, rnp::SecurityAction::Encrypt);
    EXPECT_EQ(precedence.evaluate(rsa_enc, 0).verdict, rnp::SecurityVerdict::Warn);

    precedence.add_rule(
      make_rule(rnp::FeatureType::PublicKey, PGP_PKA_RSA, rnp::SecurityVerdict::Deny));
    /* same specificity (type+algorithm) as the warn rule but less specific than
     * the action-scoped warn rule */
    EXPECT_EQ(precedence.evaluate(rsa_enc, 0).verdict, rnp::SecurityVerdict::Warn);

    rnp::SecurityProfile same_spec;
    same_spec.add_rule(
      make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Allow));
    same_spec.add_rule(
      make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Warn));
    same_spec.add_rule(
      make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Deny));
    EXPECT_EQ(same_spec.evaluate(sha256, 0).verdict, rnp::SecurityVerdict::Deny);

    /* later from wins, then strictest, then most recently added */
    rnp::SecurityProfile later;
    {
        auto early =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Allow);
        early.from = 10;
        later.add_rule(early);
        auto late =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Warn);
        late.from = 20;
        later.add_rule(late);
    }
    EXPECT_EQ(later.evaluate(sha256, 15).verdict, rnp::SecurityVerdict::Allow);
    EXPECT_EQ(later.evaluate(sha256, 25).verdict, rnp::SecurityVerdict::Warn);

    rnp::SecurityProfile strict;
    {
        auto low =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Warn);
        low.min_strength = 100;
        strict.add_rule(low);
        auto high =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Warn);
        high.min_strength = 200;
        strict.add_rule(high);
        /* with two warn rules of the same specificity and from, strictest fires */
    }
    rnp::SecuritySubject weak = make_subject(rnp::FeatureType::Hash, PGP_HASH_SHA256);
    weak.strength = 100;
    weak.strength_set = true;
    auto decision = strict.evaluate(weak, 0);
    EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Warn);
    EXPECT_EQ(decision.rule_from, 0u);
    /* min_strength 200 is stricter than 100 */
    rnp::SecurityRule firing = strict.get_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, 0);
    EXPECT_EQ(firing.min_strength, 200u);

    rnp::SecurityProfile recency;
    {
        auto first =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Warn);
        recency.add_rule(first);
        auto second =
          make_rule(rnp::FeatureType::Hash, PGP_HASH_SHA256, rnp::SecurityVerdict::Warn);
        recency.add_rule(second);
    }
    EXPECT_EQ(recency.decisions().size(), 0u);
    recency.check(sha256, 0);
    EXPECT_EQ(recency.decisions().size(), 1u);

    /* prohibited (Disabled) rules cannot be relaxed without an override */
    rnp::SecurityProfile pinned;
    {
        rnp::SecurityRule disabled(rnp::FeatureType::Hash,
                                   PGP_HASH_SHA1,
                                   rnp::SecurityLevel::Disabled,
                                   0,
                                   rnp::SecurityAction::Any);
        pinned.add_rule(disabled);
        auto specific = make_rule(rnp::FeatureType::Hash,
                                  PGP_HASH_SHA1,
                                  rnp::SecurityVerdict::Allow,
                                  rnp::SecurityAction::VerifyData);
        pinned.add_rule(specific);
    }
    rnp::SecuritySubject sha1 =
      make_subject(rnp::FeatureType::Hash, PGP_HASH_SHA1, rnp::SecurityAction::VerifyData);
    EXPECT_EQ(pinned.evaluate(sha1, 0).verdict, rnp::SecurityVerdict::Deny);
    {
        auto override_rule = make_rule(rnp::FeatureType::Hash,
                                       PGP_HASH_SHA1,
                                       rnp::SecurityVerdict::Allow,
                                       rnp::SecurityAction::VerifyData);
        override_rule.override = true;
        pinned.add_rule(override_rule);
    }
    EXPECT_EQ(pinned.evaluate(sha1, 0).verdict, rnp::SecurityVerdict::Allow);

    /* default verdict (allowlist mode) and purity */
    rnp::SecurityProfile allowlist;
    allowlist.set_default_verdict(rnp::SecurityVerdict::Deny);
    EXPECT_EQ(allowlist.evaluate(sha256, 0).verdict, rnp::SecurityVerdict::Deny);
    EXPECT_FALSE(allowlist.evaluate(sha256, 0).matched);
    allowlist.set_default_verdict(rnp::SecurityVerdict::Warn);
    EXPECT_EQ(allowlist.evaluate(sha256, 0).verdict, rnp::SecurityVerdict::Warn);
    allowlist.set_default_verdict(rnp::SecurityVerdict::Allow);
    EXPECT_EQ(allowlist.evaluate(sha256, 0).verdict, rnp::SecurityVerdict::Allow);

    /* purity: the same subject/action/time yields the same verdict */
    auto v1 = precedence.verdict(rsa_enc, 12345);
    auto v2 = precedence.verdict(rsa_enc, 12345);
    EXPECT_EQ(v1, v2);
}

TEST_F(rnp_tests, test_security_profile_historical_sha1_and_evaluation_time)
{
    auto                 profile = rnp::compile_security_profile(rnp::BuiltinProfile::Default);
    const uint64_t       now = 1800000000;
    rnp::SecuritySubject sha1;
    sha1.type = rnp::FeatureType::Hash;
    sha1.feature = PGP_HASH_SHA1;
    sha1.action = rnp::SecurityAction::VerifyData;
    sha1.created = 1547856000 - 1;
    auto decision = profile.check(sha1, now);
    EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Warn);
    EXPECT_EQ(decision.level, rnp::SecurityLevel::Default);
    EXPECT_TRUE(decision.matched);
    EXPECT_TRUE(profile.decisions().back().verdict == rnp::SecurityVerdict::Warn);

    sha1.created = 1547856000;
    decision = profile.evaluate(sha1, now);
    EXPECT_EQ(decision.verdict, rnp::SecurityVerdict::Deny);
    EXPECT_EQ(decision.level, rnp::SecurityLevel::Insecure);

    /* Unknown creation time is treated as new */
    sha1.created = 0;
    EXPECT_EQ(profile.evaluate(sha1, now).verdict, rnp::SecurityVerdict::Deny);

    /* Trusted creation time evaluation option */
    EXPECT_EQ(profile.evaluation_time(now, 1500000000), now);
    profile.set_evaluation_time(rnp::SecurityEvaluationTime::TrustedCreationTime);
    EXPECT_EQ(profile.evaluation_time(now, 1500000000), 1500000000u);
    EXPECT_EQ(profile.evaluation_time(now, 0), now);

    /* Key signature cutoff (second preimage use) */
    auto key_profile = rnp::compile_security_profile(rnp::BuiltinProfile::Default);
    rnp::SecuritySubject sha1_key;
    sha1_key.type = rnp::FeatureType::Hash;
    sha1_key.feature = PGP_HASH_SHA1;
    sha1_key.action = rnp::SecurityAction::VerifyKey;
    sha1_key.created = 1705629600 - 1;
    EXPECT_EQ(key_profile.evaluate(sha1_key, now).verdict, rnp::SecurityVerdict::Warn);
    sha1_key.created = 1705629600;
    EXPECT_EQ(key_profile.evaluate(sha1_key, now).verdict, rnp::SecurityVerdict::Deny);

    /* v6/PQ signature hash use requires a >=256-bit digest and preimage strength */
    rnp::SecurityProfile v6_profile =
      rnp::compile_security_profile(rnp::BuiltinProfile::Default);
    rnp::SecuritySubject v6_hash;
    v6_hash.type = rnp::FeatureType::Hash;
    v6_hash.feature = PGP_HASH_SHA256;
    v6_hash.usage = rnp::SecurityUsage::SignatureV6;
    v6_hash.action = rnp::SecurityAction::VerifyData;
    EXPECT_EQ(v6_profile.evaluate(v6_hash, now).verdict, rnp::SecurityVerdict::Allow);
    v6_hash.feature = PGP_HASH_SHA224;
    EXPECT_EQ(v6_profile.evaluate(v6_hash, now).verdict, rnp::SecurityVerdict::Deny);
    /* SHA-1 key/self signature use is allowed by the v6 rule's fingerprint? no:
     * the SHA1 VerifyKey rule matches and the generic v6 rule is less specific */
    v6_hash.feature = PGP_HASH_SHA1;
    v6_hash.created = 1547856000 - 1;
    EXPECT_EQ(v6_profile.evaluate(v6_hash, now).verdict, rnp::SecurityVerdict::Warn);

    /* S2K KDF hashes are accepted for decryption with a warn finding */
    rnp::SecuritySubject s2k_hash;
    s2k_hash.type = rnp::FeatureType::Hash;
    s2k_hash.feature = PGP_HASH_MD5;
    s2k_hash.action = rnp::SecurityAction::Decrypt;
    s2k_hash.usage = rnp::SecurityUsage::S2kKdf;
    EXPECT_EQ(v6_profile.evaluate(s2k_hash, now).verdict, rnp::SecurityVerdict::Warn);
    s2k_hash.feature = PGP_HASH_SHA256;
    EXPECT_EQ(v6_profile.evaluate(s2k_hash, now).verdict, rnp::SecurityVerdict::Allow);

    /* Integrity without protection is refused for decryption unless overridden */
    rnp::SecuritySubject integrity;
    integrity.type = rnp::FeatureType::Integrity;
    integrity.action = rnp::SecurityAction::Decrypt;
    integrity.integrity = rnp::IntegrityMode::None;
    EXPECT_EQ(v6_profile.evaluate(integrity, now).verdict, rnp::SecurityVerdict::Deny);
    rnp::SecurityRule allow_unprotected(rnp::FeatureType::Integrity,
                                        -1,
                                        rnp::SecurityLevel::Default,
                                        0,
                                        rnp::SecurityAction::Decrypt);
    allow_unprotected.verdict = rnp::SecurityVerdict::Allow;
    allow_unprotected.override = true;
    allow_unprotected.integrity = rnp::IntegrityMode::None;
    v6_profile.add_rule(allow_unprotected);
    EXPECT_EQ(v6_profile.evaluate(integrity, now).verdict, rnp::SecurityVerdict::Allow);
    integrity.integrity = rnp::IntegrityMode::Mdc;
    EXPECT_EQ(v6_profile.evaluate(integrity, now).verdict, rnp::SecurityVerdict::Allow);
}

TEST_F(rnp_tests, test_security_profile_nist_transitions)
{
    /* Encoded dates from final NIST documents (January 1 boundaries). */
    EXPECT_EQ(rnp::SEC_TIME_2021_01_01, 1609459200u);
    EXPECT_EQ(rnp::SEC_TIME_2024_01_01, 1704067200u);
    EXPECT_EQ(rnp::SEC_TIME_2031_01_01, 1924992000u);
    EXPECT_EQ(rnp::SEC_TIME_2036_01_01, 2082758400u);

    auto                 fips = rnp::compile_security_profile(rnp::BuiltinProfile::Fips);
    rnp::SecuritySubject hash;
    hash.type = rnp::FeatureType::Hash;
    hash.feature = PGP_HASH_SHA224; /* collision 112 bits */
    hash.action = rnp::SecurityAction::SignData;
    EXPECT_EQ(fips.evaluate(hash, rnp::SEC_TIME_2031_01_01 - 1).verdict,
              rnp::SecurityVerdict::Allow);
    EXPECT_EQ(fips.evaluate(hash, rnp::SEC_TIME_2031_01_01).verdict,
              rnp::SecurityVerdict::Deny);
    hash.action = rnp::SecurityAction::VerifyData;
    EXPECT_EQ(fips.evaluate(hash, rnp::SEC_TIME_2031_01_01 - 1).verdict,
              rnp::SecurityVerdict::Allow);
    EXPECT_EQ(fips.evaluate(hash, rnp::SEC_TIME_2031_01_01).verdict,
              rnp::SecurityVerdict::Warn);

    rnp::SecuritySubject cipher;
    cipher.type = rnp::FeatureType::Cipher;
    cipher.feature = PGP_SA_AES_128;
    cipher.action = rnp::SecurityAction::Encrypt;
    EXPECT_EQ(fips.evaluate(cipher, rnp::SEC_TIME_2031_01_01 - 1).verdict,
              rnp::SecurityVerdict::Allow);
    EXPECT_EQ(fips.evaluate(cipher, rnp::SEC_TIME_2031_01_01).verdict,
              rnp::SecurityVerdict::Allow); /* 128-bit strength is acceptable */
    cipher.action = rnp::SecurityAction::Decrypt;
    EXPECT_EQ(fips.evaluate(cipher, rnp::SEC_TIME_2031_01_01).verdict,
              rnp::SecurityVerdict::Allow);

    /* NIST IR 8547 final: quantum-vulnerable public keys deprecated after 2030,
     * disallowed after 2035. */
    rnp::SecuritySubject rsa;
    rsa.type = rnp::FeatureType::PublicKey;
    rsa.feature = PGP_PKA_RSA;
    rsa.bits = 3072;
    rsa.action = rnp::SecurityAction::VerifyData;
    EXPECT_EQ(fips.evaluate(rsa, rnp::SEC_TIME_2031_01_01 - 1).verdict,
              rnp::SecurityVerdict::Allow);
    EXPECT_EQ(fips.evaluate(rsa, rnp::SEC_TIME_2031_01_01).verdict,
              rnp::SecurityVerdict::Warn);
    EXPECT_EQ(fips.evaluate(rsa, rnp::SEC_TIME_2036_01_01 - 1).verdict,
              rnp::SecurityVerdict::Warn);
    EXPECT_EQ(fips.evaluate(rsa, rnp::SEC_TIME_2036_01_01).verdict,
              rnp::SecurityVerdict::Deny);

    /* SP 800-131A Rev. 2: keys below 112 bits are disallowed for generation */
    rnp::SecuritySubject weak_rsa = rsa;
    weak_rsa.bits = 1024;
    weak_rsa.action = rnp::SecurityAction::GenerateKey;
    EXPECT_EQ(fips.evaluate(weak_rsa, 1800000000).verdict, rnp::SecurityVerdict::Deny);
    rnp::SecuritySubject strong_rsa = rsa;
    strong_rsa.action = rnp::SecurityAction::GenerateKey;
    EXPECT_EQ(fips.evaluate(strong_rsa, 1800000000).verdict, rnp::SecurityVerdict::Allow);

    /* SP 800-131A Rev. 3 is a draft and must not be encoded: no rule changes
     * at its dates; only the final-document cutoffs above exist. */
    EXPECT_EQ(fips.evaluate(strong_rsa, 1850000000).verdict, rnp::SecurityVerdict::Allow);
}

TEST_F(rnp_tests, test_security_policy_v2_parse)
{
    const char *v2 =
      "{\"version\":2,\"default_verdict\":\"deny\",\"evaluation_time\":\"creation\","
      "\"ignore\":{\"algorithms\":[\"FUTURE-ALG\"],\"fields\":[\"future_field\"]},"
      "\"rules\":["
      "{\"algorithm\":\"FUTURE-ALG\",\"verdict\":\"deny\"},"
      "{\"type\":\"public-key\",\"algorithm\":\"RSA\",\"bits_lt\":1024,"
      "\"action\":\"any\",\"verdict\":\"deny\"},"
      "{\"type\":\"public-key\",\"algorithm\":\"DSA\",\"bits_lt\":2048,"
      "\"action\":\"sign\",\"verdict\":\"warn\"},"
      "{\"type\":\"hash\",\"algorithm\":\"SHA1\",\"action\":\"verify-data\","
      "\"from\":1547856000,\"until\":1700000000,\"verdict\":\"deny\"},"
      "{\"kind\":\"s2k\",\"type\":\"simple\",\"verdict\":\"warn\"},"
      "{\"kind\":\"integrity\",\"mode\":\"none\",\"action\":\"decrypt\","
      "\"verdict\":\"deny\",\"override\":false},"
      "{\"type\":\"public-key\",\"min_strength\":112,\"verdict\":\"deny\"},"
      "{\"type\":\"hash\",\"algorithm\":\"SHA256\",\"usage\":\"signature-v6\","
      "\"verdict\":\"warn\",\"future_field\":1},"
      "{\"type\":\"public-key\",\"algorithm\":\"ECDSA\",\"curve\":\"NIST P-256\","
      "\"version\":6,\"pqc_class\":\"classical\",\"key_usage\":\"sign\","
      "\"verdict\":\"allow\"},"
      "{\"type\":\"s2k\",\"s2k_type\":\"iterated\",\"min_s2k_iterations\":65536,"
      "\"seipd_version\":2,\"verdict\":\"deny\"},"
      "{\"type\":\"hash\",\"algorithm\":\"SHA1\",\"action\":\"verify-key\","
      "\"created_before\":1705629600,\"verdict\":\"warn\"}]}";
    rnp::ParsedSecurityPolicy parsed;
    std::string               error;
    assert_rnp_success(rnp::parse_security_policy_json(
      v2, rnp::RuleOrigin::PolicyFile, "v2.json", parsed, error));
    EXPECT_TRUE(error.empty());
    EXPECT_TRUE(parsed.has_default_verdict);
    EXPECT_EQ(parsed.default_verdict, rnp::SecurityVerdict::Deny);
    EXPECT_TRUE(parsed.has_eval_time);
    EXPECT_EQ(parsed.eval_time, rnp::SecurityEvaluationTime::TrustedCreationTime);
    EXPECT_FALSE(parsed.ignored.empty());
    /* the ignored unknown-algorithm rule is skipped, the rest are parsed */
    ASSERT_EQ(parsed.rules.size(), 10u);
    const auto &rsa_rule = parsed.rules[0];
    EXPECT_EQ(rsa_rule.type, rnp::FeatureType::PublicKey);
    EXPECT_EQ(rsa_rule.feature, PGP_PKA_RSA);
    EXPECT_EQ(rsa_rule.bits_lt, 1024u);
    EXPECT_EQ(rsa_rule.verdict, rnp::SecurityVerdict::Deny);
    EXPECT_EQ(rsa_rule.level, rnp::SecurityLevel::Insecure);

    const auto &dsa_rule = parsed.rules[1];
    EXPECT_EQ(dsa_rule.feature, PGP_PKA_DSA);
    EXPECT_EQ(dsa_rule.action, rnp::SecurityAction::SignData);
    EXPECT_EQ(dsa_rule.verdict, rnp::SecurityVerdict::Warn);

    const auto &sha1_rule = parsed.rules[2];
    EXPECT_EQ(sha1_rule.from, 1547856000u);
    EXPECT_EQ(sha1_rule.until, 1700000000u);

    const auto &s2k_rule = parsed.rules[3];
    EXPECT_EQ(s2k_rule.type, rnp::FeatureType::S2k);
    EXPECT_EQ(s2k_rule.s2k_type, 0);
    EXPECT_EQ(s2k_rule.verdict, rnp::SecurityVerdict::Warn);

    const auto &integrity_rule = parsed.rules[4];
    EXPECT_EQ(integrity_rule.type, rnp::FeatureType::Integrity);
    EXPECT_EQ(integrity_rule.integrity, rnp::IntegrityMode::None);
    EXPECT_EQ(integrity_rule.action, rnp::SecurityAction::Decrypt);
    EXPECT_EQ(integrity_rule.verdict, rnp::SecurityVerdict::Deny);

    const auto &strength_rule = parsed.rules[5];
    EXPECT_EQ(strength_rule.type, rnp::FeatureType::PublicKey);
    EXPECT_EQ(strength_rule.feature, -1);
    EXPECT_EQ(strength_rule.min_strength, 112u);
    EXPECT_EQ(strength_rule.verdict, rnp::SecurityVerdict::Deny);

    const auto &usage_rule = parsed.rules[6];
    EXPECT_EQ(usage_rule.usage, rnp::SecurityUsage::SignatureV6);
    EXPECT_EQ(usage_rule.verdict, rnp::SecurityVerdict::Warn);

    const auto &curve_rule = parsed.rules[7];
    EXPECT_EQ(curve_rule.curve, PGP_CURVE_NIST_P_256);
    EXPECT_EQ(curve_rule.key_version, 6);
    EXPECT_EQ(curve_rule.pqc_class, rnp::PqcClass::Classical);
    EXPECT_EQ(curve_rule.key_usage, rnp::KeyUsage::Sign);
    EXPECT_EQ(curve_rule.verdict, rnp::SecurityVerdict::Allow);
    EXPECT_EQ(curve_rule.level, rnp::SecurityLevel::Default);

    const auto &s2k_iter_rule = parsed.rules[8];
    EXPECT_EQ(s2k_iter_rule.s2k_type, 3);
    EXPECT_EQ(s2k_iter_rule.min_s2k_iterations, 65536u);
    EXPECT_EQ(s2k_iter_rule.seipd_version, 2);

    const auto &created_rule = parsed.rules[9];
    EXPECT_EQ(created_rule.created_before, 1705629600u);
    EXPECT_EQ(created_rule.verdict, rnp::SecurityVerdict::Warn);

    /* v1 documents keep their original grammar: v2 fields are unknown */
    std::vector<rnp::SecurityRule> rules;
    for (const char *bad : {
           "{\"version\":1,\"rules\":[{\"algorithm\":\"SHA1\",\"level\":\"insecure\","
           "\"verdict\":\"warn\"}]}",
           "{\"version\":1,\"rules\":[{\"algorithm\":\"SHA1\",\"level\":\"insecure\","
           "\"min_strength\":112}]}",
           "{\"version\":1,\"default_verdict\":\"deny\",\"rules\":[]}",
         }) {
        std::string err;
        EXPECT_EQ(rnp::parse_security_policy_json(
                    bad, rnp::RuleOrigin::PolicyFile, "v1.json", rules, err),
                  RNP_ERROR_BAD_PARAMETERS)
          << bad;
        EXPECT_NE(err.find("unknown"), std::string::npos) << bad << " -> " << err;
    }

    /* v2 validation diagnostics */
    struct BadCase {
        const char *json;
        const char *expected;
    } bad[] = {
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"BOGUS\",\"verdict\":\"deny\"}]}",
       "unknown algorithm"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"SHA1\",\"level\":\"insecure\","
       "\"verdict\":\"allow\"}]}",
       "inconsistent"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"SHA1\",\"level\":\"default\","
       "\"verdict\":\"deny\"}]}",
       "inconsistent"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"SHA1\",\"verdict\":\"bogus\"}]}",
       "unknown verdict"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"SHA1\",\"verdict\":\"deny\","
       "\"until\":100,\"from\":100}]}",
       "'until' must be greater"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"ECDSA\",\"curve\":\"NO-CURVE\","
       "\"verdict\":\"deny\"}]}",
       "unknown curve"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"SHA1\",\"usage\":\"bogus\","
       "\"verdict\":\"deny\"}]}",
       "unknown usage"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"SHA1\",\"key_usage\":\"bogus\","
       "\"verdict\":\"deny\"}]}",
       "unknown key_usage"},
      {"{\"version\":2,\"rules\":[{\"kind\":\"integrity\",\"mode\":\"bogus\","
       "\"verdict\":\"deny\"}]}",
       "unknown mode"},
      {"{\"version\":2,\"rules\":[{\"kind\":\"s2k\",\"s2k_type\":\"bogus\","
       "\"verdict\":\"deny\"}]}",
       "unknown s2k_type"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"SHA1\",\"verdict\":\"deny\","
       "\"version\":5}]}",
       "'version' must be 4 or 6"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"SHA1\",\"verdict\":\"deny\","
       "\"pqc_category\":9}]}",
       "'pqc_category' must be"},
      {"{\"version\":2,\"rules\":[{\"algorithm\":\"SHA1\",\"verdict\":\"deny\","
       "\"bogus_field\":1}]}",
       "unknown field"},
      {"{\"version\":2,\"default_verdict\":\"bogus\",\"rules\":[]}",
       "unknown default_verdict"},
      {"{\"version\":2,\"evaluation_time\":\"bogus\",\"rules\":[]}",
       "unknown evaluation_time"},
      {"{\"version\":2,\"ignore\":{\"bogus\":[]},\"rules\":[]}", "unknown field in 'ignore'"},
      {"{\"version\":2,\"rules\":[{\"kind\":\"bogus\",\"verdict\":\"deny\"}]}",
       "unknown kind"},
    };
    for (const auto &entry : bad) {
        rnp::ParsedSecurityPolicy parsed_bad;
        std::string               err;
        EXPECT_NE(rnp::parse_security_policy_json(
                    entry.json, rnp::RuleOrigin::PolicyFile, "bad.json", parsed_bad, err),
                  RNP_SUCCESS)
          << entry.json;
        EXPECT_NE(err.find(entry.expected), std::string::npos) << entry.json << " -> " << err;
        EXPECT_TRUE(parsed_bad.rules.empty()) << entry.json;
    }
}

TEST_F(rnp_tests, test_security_policy_v2_ffi_and_explain)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(ffi, 1800000000));

    /* subject evaluation FFI with attributes */
    rnp_security_subject_t subject{};
    subject.type = "cipher";
    subject.algorithm = "CAST5";
    subject.operation = "encrypt";
    uint32_t verdict = RNP_SECURITY_VERDICT_ALLOW;
    uint32_t level = RNP_SECURITY_DEFAULT;
    char *   rule = NULL;
    char *   origin = NULL;
    char *   source = NULL;
    assert_rnp_success(rnp_security_evaluate_subject(
      ffi, &subject, 0, &verdict, &level, &rule, &origin, &source));
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_DENY);
    EXPECT_NE(std::string(rule).find("CAST5"), std::string::npos);
#if defined(RNP_FIPS_MODE)
    /* The FIPS profile prohibits CAST5 unconditionally. */
    EXPECT_EQ(level, RNP_SECURITY_PROHIBITED);
    EXPECT_STREQ(origin, "fips");
    EXPECT_STREQ(source, "fips");
#else
    EXPECT_EQ(level, RNP_SECURITY_INSECURE);
    EXPECT_STREQ(origin, "built-in");
    EXPECT_STREQ(source, "default");
#endif
    rnp_buffer_destroy(rule);
    rnp_buffer_destroy(origin);
    rnp_buffer_destroy(source);

    /* load v2 policy with attribute rules */
    const char *policy =
      "{\"version\":2,\"rules\":["
      "{\"type\":\"public-key\",\"algorithm\":\"RSA\",\"bits_lt\":2048,"
      "\"action\":\"encrypt\",\"verdict\":\"deny\"},"
      "{\"type\":\"hash\",\"algorithm\":\"SHA256\",\"usage\":\"signature-v6\","
      "\"verdict\":\"warn\"},"
      "{\"kind\":\"integrity\",\"mode\":\"none\",\"action\":\"decrypt\","
      "\"verdict\":\"allow\",\"override\":true}]}";
    char *err = NULL;
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "inline-v2", &err));
    assert_null(err);

    rnp_security_subject_t weak_rsa{};
    weak_rsa.type = "public-key";
    weak_rsa.algorithm = "RSA";
    weak_rsa.bits = 1024;
    weak_rsa.operation = "encrypt";
    assert_rnp_success(rnp_security_evaluate_subject(
      ffi, &weak_rsa, 0, &verdict, NULL, &rule, &origin, &source));
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_DENY);
    EXPECT_STREQ(origin, "policy-file");
    EXPECT_STREQ(source, "inline-v2");
    rnp_buffer_destroy(rule);
    rnp_buffer_destroy(origin);
    rnp_buffer_destroy(source);

    rnp_security_subject_t v6_hash{};
    v6_hash.type = "hash";
    v6_hash.algorithm = "SHA256";
    v6_hash.usage = "signature-v6";
    v6_hash.operation = "verify";
    assert_rnp_success(rnp_security_evaluate_subject(
      ffi, &v6_hash, 0, &verdict, NULL, &rule, &origin, &source));
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_WARN);
    EXPECT_STREQ(origin, "policy-file");
    rnp_buffer_destroy(rule);
    rnp_buffer_destroy(origin);
    rnp_buffer_destroy(source);

    /* explain with the full descriptor */
    char *report = NULL;
    char *error = NULL;
    assert_rnp_success(
      rnp_explain_security_policy_subject(ffi, "encrypt", &weak_rsa, &report, &error));
    assert_null(error);
    ASSERT_NE(report, nullptr);
    std::string text(report);
    EXPECT_NE(text.find("subject: public-key RSA bits=1024"), std::string::npos) << text;
    EXPECT_NE(text.find("verdict: deny"), std::string::npos) << text;
    EXPECT_NE(text.find("bits_lt=2048"), std::string::npos) << text;
    EXPECT_NE(text.find("origin: policy-file"), std::string::npos) << text;
    EXPECT_NE(text.find("source: inline-v2"), std::string::npos) << text;
    rnp_buffer_destroy(report);
    report = NULL;

    /* explain accepts kind/attribute aliases via the descriptor */
    rnp_security_subject_t explain_s2k{};
    explain_s2k.type = "s2k";
    explain_s2k.s2k_type = "simple";
    explain_s2k.operation = "decrypt";
    assert_rnp_success(
      rnp_explain_security_policy_subject(ffi, "decrypt", &explain_s2k, &report, &error));
    assert_null(error);
    text = report;
    EXPECT_NE(text.find("subject: s2k"), std::string::npos) << text;
    EXPECT_NE(text.find("s2k_type=simple"), std::string::npos) << text;
    rnp_buffer_destroy(report);

    /* per-rule and per-decision verdict accessors */
    size_t count = 0;
    assert_rnp_success(rnp_get_security_rule_count(ffi, &count));
    assert_greater_than((int) count, 0);
    bool found_warn = false;
    for (size_t i = 0; i < count; i++) {
        uint32_t v = 0;
        assert_rnp_success(rnp_get_security_rule_verdict_at(ffi, i, &v));
        if (v == RNP_SECURITY_VERDICT_WARN) {
            found_warn = true;
        }
    }
    EXPECT_TRUE(found_warn);
    size_t decisions = 0;
    assert_rnp_success(rnp_get_security_decision_count(ffi, &decisions));
    assert_greater_than((int) decisions, 0);
    uint32_t dv = 0;
    assert_rnp_success(rnp_get_security_decision_verdict_at(ffi, 0, &dv));
    EXPECT_TRUE((dv == RNP_SECURITY_VERDICT_ALLOW) || (dv == RNP_SECURITY_VERDICT_WARN) ||
                (dv == RNP_SECURITY_VERDICT_DENY));

    /* evaluation time setter and allowlist default verdict */
    assert_rnp_success(rnp_ffi_set_security_default_verdict(ffi, RNP_SECURITY_VERDICT_DENY));
    rnp_security_subject_t unmatched{};
    unmatched.type = "hash";
    unmatched.algorithm = "SHA512";
    unmatched.operation = "verify";
    assert_rnp_success(rnp_security_evaluate_subject(
      ffi, &unmatched, 0, &verdict, NULL, &rule, &origin, &source));
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_DENY);
    EXPECT_STREQ(origin, "none");
    rnp_buffer_destroy(rule);
    rnp_buffer_destroy(origin);
    rnp_buffer_destroy(source);
    assert_rnp_success(
      rnp_ffi_set_security_evaluation_time(ffi, RNP_SECURITY_EVAL_TIME_CREATION));
    assert_rnp_failure(rnp_ffi_set_security_evaluation_time(ffi, 99));
    assert_rnp_failure(rnp_ffi_set_security_default_verdict(ffi, 99));

    /* unknown/invalid descriptors are reported */
    rnp_security_subject_t bad_subject{};
    bad_subject.type = "bogus";
    assert_rnp_failure(
      rnp_security_evaluate_subject(ffi, &bad_subject, 0, &verdict, NULL, NULL, NULL, NULL));
    bad_subject.type = "hash";
    bad_subject.algorithm = "BOGUS";
    assert_rnp_failure(
      rnp_security_evaluate_subject(ffi, &bad_subject, 0, &verdict, NULL, NULL, NULL, NULL));

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_security_verdicts_findings_and_creation_refusal)
{
    rnp_ffi_t        ffi = NULL;
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(ffi, 1800000000));
    assert_rnp_success(rnp_generate_key_ec(ffi, "NIST P-256", "verdict@test", NULL, &key));
    assert_non_null(key);

    const std::string msg = "security policy findings test\n";

    /* baseline verify is silent */
    std::vector<uint8_t> signed_data;
    assert_rnp_success(sign_memory(ffi, key, "SHA256", msg, signed_data));
    auto outcome = verify_memory(ffi, signed_data);
    assert_rnp_success(outcome.ret);
    assert_rnp_success(outcome.sig_status);
    EXPECT_EQ(outcome.op_findings, 0u);
    EXPECT_EQ(outcome.sig_findings, 0u);

    /* warn: accepted, valid, with an attached finding */
    const char *warn_policy =
      "{\"version\":2,\"rules\":[{\"type\":\"hash\",\"algorithm\":\"SHA256\","
      "\"action\":\"verify-data\",\"verdict\":\"warn\"}]}";
    char *err = NULL;
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, warn_policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "warn.json", &err));
    assert_null(err);
    outcome = verify_memory(ffi, signed_data);
    assert_rnp_success(outcome.ret);
    assert_rnp_success(outcome.sig_status);
    ASSERT_EQ(outcome.op_findings, 1u);
    ASSERT_EQ(outcome.sig_findings, 1u);
    ASSERT_EQ(outcome.verdicts.size(), 1u);
    EXPECT_EQ(outcome.verdicts[0], "warn");
    EXPECT_EQ(outcome.algorithms[0], "SHA256");
    EXPECT_EQ(outcome.origins[0], "policy-file");
    EXPECT_EQ(outcome.sources[0], "warn.json");

    /* deny via an override rule: refused with a deny finding */
    const char *deny_policy =
      "{\"version\":2,\"rules\":[{\"type\":\"hash\",\"algorithm\":\"SHA256\","
      "\"action\":\"verify-data\",\"verdict\":\"deny\",\"override\":true}]}";
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, deny_policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "deny.json", &err));
    assert_null(err);
    outcome = verify_memory(ffi, signed_data);
    assert_rnp_failure(outcome.ret);
    EXPECT_NE(outcome.sig_status, RNP_SUCCESS);
    ASSERT_GE(outcome.op_findings, 1u);
    ASSERT_GE(outcome.verdicts.size(), 1u);
    EXPECT_EQ(outcome.verdicts[0], "deny");

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);

    /* creation actions refuse warn/deny unless overridden */
    ffi = NULL;
    key = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(ffi, 1800000000));
    assert_rnp_success(rnp_generate_key_ec(ffi, "NIST P-256", "sign@test", NULL, &key));
    const char *sign_warn =
      "{\"version\":2,\"rules\":[{\"type\":\"hash\",\"algorithm\":\"SHA256\","
      "\"action\":\"sign-data\",\"verdict\":\"warn\"}]}";
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, sign_warn, RNP_SECURITY_ORIGIN_POLICY_FILE, "sign-warn.json", &err));
    assert_null(err);
    std::vector<uint8_t> refused;
    assert_int_equal(sign_memory(ffi, key, "SHA256", msg, refused), RNP_ERROR_SIG_WEAK_HASH);
    /* override allows the creation */
    const char *sign_override =
      "{\"version\":2,\"rules\":[{\"type\":\"hash\",\"algorithm\":\"SHA256\","
      "\"action\":\"sign-data\",\"verdict\":\"allow\",\"override\":true}]}";
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, sign_override, RNP_SECURITY_ORIGIN_ADMIN_SET, "sign-override.json", &err));
    assert_null(err);
    assert_rnp_success(sign_memory(ffi, key, "SHA256", msg, refused));
    assert_false(refused.empty());

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_security_verdicts_historical_creation_time)
{
    rnp_ffi_t        ffi = NULL;
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(ffi, 1800000000));
    assert_rnp_success(rnp_generate_key_ec(ffi, "NIST P-256", "history@test", NULL, &key));
    /* A key with the default two-year expiry would be expired at the verification
     * timestamps used below; the test needs a non-expiring key. */
    assert_rnp_success(rnp_key_set_expiration(key, 0));
    const std::string msg = "historical creation time\n";

    /* All timestamps stay before the 2031-01-01 NIST transition cutoffs of the
     * FIPS profile so the test exercises the same predicates in FIPS mode. */
    const char *policy =
      "{\"version\":2,\"rules\":["
      "{\"type\":\"hash\",\"algorithm\":\"SHA256\",\"action\":\"verify-data\","
      "\"created_before\":1910000000,\"verdict\":\"warn\"},"
      "{\"type\":\"hash\",\"algorithm\":\"SHA256\",\"action\":\"verify-data\","
      "\"created_after\":1910000000,\"verdict\":\"deny\"}]}";
    char *err = NULL;
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "history.json", &err));
    assert_null(err);

    /* old signature: valid with a warn finding even when evaluated at current time */
    assert_rnp_success(rnp_set_timestamp(ffi, 1900000000));
    std::vector<uint8_t> old_sig;
    assert_rnp_success(sign_memory(ffi, key, "SHA256", msg, old_sig));
    assert_rnp_success(rnp_set_timestamp(ffi, 1920000000));
    auto outcome = verify_memory(ffi, old_sig);
    assert_rnp_success(outcome.ret);
    assert_rnp_success(outcome.sig_status);
    ASSERT_EQ(outcome.op_findings, 1u);
    EXPECT_EQ(outcome.verdicts[0], "warn");

    /* new signature: denied */
    assert_rnp_success(rnp_set_timestamp(ffi, 1915000000));
    std::vector<uint8_t> new_sig;
    assert_rnp_success(sign_memory(ffi, key, "SHA256", msg, new_sig));
    assert_rnp_success(rnp_set_timestamp(ffi, 1920000000));
    outcome = verify_memory(ffi, new_sig);
    assert_rnp_failure(outcome.ret);
    ASSERT_EQ(outcome.op_findings, 1u);
    EXPECT_EQ(outcome.verdicts[0], "deny");

    /* evaluation_time=creation: a `from` window is evaluated at the signature
     * creation time when the caller vouches for it */
    std::vector<uint8_t> pubkey;
    assert_rnp_success(export_public_key(key, pubkey));
    assert_false(pubkey.empty());
    const char *cutoff_policy =
      "{\"version\":2,\"rules\":[{\"type\":\"hash\",\"algorithm\":\"SHA256\","
      "\"action\":\"verify-data\",\"from\":1910000000,\"verdict\":\"deny\"}]}";
    rnp_ffi_t creation_ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&creation_ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(creation_ffi, 1920000000));
    assert_rnp_success(rnp_load_security_policy_json(
      creation_ffi, cutoff_policy, RNP_SECURITY_ORIGIN_POLICY_FILE, "cutoff.json", &err));
    assert_null(err);
    rnp_input_t key_input = NULL;
    assert_rnp_success(rnp_input_from_memory(&key_input, pubkey.data(), pubkey.size(), true));
    assert_rnp_success(
      rnp_import_keys(creation_ffi, key_input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    rnp_input_destroy(key_input);
    /* Under the default operation-time evaluation the cutoff applies. */
    outcome = verify_memory(creation_ffi, old_sig);
    assert_rnp_failure(outcome.ret);
    ASSERT_EQ(outcome.op_findings, 1u);
    EXPECT_EQ(outcome.verdicts[0], "deny");
    /* Trusting the signature creation time evaluates the window at 1900000000,
     * before the cutoff. */
    assert_rnp_success(
      rnp_ffi_set_security_evaluation_time(creation_ffi, RNP_SECURITY_EVAL_TIME_CREATION));
    outcome = verify_memory(creation_ffi, old_sig);
    assert_rnp_success(outcome.ret);
    assert_rnp_success(outcome.sig_status);
    EXPECT_EQ(outcome.op_findings, 0u);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
    rnp_ffi_destroy(creation_ffi);
}

TEST_F(rnp_tests, test_security_profile_layered_configuration)
{
    const std::string sys_path = rnp::path::append(m_dir, "system-policy.json");
    const std::string user_path = rnp::path::append(m_dir, "user-policy.json");
    write_text_file(sys_path,
                    "{\"version\":2,\"rules\":[{\"type\":\"hash\",\"algorithm\":\"SHA512\","
                    "\"action\":\"verify-data\",\"verdict\":\"allow\"}]}");
    write_text_file(user_path,
                    "{\"version\":2,\"rules\":[{\"type\":\"hash\",\"algorithm\":\"SHA512\","
                    "\"action\":\"verify-data\",\"verdict\":\"allow\"}]}");

    const char *      old_sys = getenv("RNP_SYSTEM_SECURITY_POLICY_FILE");
    const char *      old_user = getenv("RNP_USER_SECURITY_POLICY_FILE");
    const std::string saved_sys = old_sys ? old_sys : "";
    const std::string saved_user = old_user ? old_user : "";
    setenv("RNP_SYSTEM_SECURITY_POLICY_FILE", sys_path.c_str(), 1);
    setenv("RNP_USER_SECURITY_POLICY_FILE", user_path.c_str(), 1);
    rnp_ffi_t    ffi = NULL;
    rnp_result_t ret = rnp_ffi_create(&ffi, "GPG", "GPG");
    if (old_sys) {
        setenv("RNP_SYSTEM_SECURITY_POLICY_FILE", saved_sys.c_str(), 1);
    } else {
        unsetenv("RNP_SYSTEM_SECURITY_POLICY_FILE");
    }
    if (old_user) {
        setenv("RNP_USER_SECURITY_POLICY_FILE", saved_user.c_str(), 1);
    } else {
        unsetenv("RNP_USER_SECURITY_POLICY_FILE");
    }
    assert_rnp_success(ret);

    /* both files loaded with the system origin and their paths as source */
    bool   found_sys = false;
    bool   found_user = false;
    size_t count = 0;
    assert_rnp_success(rnp_get_security_rule_count(ffi, &count));
    for (size_t i = 0; i < count; i++) {
        char *origin = NULL;
        char *source = NULL;
        assert_rnp_success(rnp_get_security_rule_origin_at(ffi, i, &origin, &source));
        if ((std::string(origin) == "system") && source) {
            if (std::string(source) == sys_path) {
                found_sys = true;
            }
            if (std::string(source) == user_path) {
                found_user = true;
            }
        }
        rnp_buffer_destroy(origin);
        rnp_buffer_destroy(source);
    }
    EXPECT_TRUE(found_sys);
    EXPECT_TRUE(found_user);

    /* the later (per-user) layer wins the identical-rule recency tie-break */
    rnp_security_subject_t subject{};
    subject.type = "hash";
    subject.algorithm = "SHA512";
    subject.operation = "verify";
    uint32_t verdict = RNP_SECURITY_VERDICT_DENY;
    char *   origin = NULL;
    char *   source = NULL;
    assert_rnp_success(
      rnp_security_evaluate_subject(ffi, &subject, 0, &verdict, NULL, NULL, &origin, &source));
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_ALLOW);
    EXPECT_STREQ(origin, "system");
    EXPECT_STREQ(source, user_path.c_str());
    rnp_buffer_destroy(origin);
    rnp_buffer_destroy(source);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_security_named_policy_composition)
{
    /* composable named policy "default+no-pq" equals the classical preset */
    rnp_ffi_t a = NULL;
    rnp_ffi_t b = NULL;
    assert_rnp_success(rnp_ffi_create(&a, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_create(&b, "GPG", "GPG"));
    char *err = NULL;
    assert_rnp_success(rnp_ffi_apply_security_profile(
      a, "default+no-pq", RNP_SECURITY_ORIGIN_ENVIRONMENT, "--security-profile", &err));
    assert_null(err);
    assert_rnp_success(rnp_ffi_set_security_preset_with_origin(b,
                                                               RNP_SECURITY_PRESET_CLASSICAL,
                                                               RNP_SECURITY_ORIGIN_ENVIRONMENT,
                                                               "--security-profile"));

    struct Case {
        const char *algorithm;
        const char *operation;
    } cases[] = {
      {"ML-DSA-65+ED25519", "sign"},
      {"ML-KEM-768+X25519", "decrypt"},
      {"RSA", "sign"},
      {"ECDSA", "sign"},
    };
    for (const auto &entry : cases) {
        rnp_security_subject_t subject{};
        subject.type = "public-key";
        subject.algorithm = entry.algorithm;
        subject.operation = entry.operation;
        uint32_t va = 0, vb = 0;
        assert_rnp_success(
          rnp_security_evaluate_subject(a, &subject, 0, &va, NULL, NULL, NULL, NULL));
        assert_rnp_success(
          rnp_security_evaluate_subject(b, &subject, 0, &vb, NULL, NULL, NULL, NULL));
        EXPECT_EQ(va, vb) << entry.algorithm;
    }

    /* pq-only disables classical algorithms */
    assert_rnp_success(rnp_ffi_apply_security_profile(
      a, "pq-only", RNP_SECURITY_ORIGIN_ENVIRONMENT, "--security-profile", &err));
    assert_null(err);
    rnp_security_subject_t rsa{};
    rsa.type = "public-key";
    rsa.algorithm = "RSA";
    rsa.operation = "sign";
    uint32_t verdict = 0;
    assert_rnp_success(
      rnp_security_evaluate_subject(a, &rsa, 0, &verdict, NULL, NULL, NULL, NULL));
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_DENY);

    /* hybrid/default removes the preset rules again */
    assert_rnp_success(rnp_ffi_apply_security_profile(
      a, "hybrid", RNP_SECURITY_ORIGIN_ENVIRONMENT, "--security-profile", &err));
    assert_rnp_success(
      rnp_security_evaluate_subject(a, &rsa, 0, &verdict, NULL, NULL, NULL, NULL));
    EXPECT_EQ(verdict, RNP_SECURITY_VERDICT_ALLOW);

    /* unknown named policy diagnostic */
    assert_rnp_failure(rnp_ffi_apply_security_profile(
      a, "default+bogus", RNP_SECURITY_ORIGIN_ENVIRONMENT, "--security-profile", &err));
    assert_non_null(err);
    EXPECT_NE(std::string(err).find("unknown security policy"), std::string::npos);
    rnp_buffer_destroy(err);

    rnp_ffi_destroy(a);
    rnp_ffi_destroy(b);
}

TEST_F(rnp_tests, test_security_audit_uses_same_evaluator)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_without_overrides(ffi, "data/test_key_audit/keyring.asc"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "weak-size@audit", &key));
    rnp::audit::KeyReport report;
    assert_true(rnp::audit::audit_key(ffi, key, 1751328000, report));
    EXPECT_TRUE(has_audit_finding(report, "weak_key_size", rnp::audit::Severity::Failure));

    /* relaxing the audit threshold rule with an override changes the audit
     * result through the same evaluator */
    char *      err = NULL;
    const char *policy =
      "{\"version\":2,\"rules\":[{\"type\":\"public-key\",\"key_usage\":\"audit\","
      "\"min_bits\":2048,\"verdict\":\"allow\",\"override\":true}]}";
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, policy, RNP_SECURITY_ORIGIN_ADMIN_SET, "audit-override", &err));
    assert_null(err);
    assert_true(rnp::audit::audit_key(ffi, key, 1751328000, report));
    EXPECT_FALSE(has_audit_finding(report, "weak_key_size", rnp::audit::Severity::Failure));
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}
