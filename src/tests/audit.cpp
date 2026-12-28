/*
 * Copyright (c) 2026 Ribose Inc.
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

#include "rnp_tests.h"
#include "cli/cli_options.h"
#include "packet_metadata.hpp"
#include "rnpkeys/audit.h"

#include <string>
#include <utility>
#include <vector>

namespace {

const uint64_t AUDIT_TEST_TIME = 1751328000;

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
has_finding(const rnp::audit::KeyReport &report,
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

const rnp::audit::Finding *
find_finding(const rnp::audit::KeyReport &report, const std::string &check)
{
    for (const auto &finding : report.findings) {
        if (finding.check == check) {
            return &finding;
        }
    }
    return NULL;
}

const char *
expected_remediation(const std::string &check)
{
    if (check == "legacy_hash") {
        return "Re-create the self-signatures with SHA-256 or a stronger hash algorithm.";
    }
    if (check == "weak_algorithm") {
        return "Replace the key with an algorithm allowed by the security profile, for "
               "example Ed25519, ECDH, or ML-KEM-768+X25519.";
    }
    if (check == "weak_key_size") {
        return "Use a key of at least 3072 bits, or migrate to Ed25519 or "
               "ML-DSA-65+Ed25519.";
    }
    if (check == "weak_curve") {
        return "Use NIST P-256, NIST P-384, NIST P-521, brainpoolP384r1, "
               "brainpoolP512r1, Ed25519, Ed448, Curve25519, or Curve448.";
    }
    if (check == "missing_expiration") {
        return "Set an expiration time of at most 50 years, for example with "
               "rnpkeys --set-expire.";
    }
    if (check == "excessive_expiration") {
        return "Set an expiration time of at most 50 years.";
    }
    if (check == "revoked_key") {
        return "Stop using the revoked key, remove it from active keyrings, and "
               "publish its revocation.";
    }
    if (check == "expired_key") {
        return "Renew the key expiration with rnpkeys --set-expire, replace the key, "
               "or remove it from active keyrings.";
    }
    if (check == "unknown_critical_notation") {
        return "Remove the critical notation or re-create the signature without it.";
    }
    if (check == "unknown_critical_subpacket") {
        return "Remove the unknown critical subpacket or re-create the signature "
               "without it.";
    }
    if (check == "inconsistent_key_flags") {
        return "Re-create the self-signature with key flags matching the algorithm "
               "capabilities.";
    }
    if (check == "no_post_quantum_path") {
        return "Add a post-quantum subkey such as ML-KEM-768+X25519, or migrate to a "
               "version 6 certificate with ML-DSA-65+Ed25519 or ML-KEM-768+X25519.";
    }
    return NULL;
}

const char *
keyid_for_audit_uid(const std::string &uid)
{
    static const char *const IDS[][2] = {
      {"revoked@audit", "63F7A1754F298318"},
      {"unknown-critical-subpacket@audit", "B189C8BE665F06D9"},
      {"weak-size-warning@audit", "C416F6E79036EB21"},
      {"expired@audit", "BB5F793C89F48E80"},
      {"legacy-sha1@audit", "D7C895372C0F1E02"},
      {"legacy-md5@audit", "038FE68814B0FEEC"},
      {"weak-size@audit", "BE370F76E8E7D211"},
      {"weak-algorithm@audit", "D8455A1F1AA3B704"},
      {"critical-key", "DDC610BB7B8F689C"},
      {"inconsistent-flags@audit", "1F07A7592517A38C"},
      {"missing-expiration@audit", "83DC40BB582A66FF"},
      {"excessive-expiration@audit", "AAAC56F1B6845F06"},
      {"weak-curve@audit", "7A5999981874F780"},
    };
    for (size_t i = 0; i < sizeof(IDS) / sizeof(IDS[0]); i++) {
        if (uid == IDS[i][0]) {
            return IDS[i][1];
        }
    }
    return NULL;
}

struct ExpectedFinding {
    const char *         check;
    rnp::audit::Severity severity;
};

struct ExpectedKey {
    const char *                 userid;
    std::vector<ExpectedFinding> findings;
};

const std::vector<ExpectedKey> &
expected_keyring_findings()
{
    static const std::vector<ExpectedKey> keys = {
      {"revoked@audit",
       {{"revoked_key", rnp::audit::Severity::Failure},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"unknown-critical-subpacket@audit",
       {{"unknown_critical_subpacket", rnp::audit::Severity::Failure},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"weak-size-warning@audit",
       {{"weak_key_size", rnp::audit::Severity::Warning},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"expired@audit",
       {{"expired_key", rnp::audit::Severity::Failure},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"legacy-sha1@audit",
       {{"weak_algorithm", rnp::audit::Severity::Failure},
        {"missing_expiration", rnp::audit::Severity::Warning},
        {"legacy_hash", rnp::audit::Severity::Failure},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"legacy-md5@audit",
       {{"weak_algorithm", rnp::audit::Severity::Failure},
        {"missing_expiration", rnp::audit::Severity::Warning},
        {"legacy_hash", rnp::audit::Severity::Failure},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"weak-size@audit",
       {{"weak_key_size", rnp::audit::Severity::Failure},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"weak-algorithm@audit",
       {{"weak_algorithm", rnp::audit::Severity::Failure},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"critical-key",
       {{"missing_expiration", rnp::audit::Severity::Warning},
        {"unknown_critical_notation", rnp::audit::Severity::Failure},
        {"missing_expiration", rnp::audit::Severity::Warning},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"inconsistent-flags@audit",
       {{"inconsistent_key_flags", rnp::audit::Severity::Warning},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"missing-expiration@audit",
       {{"missing_expiration", rnp::audit::Severity::Warning},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"excessive-expiration@audit",
       {{"excessive_expiration", rnp::audit::Severity::Warning},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
      {"weak-curve@audit",
       {{"weak_curve", rnp::audit::Severity::Warning},
        {"no_post_quantum_path", rnp::audit::Severity::Warning}}},
    };
    return keys;
}

} // namespace

TEST_F(rnp_tests, test_audit_critical_subpacket_classification)
{
    /* The audit classification must match the subpacket metadata table used by the
     * library signature validation. */
    for (int raw = 0; raw < 256; raw++) {
        const auto &spec = pgp::subpacket_spec(static_cast<uint8_t>(raw));
        bool        matched = spec.raw_type == static_cast<uint8_t>(raw);
        bool        expected_notation =
          matched && (raw == 20) &&
          (spec.criticality == pgp::SubpacketCriticality::RejectCriticalNotation);
        bool expected_handled = matched && (spec.status == pgp::SubpacketStatus::Typed) &&
                                (spec.criticality == pgp::SubpacketCriticality::Allowed);
        EXPECT_EQ(rnp::audit::critical_subpacket_is_notation(static_cast<uint8_t>(raw)),
                  expected_notation)
          << "raw type " << raw;
        EXPECT_EQ(rnp::audit::critical_subpacket_handled(static_cast<uint8_t>(raw)),
                  expected_handled)
          << "raw type " << raw;
    }
}

TEST_F(rnp_tests, test_cli_rnpkeys_audit_options)
{
    bool found_audit = false;
    bool found_json = false;
    for (const auto &spec : cli::options()) {
        if (spec.app != cli::App::Rnpkeys) {
            continue;
        }
        if (spec.id == cli::RNPKEYS_CMD_AUDIT) {
            found_audit = spec.long_name == "audit";
        }
        if (spec.id == cli::RNPKEYS_OPT_JSON) {
            found_json = spec.long_name == "json";
        }
    }
    EXPECT_TRUE(found_audit);
    EXPECT_TRUE(found_json);
    std::string help = cli::render_help(cli::App::Rnpkeys);
    EXPECT_NE(help.find("--audit"), std::string::npos);
    EXPECT_NE(help.find("--json"), std::string::npos);
}

TEST_F(rnp_tests, test_keyring_audit_findings)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_without_overrides(ffi, "data/test_key_audit/keyring.asc"));

    for (const auto &expected : expected_keyring_findings()) {
        rnp_key_handle_t key = NULL;
        const char *     keyid = keyid_for_audit_uid(expected.userid);
        ASSERT_NE(keyid, nullptr) << expected.userid;
        ASSERT_EQ(rnp_locate_key(ffi, "keyid", keyid, &key), RNP_SUCCESS) << expected.userid;
        ASSERT_NE(key, nullptr) << expected.userid;

        rnp::audit::KeyReport report;
        ASSERT_TRUE(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report))
          << expected.userid;
        ASSERT_FALSE(report.userids.empty()) << expected.userid;
        EXPECT_EQ(report.userids[0], expected.userid);
        ASSERT_EQ(report.findings.size(), expected.findings.size()) << expected.userid;
        rnp::audit::Severity worst = rnp::audit::Severity::Clean;
        for (size_t i = 0; i < expected.findings.size(); i++) {
            EXPECT_EQ(report.findings[i].check, expected.findings[i].check) << expected.userid;
            EXPECT_EQ(report.findings[i].severity, expected.findings[i].severity)
              << expected.userid;
            EXPECT_FALSE(report.findings[i].fingerprint.empty()) << expected.userid;
            EXPECT_FALSE(report.findings[i].message.empty()) << expected.userid;
            const char *remediation = expected_remediation(report.findings[i].check);
            if (remediation) {
                EXPECT_EQ(report.findings[i].remediation, remediation) << expected.userid;
            } else {
                EXPECT_FALSE(report.findings[i].remediation.empty()) << expected.userid;
            }
            if (report.findings[i].severity > worst) {
                worst = report.findings[i].severity;
            }
        }
        EXPECT_EQ(report.severity(), worst) << expected.userid;
        rnp_key_handle_destroy(key);
    }

    /* Spot check the finding payloads for the legacy hash and flag fixtures. */
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "D7C895372C0F1E02", &key));
    rnp::audit::KeyReport report;
    assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
    const auto *finding = find_finding(report, "legacy_hash");
    assert_non_null(finding);
    EXPECT_NE(finding->message.find("SHA1"), std::string::npos);
    rnp_key_handle_destroy(key);

    assert_rnp_success(rnp_locate_key(ffi, "keyid", "038FE68814B0FEEC", &key));
    assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
    finding = find_finding(report, "legacy_hash");
    assert_non_null(finding);
    EXPECT_NE(finding->message.find("MD5"), std::string::npos);
    rnp_key_handle_destroy(key);

    assert_rnp_success(rnp_locate_key(ffi, "userid", "weak-curve@audit", &key));
    assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
    EXPECT_TRUE(report.has_curve);
    EXPECT_EQ(report.curve, "secp256k1");
    EXPECT_TRUE(has_finding(report, "weak_curve", rnp::audit::Severity::Warning));
    rnp_key_handle_destroy(key);

    assert_rnp_success(rnp_locate_key(ffi, "userid", "inconsistent-flags@audit", &key));
    assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
    finding = find_finding(report, "inconsistent_key_flags");
    assert_non_null(finding);
    EXPECT_NE(finding->message.find("encrypt"), std::string::npos);
    rnp_key_handle_destroy(key);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_keyring_audit_clean)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
#if defined(ENABLE_CRYPTO_REFRESH)
    {
        assert_true(import_without_overrides(ffi, "data/test_key_audit/clean.asc"));
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "userid", "clean@audit", &key));
        rnp::audit::KeyReport report;
        assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
        EXPECT_TRUE(report.findings.empty());
        EXPECT_EQ(report.severity(), rnp::audit::Severity::Clean);
        rnp_key_handle_destroy(key);
    }
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    {
        assert_true(import_without_overrides(ffi, "data/test_key_audit/pqc-path.asc"));
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "userid", "pqc-path@audit", &key));
        rnp::audit::KeyReport report;
        assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
        EXPECT_TRUE(report.findings.empty());
        EXPECT_EQ(report.severity(), rnp::audit::Severity::Clean);
        rnp_key_handle_destroy(key);
    }
#endif
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_keyring_audit_profile_agreement)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_without_overrides(ffi, "data/keyrings/7/pubring.gpg"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "07F90CC9EA074D53", &key));
    rnp::audit::KeyReport report;
    assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
    assert_true(has_finding(report, "legacy_hash", rnp::audit::Severity::Failure));

    /* Relaxing the security profile for SHA-1 key signature verification must
     * remove the audit finding, since both use the same rule engine. */
    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_HASH_ALG,
                                             "SHA1",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_VERIFY_KEY,
                                             0,
                                             RNP_SECURITY_DEFAULT));
    assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
    EXPECT_FALSE(has_finding(report, "legacy_hash", rnp::audit::Severity::Failure));
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_without_overrides(ffi, "data/test_key_audit/keyring.asc"));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "weak-algorithm@audit", &key));
    assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
    assert_true(has_finding(report, "weak_algorithm", rnp::audit::Severity::Failure));

    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_PK_ALG,
                                             "RSA",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_ENCRYPT,
                                             0,
                                             RNP_SECURITY_DEFAULT));
    assert_true(rnp::audit::audit_key(ffi, key, AUDIT_TEST_TIME, report));
    EXPECT_FALSE(has_finding(report, "weak_algorithm", rnp::audit::Severity::Failure));
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}
