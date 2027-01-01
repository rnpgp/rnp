/*
 * Copyright (c) 2026 Ribose Inc.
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

#include "config.h"
#include "audit.h"
#include "rnpkeys.h"
#include "crypto/alg_registry.h"
#include "repgp/repgp_def.h"
#include "str-utils.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace rnp {
namespace audit {

const char *
severity_name(Severity severity) noexcept
{
    switch (severity) {
    case Severity::Failure:
        return "failure";
    case Severity::Warning:
        return "warning";
    default:
        return "clean";
    }
}

bool
critical_subpacket_is_notation(uint8_t raw_type) noexcept
{
    return raw_type == 20;
}

bool
critical_subpacket_handled(uint8_t raw_type) noexcept
{
    /* Kept in sync with the subpacket metadata table (src/lib/packet_metadata.cpp):
     * a critical subpacket in the hashed area is accepted only for typed subpackets
     * whose critical flag is allowed. Notation data (20) is handled separately. */
    switch (raw_type) {
    case 2:  /* signature creation time */
    case 3:  /* signature expiration time */
    case 4:  /* exportable certification */
    case 5:  /* trust signature */
    case 6:  /* regular expression */
    case 7:  /* revocable */
    case 9:  /* key expiration time */
    case 11: /* preferred symmetric algorithms */
    case 12: /* revocation key */
    case 16: /* issuer key ID */
    case 21: /* preferred hash algorithms */
    case 22: /* preferred compression algorithms */
    case 23: /* key server preferences */
    case 24: /* preferred key server */
    case 25: /* primary user ID */
    case 26: /* policy URI */
    case 27: /* key flags */
    case 28: /* signer's user ID */
    case 29: /* reason for revocation */
    case 30: /* features */
    case 32: /* embedded signature */
    case 33: /* issuer fingerprint */
    case 34: /* preferred AEAD algorithms */
#if defined(ENABLE_CRYPTO_REFRESH)
    case 35: /* intended recipient fingerprint */
    case 39: /* preferred AEAD algorithms (v6) */
#endif
    case 100: /* replacement key */
        return true;
    default:
        return false;
    }
}

Severity
KeyReport::severity() const noexcept
{
    Severity res = Severity::Clean;
    for (const auto &finding : findings) {
        if (finding.severity > res) {
            res = finding.severity;
        }
    }
    return res;
}

size_t
Report::warnings() const noexcept
{
    size_t count = 0;
    for (const auto &key : keys) {
        for (const auto &finding : key.findings) {
            if (finding.severity == Severity::Warning) {
                count++;
            }
        }
    }
    return count;
}

size_t
Report::failures() const noexcept
{
    size_t count = 0;
    for (const auto &key : keys) {
        for (const auto &finding : key.findings) {
            if (finding.severity == Severity::Failure) {
                count++;
            }
        }
    }
    return count;
}

Severity
Report::severity() const noexcept
{
    Severity res = Severity::Clean;
    for (const auto &key : keys) {
        if (key.severity() > res) {
            res = key.severity();
        }
    }
    return res;
}

namespace {

const uint64_t AUDIT_YEAR_SECONDS = 365ULL * 24 * 60 * 60;
const uint64_t AUDIT_MAX_EXPIRATION_SECONDS = 50ULL * AUDIT_YEAR_SECONDS;

const uint32_t KEY_FLAG_USAGE_MASK =
  PGP_KF_CERTIFY | PGP_KF_SIGN | PGP_KF_ENCRYPT_COMMS | PGP_KF_ENCRYPT_STORAGE | PGP_KF_AUTH;

struct NodeStats {
    std::string fp;
    std::string keyid;
    bool        is_primary = false;
    std::string alg;
    bool        has_bits = false;
    uint32_t    bits = 0;
    bool        has_curve = false;
    std::string curve;
    uint32_t    version = 0;
    uint32_t    creation = 0;
    uint32_t    expiration = 0;
    uint32_t    key_flags = 0;
    bool        has_pqc = false;

    std::set<std::string>              legacy_hashes;
    std::map<std::string, std::string> legacy_hash_levels;
    bool                               has_critical_notation = false;
    std::set<std::string>              critical_notation_names;
    std::set<uint8_t>                  critical_subpacket_types;
};

static std::string
join_sorted(const std::set<std::string> &items, const char *sep)
{
    std::string res;
    for (auto it = items.begin(); it != items.end(); ++it) {
        if (it != items.begin()) {
            res += sep;
        }
        res += *it;
    }
    return res;
}

static std::string
join_types(const std::set<uint8_t> &items)
{
    std::string res;
    for (auto it = items.begin(); it != items.end(); ++it) {
        if (it != items.begin()) {
            res += ", ";
        }
        res += std::to_string(static_cast<unsigned>(*it));
    }
    return res;
}

static bool
key_get_string(rnp_key_handle_t handle,
               rnp_result_t (*getter)(rnp_key_handle_t, char **),
               std::string &value)
{
    char *str = NULL;
    if (getter(handle, &str) || !str) {
        if (str) {
            rnp_buffer_destroy(str);
        }
        return false;
    }
    value = str;
    rnp_buffer_destroy(str);
    return true;
}

static bool
key_get_uint32(rnp_key_handle_t handle,
               rnp_result_t (*getter)(rnp_key_handle_t, uint32_t *),
               uint32_t &value)
{
    uint32_t val = 0;
    if (getter(handle, &val)) {
        return false;
    }
    value = val;
    return true;
}

static uint32_t
alg_capabilities(const std::string &alg)
{
    const registry::AlgInfo *info = registry::find_pk_by_name(alg.c_str());
    if (!info) {
        return 0;
    }
    uint32_t caps = 0;
    for (size_t i = 0; i < registry::MAX_CODES && info->codes[i].spec; i++) {
        caps |= info->codes[i].key_flags;
    }
    return caps;
}

static bool
alg_is_pqc(const std::string &alg)
{
    const registry::AlgInfo *info = registry::find_pk_by_name(alg.c_str());
    return info && (info->quantum_level != 0);
}

static bool
fill_node(rnp_key_handle_t handle, bool is_primary, NodeStats &node)
{
    node.is_primary = is_primary;
    if (!key_get_string(handle, rnp_key_get_fprint, node.fp) || node.fp.empty()) {
        return false;
    }
    (void) key_get_string(handle, rnp_key_get_keyid, node.keyid);
    (void) key_get_string(handle, rnp_key_get_alg, node.alg);
    (void) key_get_uint32(handle, rnp_key_get_version, node.version);
    (void) key_get_uint32(handle, rnp_key_get_creation, node.creation);
    (void) key_get_uint32(handle, rnp_key_get_expiration, node.expiration);
    (void) key_get_uint32(handle, rnp_key_get_key_flags, node.key_flags);
    node.has_bits = key_get_uint32(handle, rnp_key_get_bits, node.bits) && node.bits;
    node.has_curve =
      key_get_string(handle, rnp_key_get_curve, node.curve) && !node.curve.empty();
    node.has_pqc = alg_is_pqc(node.alg);
    return true;
}

static std::string
notation_name(rnp_sig_subpacket_t subpkt)
{
    uint8_t *   data = NULL;
    size_t      size = 0;
    std::string name;
    if (!rnp_signature_subpacket_data(subpkt, &data, &size) && data) {
        if (size >= 8) {
            size_t nlen = (static_cast<size_t>(data[4]) << 8) | data[5];
            if (8 + nlen <= size) {
                name.assign(reinterpret_cast<const char *>(data + 8), nlen);
            }
        }
        rnp_buffer_destroy(data);
    }
    if (name.empty()) {
        name = "(unnamed)";
    }
    return name;
}

static bool
signature_is_self(rnp_signature_handle_t sig,
                  const std::string &    primary_fp,
                  const std::string &    primary_keyid)
{
    char *value = NULL;
    if (!rnp_signature_get_key_fprint(sig, &value) && value) {
        bool match = rnp::str_case_eq(std::string(value), primary_fp);
        rnp_buffer_destroy(value);
        if (match) {
            return true;
        }
    }
    value = NULL;
    if (!rnp_signature_get_keyid(sig, &value) && value) {
        bool match = rnp::str_case_eq(std::string(value), primary_keyid);
        rnp_buffer_destroy(value);
        return match;
    }
    return false;
}

static void
scan_signature(rnp_ffi_t              ffi,
               rnp_signature_handle_t sig,
               NodeStats &            node,
               const std::string &    primary_fp,
               const std::string &    primary_keyid)
{
    /* Legacy hash algorithms are checked for self-issued signatures only. */
    if (signature_is_self(sig, primary_fp, primary_keyid)) {
        char *hash = NULL;
        if (!rnp_signature_get_hash_alg(sig, &hash) && hash) {
            uint32_t               ctime = 0;
            rnp_security_subject_t subject{};
            uint32_t               verdict = RNP_SECURITY_VERDICT_ALLOW;
            uint32_t               level = RNP_SECURITY_DEFAULT;
            (void) rnp_signature_get_creation(sig, &ctime);
            subject.type = "hash";
            subject.algorithm = hash;
            subject.operation = "verify-key";
            subject.usage = "signature-key";
            if (!rnp_security_evaluate_subject(
                  ffi, &subject, ctime, &verdict, &level, NULL, NULL, NULL) &&
                (verdict != RNP_SECURITY_VERDICT_ALLOW)) {
                std::string name = hash;
                std::string level_name =
                  (level == RNP_SECURITY_PROHIBITED) ? "prohibited" : "insecure";
                if (!node.legacy_hashes.count(name)) {
                    node.legacy_hashes.insert(name);
                    node.legacy_hash_levels[name] = level_name;
                } else if (level == RNP_SECURITY_PROHIBITED) {
                    node.legacy_hash_levels[name] = level_name;
                }
            }
            rnp_buffer_destroy(hash);
        }
    }

    /* Unknown or critical subpackets in the hashed area invalidate the signature;
     * unhashed subpackets are not covered by the signature and are ignored. */
    size_t count = 0;
    if (rnp_signature_subpacket_count(sig, &count)) {
        return;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_sig_subpacket_t subpkt = NULL;
        if (rnp_signature_subpacket_at(sig, idx, &subpkt) || !subpkt) {
            continue;
        }
        uint8_t raw_type = 0;
        bool    hashed = false;
        bool    critical = false;
        if (!rnp_signature_subpacket_info(subpkt, &raw_type, &hashed, &critical) && hashed &&
            critical) {
            if (critical_subpacket_is_notation(raw_type)) {
                node.has_critical_notation = true;
                node.critical_notation_names.insert(notation_name(subpkt));
            } else if (!critical_subpacket_handled(raw_type)) {
                node.critical_subpacket_types.insert(raw_type);
            }
        }
        rnp_signature_subpacket_destroy(subpkt);
    }
}

static void
scan_key_signatures(rnp_ffi_t          ffi,
                    rnp_key_handle_t   key,
                    NodeStats &        node,
                    const std::string &primary_fp,
                    const std::string &primary_keyid)
{
    size_t count = 0;
    if (rnp_key_get_signature_count(key, &count)) {
        return;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_signature_handle_t sig = NULL;
        if (rnp_key_get_signature_at(key, idx, &sig) || !sig) {
            continue;
        }
        scan_signature(ffi, sig, node, primary_fp, primary_keyid);
        rnp_signature_handle_destroy(sig);
    }
}

static void
scan_uid_signatures(rnp_ffi_t          ffi,
                    rnp_key_handle_t   key,
                    NodeStats &        node,
                    const std::string &primary_fp,
                    const std::string &primary_keyid)
{
    size_t uid_count = 0;
    if (rnp_key_get_uid_count(key, &uid_count)) {
        return;
    }
    for (size_t uid_idx = 0; uid_idx < uid_count; uid_idx++) {
        rnp_uid_handle_t uid = NULL;
        if (rnp_key_get_uid_handle_at(key, uid_idx, &uid)) {
            continue;
        }
        size_t sig_count = 0;
        if (!rnp_uid_get_signature_count(uid, &sig_count)) {
            for (size_t sig_idx = 0; sig_idx < sig_count; sig_idx++) {
                rnp_signature_handle_t sig = NULL;
                if (rnp_uid_get_signature_at(uid, sig_idx, &sig) || !sig) {
                    continue;
                }
                scan_signature(ffi, sig, node, primary_fp, primary_keyid);
                rnp_signature_handle_destroy(sig);
            }
        }
        rnp_uid_handle_destroy(uid);
    }
}

static void
add_finding(KeyReport &        report,
            const char *       check,
            Severity           severity,
            const std::string &fingerprint,
            const std::string &message,
            const std::string &remediation)
{
    Finding finding;
    finding.check = check;
    finding.severity = severity;
    finding.fingerprint = fingerprint;
    finding.message = message;
    finding.remediation = remediation;
    report.findings.push_back(finding);
}

struct AuditAction {
    const char *operation;
    const char *key_usage;
    const char *name;
};

static bool
evaluate_audit_subject(rnp_ffi_t               ffi,
                       rnp_security_subject_t &subject,
                       uint64_t                now,
                       uint32_t &              verdict,
                       uint32_t &              level)
{
    verdict = RNP_SECURITY_VERDICT_ALLOW;
    level = RNP_SECURITY_DEFAULT;
    return !rnp_security_evaluate_subject(
      ffi, &subject, now, &verdict, &level, NULL, NULL, NULL);
}

static void
check_profile_algorithm(rnp_ffi_t ffi, const NodeStats &node, uint64_t now, KeyReport &report)
{
    uint32_t                 flags = node.key_flags & KEY_FLAG_USAGE_MASK;
    std::vector<AuditAction> actions;
    if (flags & PGP_KF_CERTIFY) {
        actions.push_back({"sign-key", "certify", "certify"});
    }
    if (flags & PGP_KF_SIGN) {
        actions.push_back({"sign-data", "sign", "sign"});
    }
    if (flags & PGP_KF_ENCRYPT) {
        actions.push_back({"encrypt", "encrypt", "encrypt"});
    }
    if ((flags & PGP_KF_AUTH) && !(flags & PGP_KF_SIGN)) {
        actions.push_back({"sign-data", "authenticate", "authenticate"});
    }

    Severity              worst = Severity::Clean;
    std::string           worst_level_name;
    std::set<std::string> action_names;
    auto                  evaluate_one = [&](const char *operation, const char *key_usage) {
        rnp_security_subject_t subject{};
        uint32_t               verdict = RNP_SECURITY_VERDICT_ALLOW;
        uint32_t               level = RNP_SECURITY_DEFAULT;
        subject.type = "public-key";
        subject.algorithm = node.alg.c_str();
        subject.operation = operation;
        subject.key_usage = key_usage;
        if (!evaluate_audit_subject(ffi, subject, now, verdict, level) ||
            (verdict == RNP_SECURITY_VERDICT_ALLOW)) {
            return;
        }
        Severity sev =
          (verdict == RNP_SECURITY_VERDICT_DENY) ? Severity::Failure : Severity::Warning;
        if (sev > worst) {
            worst = sev;
            worst_level_name = (level == RNP_SECURITY_PROHIBITED) ? "prohibited" : "insecure";
        }
    };
    if (actions.empty()) {
        evaluate_one(NULL, NULL);
    } else {
        for (const auto &action : actions) {
            rnp_security_subject_t subject{};
            uint32_t               verdict = RNP_SECURITY_VERDICT_ALLOW;
            uint32_t               level = RNP_SECURITY_DEFAULT;
            subject.type = "public-key";
            subject.algorithm = node.alg.c_str();
            subject.operation = action.operation;
            subject.key_usage = action.key_usage;
            if (!evaluate_audit_subject(ffi, subject, now, verdict, level) ||
                (verdict == RNP_SECURITY_VERDICT_ALLOW)) {
                continue;
            }
            Severity sev =
              (verdict == RNP_SECURITY_VERDICT_DENY) ? Severity::Failure : Severity::Warning;
            if (sev > worst) {
                worst = sev;
                worst_level_name =
                  (level == RNP_SECURITY_PROHIBITED) ? "prohibited" : "insecure";
            }
            action_names.insert(action.name);
        }
    }

    if (worst == Severity::Clean) {
        return;
    }
    if (worst_level_name.empty()) {
        worst_level_name = "insecure";
    }
    std::string message = "key algorithm " + node.alg + " is marked " + worst_level_name +
                          " by the security profile";
    if (!action_names.empty()) {
        message += " for " + join_sorted(action_names, ", ");
    }
    add_finding(report,
                "weak_algorithm",
                worst,
                node.fp,
                message,
                "Replace the key with an algorithm allowed by the security profile, "
                "for example Ed25519, ECDH, or ML-KEM-768+X25519.");
}

static void
check_key_strength(rnp_ffi_t ffi, const NodeStats &node, uint64_t now, KeyReport &report)
{
    if (!node.has_bits) {
        return;
    }
    if (!(rnp::str_case_eq(node.alg, RNP_ALGNAME_RSA) ||
          rnp::str_case_eq(node.alg, RNP_ALGNAME_DSA) ||
          rnp::str_case_eq(node.alg, RNP_ALGNAME_ELGAMAL))) {
        return;
    }
    rnp_security_subject_t subject{};
    uint32_t               verdict = RNP_SECURITY_VERDICT_ALLOW;
    uint32_t               level = RNP_SECURITY_DEFAULT;
    subject.type = "public-key";
    subject.key_usage = "audit";
    subject.bits = node.bits;
    if (!evaluate_audit_subject(ffi, subject, now, verdict, level) ||
        (verdict == RNP_SECURITY_VERDICT_ALLOW)) {
        return;
    }
    Severity sev =
      (verdict == RNP_SECURITY_VERDICT_DENY) ? Severity::Failure : Severity::Warning;
    if (node.bits < 2048) {
        add_finding(report,
                    "weak_key_size",
                    sev,
                    node.fp,
                    node.alg + " key size " + std::to_string(node.bits) +
                      " bits is below the 2048-bit minimum",
                    "Use a key of at least 3072 bits, or migrate to Ed25519 or "
                    "ML-DSA-65+Ed25519.");
    } else if (node.bits < 3072) {
        add_finding(report,
                    "weak_key_size",
                    sev,
                    node.fp,
                    node.alg + " key size " + std::to_string(node.bits) +
                      " bits is below the recommended 3072 bits",
                    "Use a key of at least 3072 bits, or migrate to Ed25519 or "
                    "ML-DSA-65+Ed25519.");
    }
}

static void
check_key_curve(rnp_ffi_t ffi, const NodeStats &node, uint64_t now, KeyReport &report)
{
    if (!node.has_curve) {
        return;
    }
    rnp_security_subject_t subject{};
    uint32_t               verdict = RNP_SECURITY_VERDICT_ALLOW;
    uint32_t               level = RNP_SECURITY_DEFAULT;
    subject.type = "public-key";
    subject.key_usage = "audit";
    subject.curve = node.curve.c_str();
    if (!evaluate_audit_subject(ffi, subject, now, verdict, level) ||
        (verdict == RNP_SECURITY_VERDICT_ALLOW)) {
        return;
    }
    Severity sev =
      (verdict == RNP_SECURITY_VERDICT_DENY) ? Severity::Failure : Severity::Warning;
    add_finding(report,
                "weak_curve",
                sev,
                node.fp,
                "curve " + node.curve + " is not in the recommended curve set",
                "Use NIST P-256, NIST P-384, NIST P-521, brainpoolP384r1, brainpoolP512r1, "
                "Ed25519, Ed448, Curve25519, or Curve448.");
}

static void
check_expiration(const NodeStats &node,
                 bool             is_subkey,
                 uint32_t         primary_expiration,
                 KeyReport &      report)
{
    if (node.expiration == 0) {
        if (is_subkey && (primary_expiration != 0)) {
            /* The subkey is effectively bounded by the primary key expiration. */
            return;
        }
        add_finding(report,
                    "missing_expiration",
                    Severity::Warning,
                    node.fp,
                    "no expiration time is set",
                    "Set an expiration time of at most 50 years, for example with "
                    "rnpkeys --set-expire.");
        return;
    }
    if (static_cast<uint64_t>(node.expiration) > AUDIT_MAX_EXPIRATION_SECONDS) {
        add_finding(report,
                    "excessive_expiration",
                    Severity::Warning,
                    node.fp,
                    "expiration exceeds the 50-year maximum",
                    "Set an expiration time of at most 50 years.");
    }
}

static void
check_key_state(rnp_key_handle_t handle,
                const NodeStats &node,
                uint64_t         now,
                KeyReport &      report)
{
    bool valid = false;
    (void) rnp_key_is_valid(handle, &valid);
    uint32_t usage = node.key_flags & KEY_FLAG_USAGE_MASK;
    if (!usage) {
        return;
    }
    bool revoked = false;
    if (!rnp_key_is_revoked(handle, &revoked) && revoked) {
        add_finding(report,
                    "revoked_key",
                    Severity::Failure,
                    node.fp,
                    "key is revoked but its key flags still mark it for use in new "
                    "operations",
                    "Stop using the revoked key, remove it from active keyrings, and "
                    "publish its revocation.");
    }
    bool expired =
      node.expiration && (static_cast<uint64_t>(node.creation) + node.expiration < now);
    if (expired) {
        add_finding(report,
                    "expired_key",
                    Severity::Failure,
                    node.fp,
                    "key is expired but its key flags still mark it for use in new "
                    "operations",
                    "Renew the key expiration with rnpkeys --set-expire, replace the key, "
                    "or remove it from active keyrings.");
    }
}

static void
check_key_flags(const NodeStats &node, KeyReport &report)
{
    uint32_t declared = node.key_flags & KEY_FLAG_USAGE_MASK;
    uint32_t caps = alg_capabilities(node.alg);
    uint32_t unsupported = caps ? (declared & ~caps) : 0;
    if (unsupported) {
        std::vector<std::string> names;
        if (unsupported & PGP_KF_CERTIFY) {
            names.push_back("certify");
        }
        if (unsupported & PGP_KF_SIGN) {
            names.push_back("sign");
        }
        if (unsupported & PGP_KF_ENCRYPT) {
            names.push_back("encrypt");
        }
        if (unsupported & PGP_KF_AUTH) {
            names.push_back("authenticate");
        }
        std::string list;
        for (size_t i = 0; i < names.size(); i++) {
            if (i) {
                list += ", ";
            }
            list += names[i];
        }
        add_finding(report,
                    "inconsistent_key_flags",
                    Severity::Warning,
                    node.fp,
                    "key flags declare usage not supported by algorithm " + node.alg + ": " +
                      list,
                    "Re-create the self-signature with key flags matching the algorithm "
                    "capabilities.");
    }
    if (!node.is_primary && (node.key_flags & PGP_KF_CERTIFY)) {
        add_finding(report,
                    "inconsistent_key_flags",
                    Severity::Warning,
                    node.fp,
                    "subkey key flags include certification, which only a primary key may "
                    "perform",
                    "Re-create the subkey binding signature without the certify key flag.");
    }
}

static void
emit_signature_findings(const NodeStats &node, KeyReport &report)
{
    for (const auto &hash : node.legacy_hashes) {
        std::string level = node.legacy_hash_levels.at(hash);
        add_finding(
          report,
          "legacy_hash",
          Severity::Failure,
          node.fp,
          "self-signatures use " + hash + ", which the security profile marks " + level +
            " for key verification",
          "Re-create the self-signatures with SHA-256 or a stronger hash algorithm.");
    }
    if (node.has_critical_notation) {
        add_finding(report,
                    "unknown_critical_notation",
                    Severity::Failure,
                    node.fp,
                    "signature contains unknown critical notation: " +
                      join_sorted(node.critical_notation_names, ", "),
                    "Remove the critical notation or re-create the signature without it.");
    }
    if (!node.critical_subpacket_types.empty()) {
        const char *plural = node.critical_subpacket_types.size() == 1 ? "" : "s";
        add_finding(report,
                    "unknown_critical_subpacket",
                    Severity::Failure,
                    node.fp,
                    std::string("signature contains unhandled critical subpacket type") +
                      plural + " " + join_types(node.critical_subpacket_types),
                    "Remove the unknown critical subpacket or re-create the signature "
                    "without it.");
    }
}

static void
evaluate_node(rnp_ffi_t          ffi,
              rnp_key_handle_t   handle,
              NodeStats &        node,
              const std::string &primary_fp,
              const std::string &primary_keyid,
              uint32_t           primary_expiration,
              uint64_t           now,
              KeyReport &        report)
{
    check_profile_algorithm(ffi, node, now, report);
    check_key_strength(ffi, node, now, report);
    check_key_curve(ffi, node, now, report);
    check_expiration(node, !node.is_primary, primary_expiration, report);
    check_key_state(handle, node, now, report);
    check_key_flags(node, report);
    scan_key_signatures(ffi, handle, node, primary_fp, primary_keyid);
    if (node.is_primary) {
        scan_uid_signatures(ffi, handle, node, primary_fp, primary_keyid);
    }
    emit_signature_findings(node, report);
}

static void
collect_userids(rnp_key_handle_t primary, std::vector<std::string> &userids)
{
    size_t count = 0;
    if (rnp_key_get_uid_count(primary, &count)) {
        return;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_uid_handle_t uid = NULL;
        if (rnp_key_get_uid_handle_at(primary, idx, &uid)) {
            continue;
        }
        uint32_t type = 0;
        if (!rnp_uid_get_type(uid, &type) && (type == RNP_USER_ID)) {
            void * data = NULL;
            size_t size = 0;
            if (!rnp_uid_get_data(uid, &data, &size) && data) {
                userids.push_back(std::string(static_cast<const char *>(data), size));
                rnp_buffer_destroy(data);
            }
        }
        rnp_uid_handle_destroy(uid);
    }
}

} // namespace

bool
audit_key(rnp_ffi_t ffi, rnp_key_handle_t primary, uint64_t now, KeyReport &report)
{
    report = KeyReport();
    if (!ffi || !primary) {
        return false;
    }
    NodeStats primary_node;
    if (!fill_node(primary, true, primary_node)) {
        return false;
    }
    report.fingerprint = primary_node.fp;
    report.keyid = primary_node.keyid;
    report.version = primary_node.version;
    report.algorithm = primary_node.alg;
    report.has_bits = primary_node.has_bits;
    report.bits = primary_node.bits;
    report.has_curve = primary_node.has_curve;
    report.curve = primary_node.curve;
    report.creation = primary_node.creation;
    report.expiration = primary_node.expiration;
    report.key_flags = primary_node.key_flags;
    collect_userids(primary, report.userids);

    evaluate_node(ffi,
                  primary,
                  primary_node,
                  primary_node.fp,
                  primary_node.keyid,
                  primary_node.expiration,
                  now,
                  report);

    bool   has_pqc = primary_node.has_pqc;
    size_t subkey_count = 0;
    if (!rnp_key_get_subkey_count(primary, &subkey_count)) {
        for (size_t idx = 0; idx < subkey_count; idx++) {
            rnp_key_handle_t sub = NULL;
            if (rnp_key_get_subkey_at(primary, idx, &sub) || !sub) {
                continue;
            }
            NodeStats sub_node;
            if (fill_node(sub, false, sub_node)) {
                has_pqc = has_pqc || sub_node.has_pqc;
                evaluate_node(ffi,
                              sub,
                              sub_node,
                              primary_node.fp,
                              primary_node.keyid,
                              primary_node.expiration,
                              now,
                              report);
            }
            rnp_key_handle_destroy(sub);
        }
    }

    if ((primary_node.version > 0) && (primary_node.version < 6) && !has_pqc) {
        add_finding(report,
                    "no_post_quantum_path",
                    Severity::Warning,
                    primary_node.fp,
                    "version " + std::to_string(primary_node.version) +
                      " key has no post-quantum algorithm or subkey",
                    "Add a post-quantum subkey such as ML-KEM-768+X25519, or migrate to a "
                    "version 6 certificate with ML-DSA-65+Ed25519 or ML-KEM-768+X25519.");
    }
    return true;
}

std::string
render_text(const Report &report)
{
    std::string out;
    for (const auto &key : report.keys) {
        /* User IDs and notation names come from the audited key material and
         * are untrusted: never pass them to the terminal raw. */
        std::string label = key.userids.empty() ? key.keyid : key.userids[0];
        label = rnp::escape_terminal_text(label);
        out += "Key " + key.fingerprint + " (" + label +
               "): " + severity_name(key.severity()) + "\n";
        for (const auto &finding : key.findings) {
            out += "  " + std::string(severity_name(finding.severity)) + ": " + finding.check +
                   ": " + rnp::escape_terminal_text(finding.message) + "\n";
            out += "    remediation: " + finding.remediation + "\n";
        }
    }
    size_t findings = report.warnings() + report.failures();
    out += "Audited " + std::to_string(report.keys.size()) +
           " key(s): " + std::to_string(findings) + " finding(s) (" +
           std::to_string(report.failures()) + " failure(s), " +
           std::to_string(report.warnings()) + " warning(s)).\n";
    return out;
}

std::string
render_json(const Report &report)
{
    nlohmann::ordered_json root;
    root["schema_version"] = 1;
    root["keys"] = nlohmann::ordered_json::array();
    for (const auto &key : report.keys) {
        nlohmann::ordered_json jkey;
        jkey["fingerprint"] = key.fingerprint;
        jkey["keyid"] = key.keyid;
        jkey["userids"] = key.userids;
        jkey["version"] = key.version;
        jkey["algorithm"] = key.algorithm;
        if (key.has_bits) {
            jkey["bits"] = key.bits;
        }
        if (key.has_curve) {
            jkey["curve"] = key.curve;
        }
        jkey["creation"] = key.creation;
        jkey["expiration"] = key.expiration;
        jkey["key_flags"] = key.key_flags;
        jkey["severity"] = severity_name(key.severity());
        jkey["findings"] = nlohmann::ordered_json::array();
        for (const auto &finding : key.findings) {
            nlohmann::ordered_json jfinding;
            jfinding["check"] = finding.check;
            jfinding["severity"] = severity_name(finding.severity);
            jfinding["fingerprint"] = finding.fingerprint;
            jfinding["message"] = finding.message;
            jfinding["remediation"] = finding.remediation;
            jkey["findings"].push_back(jfinding);
        }
        root["keys"].push_back(jkey);
    }
    nlohmann::ordered_json summary;
    summary["keys"] = report.keys.size();
    summary["findings"] = report.warnings() + report.failures();
    summary["warnings"] = report.warnings();
    summary["failures"] = report.failures();
    summary["severity"] = severity_name(report.severity());
    root["summary"] = summary;
    return root.dump(2, ' ', false, nlohmann::ordered_json::error_handler_t::replace) + "\n";
}

} // namespace audit
} // namespace rnp

/* -------------------------------------------------------------------------
 * CLI integration (rnpkeys --audit)
 * ------------------------------------------------------------------------- */

using rnp::audit::KeyReport;
using rnp::audit::Report;

static bool
handle_fingerprint(rnp_key_handle_t handle, std::string &fp)
{
    char *value = NULL;
    if (rnp_key_get_fprint(handle, &value) || !value) {
        if (value) {
            rnp_buffer_destroy(value);
        }
        return false;
    }
    fp = value;
    rnp_buffer_destroy(value);
    return true;
}

static void
add_primary_handle(std::vector<rnp_key_handle_t> &primaries,
                   std::set<std::string> &        seen,
                   rnp_key_handle_t               handle)
{
    std::string fp;
    if (!handle_fingerprint(handle, fp) || !seen.insert(fp).second) {
        rnp_key_handle_destroy(handle);
        return;
    }
    primaries.push_back(handle);
}

static void
add_primary_of(cli_rnp_t *                    rnp,
               std::vector<rnp_key_handle_t> &primaries,
               std::set<std::string> &        seen,
               rnp_key_handle_t               handle)
{
    bool is_sub = false;
    if (rnp_key_is_sub(handle, &is_sub) || !is_sub) {
        add_primary_handle(primaries, seen, handle);
        return;
    }
    char *primary_fp = NULL;
    if (!rnp_key_get_primary_fprint(handle, &primary_fp) && primary_fp) {
        rnp_key_handle_t primary = NULL;
        if (!rnp_locate_key(rnp->ffi, "fingerprint", primary_fp, &primary) && primary) {
            add_primary_handle(primaries, seen, primary);
        }
        rnp_buffer_destroy(primary_fp);
    }
    rnp_key_handle_destroy(handle);
}

static bool
collect_primaries(cli_rnp_t *                     rnp,
                  const std::vector<std::string> &filters,
                  std::vector<rnp_key_handle_t> & primaries)
{
    std::set<std::string> seen;
    if (filters.empty()) {
        std::vector<rnp_key_handle_t> matched;
        if (rnp->keys_matching(matched, "", 0)) {
            for (auto handle : matched) {
                add_primary_handle(primaries, seen, handle);
            }
        } else {
            clear_key_handles(matched);
        }
        return true;
    }
    for (const auto &filter : filters) {
        std::vector<rnp_key_handle_t> matched;
        bool                          found = rnp->keys_matching(matched, filter, 0);
        if (!found) {
            clear_key_handles(matched);
            found = rnp->keys_matching(matched, filter, CLI_SEARCH_SUBKEYS);
        }
        if (!found) {
            clear_key_handles(matched);
            clear_key_handles(primaries);
            ERR_MSG("Cannot find key matching \"%s\"", filter.c_str());
            return false;
        }
        for (auto handle : matched) {
            add_primary_of(rnp, primaries, seen, handle);
        }
        matched.clear();
    }
    return true;
}

int
rnpkeys_audit(cli_rnp_t *rnp, const std::vector<std::string> &filters, bool json, FILE *out)
{
    if (!rnp || !rnp->ffi || !out) {
        return 2;
    }
    std::vector<rnp_key_handle_t> primaries;
    if (!collect_primaries(rnp, filters, primaries)) {
        return 2;
    }

    Report   report;
    uint64_t now = rnp->cfg().time();
    for (auto handle : primaries) {
        KeyReport key_report;
        if (rnp::audit::audit_key(rnp->ffi, handle, now, key_report)) {
            report.keys.push_back(key_report);
        }
    }
    clear_key_handles(primaries);
    std::sort(
      report.keys.begin(), report.keys.end(), [](const KeyReport &a, const KeyReport &b) {
          return a.fingerprint < b.fingerprint;
      });

    std::string output =
      json ? rnp::audit::render_json(report) : rnp::audit::render_text(report);
    if (fwrite(output.data(), 1, output.size(), out) != output.size()) {
        return 2;
    }
    switch (report.severity()) {
    case rnp::audit::Severity::Failure:
        return 2;
    case rnp::audit::Severity::Warning:
        return 1;
    default:
        return 0;
    }
}
