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
 *  @brief Shared definition of the built-in security profiles.
 *
 *  This is the one place where the built-in profiles and their rule rows are
 *  defined: the default profile, the FIPS profile, the RFC 4880/9580/9980
 *  profiles, and the LibrePGP compatibility profile. Each rule row names an
 *  algorithm from the algorithm registry and carries its feature type, action,
 *  security level, effective time, override flag and build gates. The rows are
 *  compiled into a SecurityProfile by a single function (see sec_profile.hpp).
 *
 *  Profile metadata (names, aliases, and generation defaults used by rnpsop)
 *  is exposed here as header-only data so both the library and rnpsop read the
 *  same definition without exporting new symbols.
 */

#ifndef RNP_SEC_PROFILE_DEFS_H_
#define RNP_SEC_PROFILE_DEFS_H_

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <rnp/rnp.h>
#include "crypto/alg_registry.h"
namespace rnp {

enum class FeatureType : uint8_t {
    Hash = 0,
    Cipher,
    PublicKey,
    S2k,
    Integrity,
    Aead,
    Any,
};
enum class SecurityLevel { Disabled, Insecure, Default };
enum class SecurityAction {
    Any,
    VerifyKey,
    VerifyData,
    SignKey,
    SignData,
    Encrypt,
    Decrypt,
    GenerateKey
};

/** Verdict of a security rule or evaluation.
 *
 *  - Allow: the subject is acceptable; nothing is recorded.
 *  - Warn: the subject is accepted and recorded as a finding ("valid but
 *    weak"). Creation actions refuse warn unless an override allows it.
 *  - Deny: the subject is refused.
 *
 *  The NIST SP 800-131A dispositions map onto the verdicts as acceptable ->
 *  allow, deprecated / legacy use -> warn (legacy use is processing only),
 *  disallowed -> deny. */
enum class SecurityVerdict : uint8_t { Allow = 0, Warn = 1, Deny = 2 };

/** Purpose of a subject inside an operation. Hash strength depends on the
 *  use: data signatures need collision resistance, key/self signatures and
 *  revocations need second-preimage resistance, v6/post-quantum signatures
 *  need preimage resistance and a digest of at least 256 bits, and KDF, S2K
 *  and RBG uses need preimage resistance. */
enum class SecurityUsage : uint8_t {
    Any = 0,
    SignatureData,      /* data signature hash: collision resistance */
    SignatureKey,       /* key/self signature or revocation: second preimage */
    SignatureV6,        /* v6/PQ signature: preimage, >= 256-bit digest */
    Fingerprint,        /* fingerprint hash */
    EcdhKdf,            /* ECDH KDF hash */
    S2kKdf,             /* S2K KDF hash */
    Hmac,               /* MAC / HMAC / KMAC (preimage) */
    RandomBitGeneration /* RBG / DRBG (preimage) */
};

/** Key usage of a public key, for key-usage-scoped rules. */
enum class KeyUsage : uint8_t { Any = 0, Sign, Certify, Encrypt, Authenticate, Audit };

/** Integrity protection of an encrypted message. */
enum class IntegrityMode : uint8_t { Any = 0, None, Mdc, Aead };

/** Post-quantum classification of a public-key subject. */
enum class PqcClass : uint8_t { Any = 0, Classical, PostQuantum };

/** Which time rule windows (`from`/`until`) are evaluated against.
 *
 *  By default rules are evaluated at the current operation time: the claimed
 *  signature creation time is attacker-controlled and must not select the
 *  rule. Historical exceptions are expressed through the `created_before` /
 *  `created_after` subject-attribute predicates. Setting TrustedCreationTime
 *  vouches for the signature creation time and evaluates the rule windows at
 *  that time instead. */
enum class SecurityEvaluationTime : uint8_t { OperationTime = 0, TrustedCreationTime = 1 };

/** Provenance of a security rule: where the rule came from. */
enum class RuleOrigin : uint8_t {
    Builtin = 0,     /* compiled-in default profile rows */
    Fips = 1,        /* compiled-in FIPS profile rows */
    Environment = 2, /* process environment: env vars and CLI compatibility flags */
    AdminSet = 3,    /* rules added at runtime through the FFI */
    PolicyFile = 4,  /* rules loaded from a declarative policy file */
    System = 5,      /* system-wide policy file and the per-user policy file */
};

inline const char *
rule_origin_name(RuleOrigin origin) noexcept
{
    switch (origin) {
    case RuleOrigin::Builtin:
        return "built-in";
    case RuleOrigin::Fips:
        return "fips";
    case RuleOrigin::Environment:
        return "environment";
    case RuleOrigin::AdminSet:
        return "admin-set";
    case RuleOrigin::PolicyFile:
        return "policy-file";
    case RuleOrigin::System:
        return "system";
    }
    return "unknown";
}

inline bool
parse_rule_origin(const char *name, RuleOrigin &origin) noexcept
{
    if (!name) {
        return false;
    }
    if (strcmp(name, "built-in") == 0) {
        origin = RuleOrigin::Builtin;
    } else if (strcmp(name, "fips") == 0) {
        origin = RuleOrigin::Fips;
    } else if (strcmp(name, "environment") == 0) {
        origin = RuleOrigin::Environment;
    } else if (strcmp(name, "admin-set") == 0) {
        origin = RuleOrigin::AdminSet;
    } else if (strcmp(name, "policy-file") == 0) {
        origin = RuleOrigin::PolicyFile;
    } else if (strcmp(name, "system") == 0) {
        origin = RuleOrigin::System;
    } else {
        return false;
    }
    return true;
}

inline const char *
feature_type_name(FeatureType type) noexcept
{
    switch (type) {
    case FeatureType::Hash:
        return "hash";
    case FeatureType::Cipher:
        return "cipher";
    case FeatureType::PublicKey:
        return "public-key";
    case FeatureType::S2k:
        return "s2k";
    case FeatureType::Integrity:
        return "integrity";
    case FeatureType::Aead:
        return "aead";
    case FeatureType::Any:
        return "any";
    }
    return "unknown";
}

inline bool
parse_feature_type(const char *name, FeatureType &type) noexcept
{
    if (!name) {
        return false;
    }
    if ((strcmp(name, "hash") == 0) || (strcmp(name, "hash-algorithm") == 0)) {
        type = FeatureType::Hash;
    } else if ((strcmp(name, "cipher") == 0) || (strcmp(name, "symmetric") == 0) ||
               (strcmp(name, "symmetric-algorithm") == 0)) {
        type = FeatureType::Cipher;
    } else if ((strcmp(name, "public-key") == 0) || (strcmp(name, "pk") == 0) ||
               (strcmp(name, "public-key-algorithm") == 0)) {
        type = FeatureType::PublicKey;
    } else if ((strcmp(name, "s2k") == 0) || (strcmp(name, "s2k-kdf") == 0)) {
        type = FeatureType::S2k;
    } else if ((strcmp(name, "integrity") == 0) ||
               (strcmp(name, "integrity-protection") == 0)) {
        type = FeatureType::Integrity;
    } else if ((strcmp(name, "aead") == 0) || (strcmp(name, "aead-mode") == 0)) {
        type = FeatureType::Aead;
    } else if (strcmp(name, "any") == 0) {
        type = FeatureType::Any;
    } else {
        return false;
    }
    return true;
}

inline const char *
security_action_name(SecurityAction action) noexcept
{
    switch (action) {
    case SecurityAction::Any:
        return "any";
    case SecurityAction::VerifyKey:
        return "verify-key";
    case SecurityAction::VerifyData:
        return "verify-data";
    case SecurityAction::SignKey:
        return "sign-key";
    case SecurityAction::SignData:
        return "sign-data";
    case SecurityAction::Encrypt:
        return "encrypt";
    case SecurityAction::Decrypt:
        return "decrypt";
    case SecurityAction::GenerateKey:
        return "generate-key";
    }
    return "any";
}

inline bool
parse_security_action(const char *name, SecurityAction &action) noexcept
{
    if (!name) {
        return false;
    }
    if (strcmp(name, "any") == 0) {
        action = SecurityAction::Any;
    } else if (strcmp(name, "verify-key") == 0) {
        action = SecurityAction::VerifyKey;
    } else if ((strcmp(name, "verify-data") == 0) || (strcmp(name, "verify") == 0)) {
        action = SecurityAction::VerifyData;
    } else if (strcmp(name, "sign-key") == 0) {
        action = SecurityAction::SignKey;
    } else if ((strcmp(name, "sign-data") == 0) || (strcmp(name, "sign") == 0)) {
        action = SecurityAction::SignData;
    } else if (strcmp(name, "encrypt") == 0) {
        action = SecurityAction::Encrypt;
    } else if (strcmp(name, "decrypt") == 0) {
        action = SecurityAction::Decrypt;
    } else if ((strcmp(name, "generate-key") == 0) || (strcmp(name, "generate_key") == 0) ||
               (strcmp(name, "generate") == 0) || (strcmp(name, "key-generation") == 0) ||
               (strcmp(name, "keygen") == 0)) {
        action = SecurityAction::GenerateKey;
    } else {
        return false;
    }
    return true;
}

inline const char *
security_level_name(SecurityLevel level) noexcept
{
    switch (level) {
    case SecurityLevel::Disabled:
        return "prohibited";
    case SecurityLevel::Insecure:
        return "insecure";
    case SecurityLevel::Default:
        return "default";
    }
    return "default";
}

inline bool
parse_security_level(const char *name, SecurityLevel &level) noexcept
{
    if (!name) {
        return false;
    }
    if ((strcmp(name, "prohibited") == 0) || (strcmp(name, "disabled") == 0)) {
        level = SecurityLevel::Disabled;
    } else if (strcmp(name, "insecure") == 0) {
        level = SecurityLevel::Insecure;
    } else if (strcmp(name, "default") == 0) {
        level = SecurityLevel::Default;
    } else {
        return false;
    }
    return true;
}

inline const char *
security_verdict_name(SecurityVerdict verdict) noexcept
{
    switch (verdict) {
    case SecurityVerdict::Allow:
        return "allow";
    case SecurityVerdict::Warn:
        return "warn";
    case SecurityVerdict::Deny:
        return "deny";
    }
    return "deny";
}

inline bool
parse_security_verdict(const char *name, SecurityVerdict &verdict) noexcept
{
    if (!name) {
        return false;
    }
    if ((strcmp(name, "allow") == 0) || (strcmp(name, "allowed") == 0) ||
        (strcmp(name, "acceptable") == 0) || (strcmp(name, "default") == 0)) {
        verdict = SecurityVerdict::Allow;
    } else if ((strcmp(name, "warn") == 0) || (strcmp(name, "warning") == 0) ||
               (strcmp(name, "deprecated") == 0) || (strcmp(name, "insecure") == 0)) {
        verdict = SecurityVerdict::Warn;
    } else if ((strcmp(name, "deny") == 0) || (strcmp(name, "denied") == 0) ||
               (strcmp(name, "disallowed") == 0) || (strcmp(name, "prohibited") == 0)) {
        verdict = SecurityVerdict::Deny;
    } else {
        return false;
    }
    return true;
}

/** Verdict ordering used by rule precedence: deny > warn > allow. */
inline int
security_verdict_rank(SecurityVerdict verdict) noexcept
{
    switch (verdict) {
    case SecurityVerdict::Allow:
        return 0;
    case SecurityVerdict::Warn:
        return 1;
    case SecurityVerdict::Deny:
        return 2;
    }
    return 0;
}

/** Verdict implied by a legacy security level. */
inline SecurityVerdict
verdict_from_level(SecurityLevel level) noexcept
{
    return level == SecurityLevel::Default ? SecurityVerdict::Allow : SecurityVerdict::Deny;
}

/** Legacy security level implied by a verdict (warn is accepted). */
inline SecurityLevel
level_from_verdict(SecurityVerdict verdict, SecurityLevel rule_level) noexcept
{
    if (verdict == SecurityVerdict::Allow || verdict == SecurityVerdict::Warn) {
        return SecurityLevel::Default;
    }
    return rule_level == SecurityLevel::Disabled ? SecurityLevel::Disabled :
                                                   SecurityLevel::Insecure;
}

inline const char *
security_usage_name(SecurityUsage usage) noexcept
{
    switch (usage) {
    case SecurityUsage::Any:
        return "any";
    case SecurityUsage::SignatureData:
        return "signature-data";
    case SecurityUsage::SignatureKey:
        return "signature-key";
    case SecurityUsage::SignatureV6:
        return "signature-v6";
    case SecurityUsage::Fingerprint:
        return "fingerprint";
    case SecurityUsage::EcdhKdf:
        return "ecdh-kdf";
    case SecurityUsage::S2kKdf:
        return "s2k-kdf";
    case SecurityUsage::Hmac:
        return "hmac";
    case SecurityUsage::RandomBitGeneration:
        return "random-bit-generation";
    }
    return "any";
}

inline bool
parse_security_usage(const char *name, SecurityUsage &usage) noexcept
{
    if (!name) {
        return false;
    }
    if (strcmp(name, "any") == 0) {
        usage = SecurityUsage::Any;
    } else if ((strcmp(name, "signature-data") == 0) ||
               (strcmp(name, "data-signature") == 0) || (strcmp(name, "data") == 0)) {
        usage = SecurityUsage::SignatureData;
    } else if ((strcmp(name, "signature-key") == 0) || (strcmp(name, "key-signature") == 0) ||
               (strcmp(name, "key") == 0) || (strcmp(name, "second-preimage") == 0)) {
        usage = SecurityUsage::SignatureKey;
    } else if ((strcmp(name, "signature-v6") == 0) || (strcmp(name, "v6") == 0) ||
               (strcmp(name, "pq") == 0) || (strcmp(name, "signature-pq") == 0)) {
        usage = SecurityUsage::SignatureV6;
    } else if (strcmp(name, "fingerprint") == 0) {
        usage = SecurityUsage::Fingerprint;
    } else if ((strcmp(name, "ecdh-kdf") == 0) || (strcmp(name, "kdf") == 0) ||
               (strcmp(name, "kdf-hash") == 0)) {
        usage = SecurityUsage::EcdhKdf;
    } else if ((strcmp(name, "s2k-kdf") == 0) || (strcmp(name, "s2k") == 0) ||
               (strcmp(name, "s2k-hash") == 0)) {
        usage = SecurityUsage::S2kKdf;
    } else if (strcmp(name, "hmac") == 0) {
        usage = SecurityUsage::Hmac;
    } else if ((strcmp(name, "random-bit-generation") == 0) || (strcmp(name, "rbg") == 0) ||
               (strcmp(name, "random") == 0)) {
        usage = SecurityUsage::RandomBitGeneration;
    } else {
        return false;
    }
    return true;
}

inline const char *
key_usage_name(KeyUsage usage) noexcept
{
    switch (usage) {
    case KeyUsage::Any:
        return "any";
    case KeyUsage::Sign:
        return "sign";
    case KeyUsage::Certify:
        return "certify";
    case KeyUsage::Encrypt:
        return "encrypt";
    case KeyUsage::Authenticate:
        return "authenticate";
    case KeyUsage::Audit:
        return "audit";
    }
    return "any";
}

inline bool
parse_key_usage(const char *name, KeyUsage &usage) noexcept
{
    if (!name) {
        return false;
    }
    if (strcmp(name, "any") == 0) {
        usage = KeyUsage::Any;
    } else if (strcmp(name, "sign") == 0) {
        usage = KeyUsage::Sign;
    } else if ((strcmp(name, "certify") == 0) || (strcmp(name, "certification") == 0)) {
        usage = KeyUsage::Certify;
    } else if ((strcmp(name, "encrypt") == 0) || (strcmp(name, "encryption") == 0)) {
        usage = KeyUsage::Encrypt;
    } else if ((strcmp(name, "authenticate") == 0) || (strcmp(name, "auth") == 0)) {
        usage = KeyUsage::Authenticate;
    } else if (strcmp(name, "audit") == 0) {
        usage = KeyUsage::Audit;
    } else {
        return false;
    }
    return true;
}

inline const char *
integrity_mode_name(IntegrityMode mode) noexcept
{
    switch (mode) {
    case IntegrityMode::Any:
        return "any";
    case IntegrityMode::None:
        return "none";
    case IntegrityMode::Mdc:
        return "mdc";
    case IntegrityMode::Aead:
        return "aead";
    }
    return "any";
}

inline bool
parse_integrity_mode(const char *name, IntegrityMode &mode) noexcept
{
    if (!name) {
        return false;
    }
    if (strcmp(name, "any") == 0) {
        mode = IntegrityMode::Any;
    } else if (strcmp(name, "none") == 0) {
        mode = IntegrityMode::None;
    } else if (strcmp(name, "mdc") == 0) {
        mode = IntegrityMode::Mdc;
    } else if (strcmp(name, "aead") == 0) {
        mode = IntegrityMode::Aead;
    } else {
        return false;
    }
    return true;
}

inline const char *
pqc_class_name(PqcClass pqc) noexcept
{
    switch (pqc) {
    case PqcClass::Any:
        return "any";
    case PqcClass::Classical:
        return "classical";
    case PqcClass::PostQuantum:
        return "post-quantum";
    }
    return "any";
}

inline bool
parse_pqc_class(const char *name, PqcClass &pqc) noexcept
{
    if (!name) {
        return false;
    }
    if (strcmp(name, "any") == 0) {
        pqc = PqcClass::Any;
    } else if ((strcmp(name, "classical") == 0) || (strcmp(name, "quantum-vulnerable") == 0)) {
        pqc = PqcClass::Classical;
    } else if ((strcmp(name, "post-quantum") == 0) || (strcmp(name, "pqc") == 0) ||
               (strcmp(name, "quantum-resistant") == 0)) {
        pqc = PqcClass::PostQuantum;
    } else {
        return false;
    }
    return true;
}

inline const char *
security_eval_time_name(SecurityEvaluationTime mode) noexcept
{
    switch (mode) {
    case SecurityEvaluationTime::OperationTime:
        return "operation";
    case SecurityEvaluationTime::TrustedCreationTime:
        return "creation";
    }
    return "operation";
}

inline bool
parse_security_eval_time(const char *name, SecurityEvaluationTime &mode) noexcept
{
    if (!name) {
        return false;
    }
    if ((strcmp(name, "operation") == 0) || (strcmp(name, "current") == 0) ||
        (strcmp(name, "operation-time") == 0)) {
        mode = SecurityEvaluationTime::OperationTime;
    } else if ((strcmp(name, "creation") == 0) || (strcmp(name, "trusted-creation") == 0) ||
               (strcmp(name, "signature-creation") == 0)) {
        mode = SecurityEvaluationTime::TrustedCreationTime;
    } else {
        return false;
    }
    return true;
}

/** Subject descriptor evaluated by the security policy engine.
 *
 *  A policy decision is a pure function of the subject descriptor, the
 *  operation action and the evaluation time. The descriptor is not just
 *  (kind, algorithm): it carries the attributes rules can match on: key or
 *  digest size, curve, key/packet version, derived security strength, PQC
 *  class/category, integrity mode, SEIPD version, S2K type and iteration
 *  count, the hash use/purpose, the key usage and the subject's creation
 *  time. */
struct SecuritySubject {
    FeatureType    type{FeatureType::Any};
    int            feature{-1}; /* registry id (or S2K/integrity/AEAD subtype); -1 = any */
    SecurityAction action{SecurityAction::Any};
    SecurityUsage  usage{SecurityUsage::Any};
    KeyUsage       key_usage{KeyUsage::Any};
    IntegrityMode  integrity{IntegrityMode::Any};
    int16_t        curve{0};         /* pgp_curve_t; 0 = unknown */
    uint8_t        key_version{0};   /* 4 or 6; 0 = unknown */
    uint8_t        pqc_category{0};  /* NIST category; 0 = classical */
    uint8_t        seipd_version{0}; /* 0 = unknown */
    uint8_t        s2k_type{0xFF};   /* pgp_s2k_specifier_t; 0xFF = unknown */
    uint32_t       bits{0};          /* key or digest size in bits */
    uint32_t       strength{0};      /* derived security strength in bits */
    uint64_t       s2k_iterations{0};
    uint64_t       created{0}; /* claimed creation time of a signature subject */
    bool           strength_set{false};
    bool           revocation{false};
    std::string    algorithm_name; /* optional canonical algorithm name */

    void
    set_algorithm(const char *name) noexcept
    {
        algorithm_name = name ? name : "";
    }
};

/** Numeric S2K specifier values (pgp_s2k_specifier_t). The PGP_S2KS_* enum
 *  guards Argon2 behind ENABLE_CRYPTO_REFRESH, so the policy rows and subject
 *  matching use these unconditionally. */
constexpr uint8_t S2K_TYPE_SIMPLE = 0;
constexpr uint8_t S2K_TYPE_SALTED = 1;
constexpr uint8_t S2K_TYPE_ITERATED = 3;
constexpr uint8_t S2K_TYPE_ARGON2 = 4;
constexpr uint8_t S2K_TYPE_EXPERIMENTAL = 101;

/** Curve ids used for compatibility with the legacy Ed448/X448 identifiers. */
constexpr int16_t SEC_CURVE_ED448 = 11;
constexpr int16_t SEC_CURVE_448 = 12;

/** Name of an S2K specifier value (pgp_s2k_specifier_t numeric value). */
inline const char *
s2k_type_name(int s2k_type) noexcept
{
    switch (s2k_type) {
    case S2K_TYPE_SIMPLE:
        return "simple";
    case S2K_TYPE_SALTED:
        return "salted";
    case S2K_TYPE_ITERATED:
        return "iterated";
    case S2K_TYPE_ARGON2:
        return "argon2";
    case S2K_TYPE_EXPERIMENTAL:
        return "experimental";
    }
    return "unknown";
}

inline bool
parse_s2k_type(const char *name, int &s2k_type) noexcept
{
    if (!name) {
        return false;
    }
    if (strcmp(name, "simple") == 0) {
        s2k_type = S2K_TYPE_SIMPLE;
    } else if (strcmp(name, "salted") == 0) {
        s2k_type = S2K_TYPE_SALTED;
    } else if ((strcmp(name, "iterated") == 0) || (strcmp(name, "iterated-salted") == 0)) {
        s2k_type = S2K_TYPE_ITERATED;
    } else if ((strcmp(name, "argon2") == 0) || (strcmp(name, "gnu") == 0)) {
        s2k_type = S2K_TYPE_ARGON2;
    } else if (strcmp(name, "experimental") == 0) {
        s2k_type = S2K_TYPE_EXPERIMENTAL;
    } else {
        return false;
    }
    return true;
}

/** Built-in profiles. None is a sentinel for "no base profile". */
enum class BuiltinProfile : uint8_t {
    None = 0,
    Default,
    Fips,
    Rfc4880,
    Rfc9580,
    Rfc9980,
    Compat2026,
    DeVs,
    Count,
};

/** Operations a named profile can be selected for. */
enum ProfileUsage : uint32_t {
    ProfileUsageNone = 0,
    ProfileUsageEncrypt = 1u << 0,
    ProfileUsageGenerateKey = 1u << 1,
    ProfileUsageUpdateKey = 1u << 2,
};

/** NIST transition cutoffs encoded from final documents only (from = the
 *  January 1 boundary after the stated year).
 *
 *  - SP 800-131A Rev. 2 (March 2019): 3TDEA encryption disallowed after 2023,
 *    PKCS#1 v1.5 key transport disallowed after 2023, non-approved key
 *    establishment disallowed after 2020.
 *  - SP 800-57 Part 1 Rev. 5 Table 4: 112-bit strength acceptable through
 *    2030, 128-bit minimum from 2031.
 *  - NIST IR 8547 final (October 2026): quantum-vulnerable public keys
 *    deprecated after 2030, disallowed after 2035.
 *
 *  SP 800-131A Rev. 3 is an Initial Public Draft and is intentionally not
 *  encoded. MD5 and RIPEMD-160 are not NIST-approved algorithms and carry no
 *  NIST deprecation date. */
constexpr uint64_t SEC_TIME_2021_01_01 = 1609459200ULL; /* after 2020 */
constexpr uint64_t SEC_TIME_2024_01_01 = 1704067200ULL; /* after 2023 */
constexpr uint64_t SEC_TIME_2030_01_01 = 1893456000ULL; /* end of 2029 */
constexpr uint64_t SEC_TIME_2031_01_01 = 1924992000ULL; /* after 2030 */
constexpr uint64_t SEC_TIME_2036_01_01 = 2082758400ULL; /* after 2035 */

/** One security rule row of a built-in profile. */
struct BuiltinProfileRule {
    BuiltinProfile profile;
    FeatureType    feature;
    const char *   algorithm; /* name from the algorithm registry; NULL = any algorithm of
                                 `feature` */
    SecurityAction action;
    SecurityLevel  level;
    uint64_t       from;
    bool           override;
    uint32_t       gates; /* required registry::Gate bits, 0 = always built */
    /* Optional attribute predicates and the explicit verdict. The constructor
     * defaults keep the original 8-field row shape: a Deny verdict for the
     * Insecure/Disabled rows. */
    SecurityVerdict verdict;
    uint64_t        created_before;
    uint64_t        created_after;
    uint32_t        min_strength;
    PqcClass        pqc_class;
    KeyUsage        key_usage;
    SecurityUsage   usage;
    IntegrityMode   integrity;
    int16_t         curve;
    uint32_t        min_bits;
    uint32_t        max_bits;
    uint8_t         s2k_type; /* S2K specifier predicate; 0xFF = any */

    constexpr BuiltinProfileRule(BuiltinProfile  profile_,
                                 FeatureType     feature_,
                                 const char *    algorithm_,
                                 SecurityAction  action_,
                                 SecurityLevel   level_,
                                 uint64_t        from_,
                                 bool            override_,
                                 uint32_t        gates_,
                                 SecurityVerdict verdict_ = SecurityVerdict::Deny,
                                 uint64_t        created_before_ = 0,
                                 uint64_t        created_after_ = 0,
                                 uint32_t        min_strength_ = 0,
                                 PqcClass        pqc_class_ = PqcClass::Any,
                                 KeyUsage        key_usage_ = KeyUsage::Any,
                                 SecurityUsage   usage_ = SecurityUsage::Any,
                                 IntegrityMode   integrity_ = IntegrityMode::Any,
                                 int16_t         curve_ = 0,
                                 uint32_t        min_bits_ = 0,
                                 uint32_t        max_bits_ = 0,
                                 uint8_t         s2k_type_ = 0xFF) noexcept
        : profile(profile_), feature(feature_), algorithm(algorithm_), action(action_),
          level(level_), from(from_), override(override_), gates(gates_), verdict(verdict_),
          created_before(created_before_), created_after(created_after_),
          min_strength(min_strength_), pqc_class(pqc_class_), key_usage(key_usage_),
          usage(usage_), integrity(integrity_), curve(curve_), min_bits(min_bits_),
          max_bits(max_bits_), s2k_type(s2k_type_)
    {
    }
};

/** Definition of one built-in profile. */
struct BuiltinProfileSpec {
    BuiltinProfile id;
    const char *   name;
    const char *   aliases[8];          /* null-terminated */
    const char *   generate_aliases[2]; /* null-terminated, generate-key only */
    BuiltinProfile base;                /* BuiltinProfile::None if standalone */
    uint32_t       usage;               /* ProfileUsage bits */
    /* rnpsop generate-key defaults, null when not a generation profile */
    const char *generate_primary;
    const char *generate_subkey;
    uint32_t    generate_primary_bits;
    uint32_t    generate_subkey_bits;
    bool        generate_v6;
    const char *generate_summary;
    const char *encrypt_summary;
    const char *update_summary;
    /* Optional profile-specific key generation details. */
    const char *generate_primary_curve;
    const char *generate_subkey_curve;
    const char *generate_extra_subkey;
    const char *generate_hash;
    const char *generate_pref_cipher;
    const char *generate_pref_aead;
    bool        generate_seipdv2;
    uint32_t    generate_expiration; /* maximum lifetime in seconds */
    uint64_t    generate_expire_by;  /* latest expiration timestamp, 0 = none */
};

/** All built-in profile rule rows, in evaluation-independent table order. */
inline const BuiltinProfileRule *
builtin_profile_rules(size_t *count = nullptr)
{
    static const BuiltinProfileRule RULES[] = {
      /* Default profile: time-based weak-algorithm rules. */
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::VerifyData,
       SecurityLevel::Insecure,
       1547856000,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       1547856000},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::VerifyKey,
       SecurityLevel::Insecure,
       1705629600,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       1705629600},
      /* Historical SHA-1 verification is accepted as legacy use (valid with a
       * warn finding) when the signature was created before the cutoff. */
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::VerifyData,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       1547856000,
       0},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::VerifyKey,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       1705629600,
       0},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_MD5,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       1325376000,
       false,
       0},
      /* Historical MD5 verification created before the cutoff is accepted as
       * legacy use (valid with a warn finding). */
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_MD5,
       SecurityAction::VerifyData,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       1325376000,
       0},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_MD5,
       SecurityAction::VerifyKey,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       1325376000,
       0},
      {BuiltinProfile::Default,
       FeatureType::Cipher,
       RNP_ALGNAME_CAST5,
       SecurityAction::Encrypt,
       SecurityLevel::Insecure,
       1727730000,
       false,
       0},
      {BuiltinProfile::Default,
       FeatureType::Cipher,
       RNP_ALGNAME_TRIPLEDES,
       SecurityAction::Encrypt,
       SecurityLevel::Insecure,
       1727730000,
       false,
       0},
      {BuiltinProfile::Default,
       FeatureType::Cipher,
       RNP_ALGNAME_IDEA,
       SecurityAction::Encrypt,
       SecurityLevel::Insecure,
       1727730000,
       false,
       0},
      {BuiltinProfile::Default,
       FeatureType::Cipher,
       RNP_ALGNAME_BLOWFISH,
       SecurityAction::Encrypt,
       SecurityLevel::Insecure,
       1727730000,
       false,
       0},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_RIPEMD160,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       1705629600,
       false,
       registry::GateCryptoRefresh},
      /* Historical RIPEMD-160 verification created before the cutoff is
       * accepted as legacy use (valid with a warn finding). */
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_RIPEMD160,
       SecurityAction::VerifyData,
       SecurityLevel::Insecure,
       0,
       false,
       registry::GateCryptoRefresh,
       SecurityVerdict::Warn,
       1705629600,
       0},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_RIPEMD160,
       SecurityAction::VerifyKey,
       SecurityLevel::Insecure,
       0,
       false,
       registry::GateCryptoRefresh,
       SecurityVerdict::Warn,
       1705629600,
       0},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::SignData,
       SecurityLevel::Insecure,
       1547856000,
       false,
       0},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::SignKey,
       SecurityLevel::Insecure,
       1705629600,
       false,
       0},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       RNP_ALGNAME_RSA,
       SecurityAction::Encrypt,
       SecurityLevel::Insecure,
       0,
       false,
       0},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       RNP_ALGNAME_ELGAMAL,
       SecurityAction::Encrypt,
       SecurityLevel::Insecure,
       0,
       false,
       0},
      /* v6/PQ signatures require preimage resistance and a digest of at least
       * 256 bits (RFC 9980 section 9.4). */
      {BuiltinProfile::Default,
       FeatureType::Hash,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       256,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::SignatureV6},
      /* Symmetrically Encrypted Data (no integrity protection) is refused for
       * decryption unless an override (for example --allow-unprotected) says
       * otherwise. */
      {BuiltinProfile::Default,
       FeatureType::Integrity,
       NULL,
       SecurityAction::Decrypt,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::None},
      /* S2K KDF hashes that are deprecated for new data remain decryptable as
       * legacy use, carrying a warn finding. */
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_MD5,
       SecurityAction::Decrypt,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::S2kKdf},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::Decrypt,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::S2kKdf},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_RIPEMD160,
       SecurityAction::Decrypt,
       SecurityLevel::Insecure,
       0,
       false,
       registry::GateCryptoRefresh,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::S2kKdf},
      /* FIPS profile: non-approved algorithms are disabled at all times. */
      {BuiltinProfile::Fips,
       FeatureType::Cipher,
       RNP_ALGNAME_TWOFISH,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::Cipher,
       RNP_ALGNAME_CAST5,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::Cipher,
       RNP_ALGNAME_IDEA,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::Cipher,
       RNP_ALGNAME_BLOWFISH,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::Cipher,
       RNP_ALGNAME_SM4,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::Cipher,
       RNP_ALGNAME_TRIPLEDES,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::Hash,
       RNP_ALGNAME_MD5,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::Hash,
       RNP_ALGNAME_RIPEMD160,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::Hash,
       RNP_ALGNAME_SM3,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::PublicKey,
       RNP_ALGNAME_EDDSA,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::PublicKey,
       RNP_ALGNAME_SM2,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::PublicKey,
       RNP_ALGNAME_ELGAMAL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::Fips,
       FeatureType::PublicKey,
       RNP_ALGNAME_PERSISTENT_SYMMETRIC,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      /* FIPS profile: only the iterated-and-salted S2K with an approved hash
       * is approved. Argon2 is not FIPS-approved; simple and salted S2K have
       * no iteration work factor (and simple has no salt), and the
       * experimental S2K is not a standardized KDF. They are disabled at all
       * times for both key protection and decryption, and can only be
       * re-enabled by an explicit override rule. */
      {BuiltinProfile::Fips,
       FeatureType::S2k,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       0,
       0,
       S2K_TYPE_SIMPLE},
      {BuiltinProfile::Fips,
       FeatureType::S2k,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       0,
       0,
       S2K_TYPE_SALTED},
      {BuiltinProfile::Fips,
       FeatureType::S2k,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       0,
       0,
       S2K_TYPE_ARGON2},
      {BuiltinProfile::Fips,
       FeatureType::S2k,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       0,
       0,
       S2K_TYPE_EXPERIMENTAL},
      /* SP 800-131A Rev. 2: keys below 112 bits of security are disallowed for
       * key generation. */
      {BuiltinProfile::Fips,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::GenerateKey,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       112},
      /* SP 800-57 Part 1 Rev. 5 Table 4: 112-bit strength through 2030,
       * 128-bit minimum from 2031 (applying protection disallowed; processing
       * is legacy use and carries a warn finding). */
      {BuiltinProfile::Fips,
       FeatureType::Hash,
       NULL,
       SecurityAction::SignData,
       SecurityLevel::Insecure,
       SEC_TIME_2031_01_01,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       128},
      {BuiltinProfile::Fips,
       FeatureType::Hash,
       NULL,
       SecurityAction::SignKey,
       SecurityLevel::Insecure,
       SEC_TIME_2031_01_01,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       128},
      {BuiltinProfile::Fips,
       FeatureType::Cipher,
       NULL,
       SecurityAction::Encrypt,
       SecurityLevel::Insecure,
       SEC_TIME_2031_01_01,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       128},
      {BuiltinProfile::Fips,
       FeatureType::Hash,
       NULL,
       SecurityAction::VerifyData,
       SecurityLevel::Insecure,
       SEC_TIME_2031_01_01,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       128},
      {BuiltinProfile::Fips,
       FeatureType::Hash,
       NULL,
       SecurityAction::VerifyKey,
       SecurityLevel::Insecure,
       SEC_TIME_2031_01_01,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       128},
      {BuiltinProfile::Fips,
       FeatureType::Cipher,
       NULL,
       SecurityAction::Decrypt,
       SecurityLevel::Insecure,
       SEC_TIME_2031_01_01,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       128},
      /* NIST IR 8547 final: quantum-vulnerable public keys are deprecated
       * after 2030 (warn) and disallowed after 2035 (deny). */
      {BuiltinProfile::Fips,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       SEC_TIME_2031_01_01,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Classical},
      {BuiltinProfile::Fips,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       SEC_TIME_2036_01_01,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Classical},
      /* Key-usage strength thresholds shared with `rnpkeys --audit`. They are
       * scoped by key usage so ordinary operation subjects (key_usage=Any)
       * are not affected. */
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Sign,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       2048},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Sign,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       3072},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Certify,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       2048},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Certify,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       3072},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Encrypt,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       2048},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Encrypt,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       3072},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Authenticate,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       2048},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Authenticate,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       3072},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Audit,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       2048},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Audit,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       3072},
      /* Curves outside the recommended set are reported by the audit. */
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Audit,
       SecurityUsage::Any,
       IntegrityMode::Any,
       PGP_CURVE_BP256},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Audit,
       SecurityUsage::Any,
       IntegrityMode::Any,
       PGP_CURVE_P256K1},
      {BuiltinProfile::Default,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       0,
       false,
       0,
       SecurityVerdict::Warn,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Audit,
       SecurityUsage::Any,
       IntegrityMode::Any,
       PGP_CURVE_SM2_P_256},
      /* de-vs profile (BSI TR-03116-4 section 5, edition 2025-07-03, with
       * RSA >= 3072 from BSI TR-02102-1):
       * SHA-2 >= 256, AES-128/192/256 with CFB+MDC,
       * ECDSA/ECDH on NIST P-256/384/521 and brainpoolP256/384/512r1,
       * RSA >= 3072, iterated-and-salted S2K. The rows below deny the other
       * hashes, ciphers, public-key algorithms and curves, all RFC 9580
       * AEAD modes (TR-03116-4 requires CFB+MDC) and non-iterated S2K; the
       * default profile rules are inherited as the base. */
      {BuiltinProfile::DeVs,
       FeatureType::Hash,
       RNP_ALGNAME_MD5,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Hash,
       RNP_ALGNAME_SHA224,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Hash,
       RNP_ALGNAME_RIPEMD160,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Hash,
       RNP_ALGNAME_SHA3_256,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Hash,
       RNP_ALGNAME_SHA3_512,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Hash,
       RNP_ALGNAME_SM3,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Cipher,
       RNP_ALGNAME_TWOFISH,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Cipher,
       RNP_ALGNAME_CAST5,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Cipher,
       RNP_ALGNAME_IDEA,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Cipher,
       RNP_ALGNAME_BLOWFISH,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Cipher,
       RNP_ALGNAME_TRIPLEDES,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Cipher,
       RNP_ALGNAME_CAMELLIA_128,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Cipher,
       RNP_ALGNAME_CAMELLIA_192,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Cipher,
       RNP_ALGNAME_CAMELLIA_256,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Cipher,
       RNP_ALGNAME_SM4,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_DSA,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_ELGAMAL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_EDDSA,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_SM2,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_KYBER768_X25519,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_KYBER1024_X448,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_KYBER768_P384,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_KYBER1024_P521,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_KYBER768_BP384,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_KYBER1024_BP512,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_DILITHIUM3_ED25519,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_DILITHIUM5_ED448,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_DILITHIUM3_P384,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_DILITHIUM5_P521,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_DILITHIUM3_BP384,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_DILITHIUM5_BP512,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_SPHINCSPLUS_SHAKE_128f,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_SPHINCSPLUS_SHAKE_128s,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_SPHINCSPLUS_SHAKE_256s,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_PERSISTENT_SYMMETRIC,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Aead,
       "EAX",
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Aead,
       "GCM",
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::Aead,
       "OCB",
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0},
      {BuiltinProfile::DeVs,
       FeatureType::S2k,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       0,
       0,
       S2K_TYPE_SIMPLE},
      {BuiltinProfile::DeVs,
       FeatureType::S2k,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       0,
       0,
       S2K_TYPE_SALTED},
      {BuiltinProfile::DeVs,
       FeatureType::S2k,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       0,
       0,
       S2K_TYPE_ARGON2},
      {BuiltinProfile::DeVs,
       FeatureType::S2k,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       0,
       0,
       S2K_TYPE_EXPERIMENTAL},
      {BuiltinProfile::DeVs,
       FeatureType::Integrity,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::None},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       RNP_ALGNAME_RSA,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       0,
       3072},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       PGP_CURVE_P256K1},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       PGP_CURVE_SM2_P_256},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       PGP_CURVE_ED25519},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       PGP_CURVE_25519},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       SEC_CURVE_ED448},
      {BuiltinProfile::DeVs,
       FeatureType::PublicKey,
       NULL,
       SecurityAction::Any,
       SecurityLevel::Disabled,
       0,
       false,
       0,
       SecurityVerdict::Deny,
       0,
       0,
       0,
       PqcClass::Any,
       KeyUsage::Any,
       SecurityUsage::Any,
       IntegrityMode::Any,
       SEC_CURVE_448},
    };
    if (count) {
        *count = sizeof(RULES) / sizeof(RULES[0]);
    }
    return RULES;
}

/** Latest key expiration allowed by a generation profile at time `now`.
 *
 *  A profile may specify both a maximum lifetime and an absolute cap; the
 *  earlier of the two applies. Returns 0 when the profile sets no expiration.
 */
inline uint32_t
builtin_profile_generate_expiration(const BuiltinProfileSpec &spec, uint64_t now)
{
    if (!spec.generate_expiration && !spec.generate_expire_by) {
        return 0;
    }
    uint64_t expiration = spec.generate_expiration;
    if (spec.generate_expire_by) {
        uint64_t cap = (now < spec.generate_expire_by) ? (spec.generate_expire_by - now) : 0;
        if (!expiration || (cap && (cap < expiration))) {
            expiration = cap;
        }
    }
    return static_cast<uint32_t>(expiration);
}

/** All built-in profile definitions. */
inline const BuiltinProfileSpec *
builtin_profiles(size_t *count = nullptr)
{
    static const BuiltinProfileSpec PROFILES[] = {
      {BuiltinProfile::Default,
       "default",
       {NULL},
       {NULL},
       BuiltinProfile::None,
       ProfileUsageEncrypt | ProfileUsageUpdateKey,
       NULL,
       NULL,
       0,
       0,
       false,
       NULL,
       "SEIPDv2 when all recipient certificates support it, otherwise SEIPDv1; "
       "passwords use iterated-and-salted S2K with maximum iterations",
       "refresh expiration dates and upgrade weak self-signature hashes",
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       false,
       0,
       0},
      {BuiltinProfile::Fips,
       "fips",
       {NULL},
       {NULL},
       BuiltinProfile::Default,
       ProfileUsageNone,
       NULL,
       NULL,
       0,
       0,
       false,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       false,
       0,
       0},
      {BuiltinProfile::DeVs,
       "de-vs",
       {"devs", "vs-nfd", "bsi", NULL},
       {NULL},
       BuiltinProfile::Default,
       ProfileUsageNone,
       NULL,
       NULL,
       0,
       0,
       false,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       false,
       0,
       0},
      {BuiltinProfile::Rfc4880,
       "rfc4880",
       {"compatibility", "librepgp", "librepgp-compatibility", "v5", NULL},
       {"default", NULL},
       BuiltinProfile::Default,
       ProfileUsageEncrypt | ProfileUsageGenerateKey,
       RNP_ALGNAME_RSA,
       RNP_ALGNAME_RSA,
       4096,
       4096,
       false,
       "RSA 4096 primary (certify, sign) and RSA 4096 encryption subkey",
       "RFC 4880 and LibrePGP compatibility profile",
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       false,
       0,
       0},
      {BuiltinProfile::Rfc9580,
       "rfc9580",
       {"performance", NULL},
       {NULL},
       BuiltinProfile::Default,
       ProfileUsageEncrypt | ProfileUsageGenerateKey,
       "ED448",
       "X448",
       0,
       0,
       true,
       "v6 certificate with ED448 primary (certify, sign) and X448 encryption subkey",
       "RFC 9580 profile",
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       false,
       0,
       0},
      {BuiltinProfile::Rfc9980,
       "rfc9980",
       {"security", NULL},
       {NULL},
       BuiltinProfile::Default,
       ProfileUsageEncrypt | ProfileUsageGenerateKey,
       RNP_ALGNAME_DILITHIUM3_ED25519,
       RNP_ALGNAME_KYBER768_X25519,
       0,
       0,
       true,
       "v6 certificate with ML-DSA-65+Ed25519 primary (certify, sign) and "
       "ML-KEM-768+X25519 encryption subkey",
       "RFC 9980 security profile",
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       NULL,
       false,
       0,
       0},
      {BuiltinProfile::Compat2026,
       "draft-dkg-openpgp-compat-2026-02",
       {NULL},
       {NULL},
       BuiltinProfile::Default,
       ProfileUsageGenerateKey,
       RNP_ALGNAME_ECDSA,
       RNP_ALGNAME_ECDH,
       0,
       0,
       false,
       "v4 certificate with NIST P-384 ECDSA primary (certify, sign), "
       "NIST P-384 ECDH and ML-KEM-768+X25519 encryption subkeys",
       NULL,
       NULL,
       "NIST P-384",
       "NIST P-384",
       RNP_ALGNAME_KYBER768_X25519,
       "SHA384",
       "AES256",
       "OCB",
       true,
       730u * 86400u,
       SEC_TIME_2030_01_01},
    };
    if (count) {
        *count = sizeof(PROFILES) / sizeof(PROFILES[0]);
    }
    return PROFILES;
}

/** @return the profile with the given id, or NULL for None/unknown ids. */
inline const BuiltinProfileSpec *
builtin_profile_by_id(BuiltinProfile id)
{
    size_t                    count = 0;
    const BuiltinProfileSpec *profiles = builtin_profiles(&count);
    for (size_t i = 0; i < count; i++) {
        if (profiles[i].id == id) {
            return &profiles[i];
        }
    }
    return NULL;
}

/** Find a profile by name or alias among profiles supporting `usage`.
 *  Canonical names win over aliases; generate-key also accepts the legacy
 *  generation-only aliases (e.g. "default" for rfc4880). */
inline const BuiltinProfileSpec *
find_builtin_profile_for(const char *name, uint32_t usage)
{
    if (!name) {
        return NULL;
    }
    const uint32_t            all_usages = ~static_cast<uint32_t>(ProfileUsageNone);
    const bool                any_usage = (usage == all_usages);
    size_t                    count = 0;
    const BuiltinProfileSpec *profiles = builtin_profiles(&count);
    for (size_t i = 0; i < count; i++) {
        if ((any_usage || (profiles[i].usage & usage)) &&
            (strcmp(profiles[i].name, name) == 0)) {
            return &profiles[i];
        }
    }
    for (size_t i = 0; i < count; i++) {
        if (!any_usage && !(profiles[i].usage & usage)) {
            continue;
        }
        for (const char *const *alias = profiles[i].aliases; *alias; alias++) {
            if (strcmp(*alias, name) == 0) {
                return &profiles[i];
            }
        }
        if (usage & ProfileUsageGenerateKey) {
            for (const char *const *alias = profiles[i].generate_aliases; *alias; alias++) {
                if (strcmp(*alias, name) == 0) {
                    return &profiles[i];
                }
            }
        }
    }
    return NULL;
}

/** Find a profile by name or alias across all built-in profiles. */
inline const BuiltinProfileSpec *
find_builtin_profile(const char *name)
{
    return find_builtin_profile_for(name, ~static_cast<uint32_t>(ProfileUsageNone));
}

/** @return whether all build gates required by a profile rule row are met. */
inline bool
builtin_profile_rule_enabled(const BuiltinProfileRule &rule)
{
    bool crypto_refresh = false;
#if defined(RNP_CRYPTO_REFRESH) || defined(ENABLE_CRYPTO_REFRESH)
    crypto_refresh = true;
#endif
    if ((rule.gates & registry::GateCryptoRefresh) && !crypto_refresh) {
        return false;
    }
    return true;
}

/** Advisory policy status not expressed as a time-based rule (deprecated
 *  algorithm families). Kept next to the rule rows so capability/CBOM status
 *  comes from the same definition. */
inline bool
builtin_algorithm_deprecated(const char *algorithm)
{
    static const char *DEPRECATED[] = {
      RNP_ALGNAME_DSA, RNP_ALGNAME_EDDSA, RNP_ALGNAME_ELGAMAL, NULL};
    if (!algorithm) {
        return false;
    }
    for (const char **alg = DEPRECATED; *alg; alg++) {
        if (strcmp(*alg, algorithm) == 0) {
            return true;
        }
    }
    return false;
}

} // namespace rnp

#endif // RNP_SEC_PROFILE_DEFS_H_
