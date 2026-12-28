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
#include <rnp/rnp.h>
#include "crypto/alg_registry.h"

namespace rnp {

enum class FeatureType { Hash, Cipher, PublicKey };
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

/** Provenance of a security rule: where the rule came from. */
enum class RuleOrigin : uint8_t {
    Builtin = 0, /* compiled-in default profile rows */
    Fips,        /* compiled-in FIPS profile rows */
    Environment, /* process environment: env vars and CLI compatibility flags */
    AdminSet,    /* rules added at runtime through the FFI */
    PolicyFile,  /* rules loaded from a declarative policy file */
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

/** Built-in profiles. None is a sentinel for "no base profile". */
enum class BuiltinProfile : uint8_t {
    None = 0,
    Default,
    Fips,
    Rfc4880,
    Rfc9580,
    Rfc9980,
    LibrePgp,
    Count,
};

/** Operations a named profile can be selected for. */
enum ProfileUsage : uint32_t {
    ProfileUsageNone = 0,
    ProfileUsageEncrypt = 1u << 0,
    ProfileUsageGenerateKey = 1u << 1,
};

/** One security rule row of a built-in profile. */
struct BuiltinProfileRule {
    BuiltinProfile profile;
    FeatureType    feature;
    const char *   algorithm; /* name from the algorithm registry */
    SecurityAction action;
    SecurityLevel  level;
    uint64_t       from;
    bool           override;
    uint32_t       gates; /* required registry::Gate bits, 0 = always built */
};

/** Definition of one built-in profile. */
struct BuiltinProfileSpec {
    BuiltinProfile id;
    const char *   name;
    const char *   aliases[4];          /* null-terminated */
    const char *   generate_aliases[2]; /* null-terminated, generate-key only */
    BuiltinProfile base;                /* BuiltinProfile::None if standalone */
    uint32_t       usage;               /* ProfileUsage bits */
    /* rnpsop generate-key defaults, null when not a generation profile */
    const char *generate_primary;
    const char *generate_subkey;
    uint32_t    generate_primary_bits;
    uint32_t    generate_subkey_bits;
    bool        generate_v6;
    bool        generate_requires_userid;
    const char *generate_summary;
    const char *encrypt_summary;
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
       0},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_SHA1,
       SecurityAction::VerifyKey,
       SecurityLevel::Insecure,
       1705629600,
       false,
       0},
      {BuiltinProfile::Default,
       FeatureType::Hash,
       RNP_ALGNAME_MD5,
       SecurityAction::Any,
       SecurityLevel::Insecure,
       1325376000,
       false,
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
    };
    if (count) {
        *count = sizeof(RULES) / sizeof(RULES[0]);
    }
    return RULES;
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
       ProfileUsageEncrypt,
       NULL,
       NULL,
       0,
       0,
       false,
       false,
       NULL,
       "SEIPDv2 when all recipient certificates support it, otherwise SEIPDv1; "
       "passwords use iterated-and-salted S2K with maximum iterations"},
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
       false,
       NULL,
       NULL},
      {BuiltinProfile::Rfc4880,
       "rfc4880",
       {"compatibility", NULL},
       {"default", NULL},
       BuiltinProfile::Default,
       ProfileUsageEncrypt | ProfileUsageGenerateKey,
       RNP_ALGNAME_RSA,
       RNP_ALGNAME_RSA,
       4096,
       4096,
       false,
       true,
       "RSA 4096 primary (certify, sign) and RSA 4096 encryption subkey",
       "RFC 4880 compatibility profile"},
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
       false,
       "v6 certificate with ED448 primary (certify, sign) and X448 encryption subkey",
       "RFC 9580 profile"},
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
       false,
       "v6 certificate with ML-DSA-65+Ed25519 primary (certify, sign) and "
       "ML-KEM-768+X25519 encryption subkey",
       "RFC 9980 security profile"},
      {BuiltinProfile::LibrePgp,
       "librepgp",
       {"librepgp-compatibility", "v5", NULL},
       {NULL},
       BuiltinProfile::Default,
       ProfileUsageEncrypt,
       NULL,
       NULL,
       0,
       0,
       false,
       false,
       NULL,
       "LibrePGP compatibility profile"},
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
