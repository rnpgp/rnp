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

#include "sec_strength.hpp"
#include "crypto/alg_registry.h"
#include "str-utils.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <string>

namespace rnp {

namespace {

/* Numeric OpenPGP identifiers that are only declared as enum members when
 * the crypto-refresh gate is enabled. The registry rows use these values
 * regardless of the build gate (see alg_registry.cpp). */
constexpr int PK_ED25519 = 27;
constexpr int PK_ED448 = 28;
constexpr int PK_X25519 = 25;
constexpr int PK_X448 = 26;
/* pgp_curve_t internal values that are only declared with the gate. */
constexpr int CURVE_ED448_COMPAT = 11;
constexpr int CURVE_448_COMPAT = 12;

std::string
normalize_name(const char *name)
{
    std::string out;
    if (!name) {
        return out;
    }
    for (const char *p = name; *p; p++) {
        unsigned char c = static_cast<unsigned char>(*p);
        if (std::isalnum(c)) {
            out.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    return out;
}

bool
name_is(const char *name, const char *canonical)
{
    return name && canonical && rnp::str_case_eq(name, canonical);
}

struct HashFacts {
    const char *name;
    uint32_t    digest_bits;
    uint32_t    collision_bits; /* 0 = broken */
    uint32_t    preimage_bits;
    uint32_t    shake_cap; /* 0 = not an XOF */
};

/* FIPS 180-4 / FIPS 202 / SP 800-107 strength facts. SHA-1 collision
 * resistance is below 80 bits; MD5 collision resistance is broken. */
const HashFacts HASH_FACTS[] = {
  {"MD5", 128, 0, 128, 0},
  {"SHA1", 160, 79, 160, 0},
  {"RIPEMD160", 160, 80, 160, 0},
  {"SHA224", 224, 112, 224, 0},
  {"SHA256", 256, 128, 256, 0},
  {"SHA384", 384, 192, 384, 0},
  {"SHA512", 512, 256, 512, 0},
  {"SHA512/224", 224, 112, 224, 0},
  {"SHA512/256", 256, 128, 256, 0},
  {"SHA3-224", 224, 112, 224, 0},
  {"SHA3-256", 256, 128, 256, 0},
  {"SHA3-384", 384, 192, 384, 0},
  {"SHA3-512", 512, 256, 512, 0},
  {"SHAKE128", 0, 0, 0, 128},
  {"SHAKE256", 0, 0, 0, 256},
};

const HashFacts *
find_hash_facts_by_name(const char *name)
{
    std::string norm = normalize_name(name);
    for (const auto &row : HASH_FACTS) {
        if (normalize_name(row.name) == norm) {
            return &row;
        }
    }
    /* Common spellings. */
    if (norm == "sha" || norm == "sha1" || norm == "sha160") {
        return &HASH_FACTS[1];
    }
    if (norm == "sha512224") {
        return &HASH_FACTS[7];
    }
    if (norm == "sha512256") {
        return &HASH_FACTS[8];
    }
    if (norm == "sha3224") {
        return &HASH_FACTS[9];
    }
    if (norm == "sha3384") {
        return &HASH_FACTS[11];
    }
    if (norm == "ripemd") {
        return &HASH_FACTS[2];
    }
    return nullptr;
}

uint32_t
hash_collision_from_facts(const HashFacts &facts, uint32_t digest_bits) noexcept
{
    if (facts.shake_cap) {
        uint32_t d = digest_bits ? digest_bits : 2 * facts.shake_cap;
        return std::min<uint32_t>(d / 2, facts.shake_cap);
    }
    return facts.collision_bits;
}

uint32_t
hash_preimage_from_facts(const HashFacts &facts, uint32_t digest_bits) noexcept
{
    if (facts.shake_cap) {
        uint32_t d = digest_bits ? digest_bits : 2 * facts.shake_cap;
        return std::min<uint32_t>(d, facts.shake_cap);
    }
    return facts.preimage_bits;
}

struct CurveFacts {
    const char *name;
    uint32_t    order_bits;
    uint32_t    strength;
};

/* SP 800-186 Table 1 assigned strengths. P-224 is included for completeness
 * even though OpenPGP has no P-224 curve code point. */
const CurveFacts CURVE_FACTS[] = {
  {"NIST P-224", 224, 112},
  {"NIST P-256", 256, 128},
  {"NIST P-384", 384, 192},
  {"NIST P-521", 521, 256},
  {"Ed25519", 253, 128},
  {"Curve25519", 253, 128},
  {"X25519", 253, 128},
  {"edwards25519", 253, 128},
  {"brainpoolP256r1", 256, 128},
  {"brainpoolP384r1", 384, 192},
  {"brainpoolP512r1", 512, 256},
  {"secp256k1", 256, 128},
  {"SM2 P-256", 256, 128},
  {"Ed448", 446, 224},
  {"Curve448", 446, 224},
  {"X448", 446, 224},
  {"edwards448", 446, 224},
};

struct ComponentAlg {
    const char *name;
    int         feature;
    uint8_t     category;
    uint32_t    strength;
};

constexpr int C_ML_DSA_44 = SEC_STRENGTH_FEATURE_BASE + 0;
constexpr int C_ML_DSA_65 = SEC_STRENGTH_FEATURE_BASE + 1;
constexpr int C_ML_DSA_87 = SEC_STRENGTH_FEATURE_BASE + 2;
constexpr int C_ML_KEM_512 = SEC_STRENGTH_FEATURE_BASE + 3;
constexpr int C_ML_KEM_768 = SEC_STRENGTH_FEATURE_BASE + 4;
constexpr int C_ML_KEM_1024 = SEC_STRENGTH_FEATURE_BASE + 5;
constexpr int C_SLH_128 = SEC_STRENGTH_FEATURE_BASE + 6;
constexpr int C_SLH_192 = SEC_STRENGTH_FEATURE_BASE + 7;
constexpr int C_SLH_256 = SEC_STRENGTH_FEATURE_BASE + 8;

const ComponentAlg COMPONENT_ALGS[] = {
  {"ML-DSA-44", C_ML_DSA_44, 2, 128},
  {"ML-DSA-65", C_ML_DSA_65, 3, 192},
  {"ML-DSA-87", C_ML_DSA_87, 5, 256},
  {"ML-KEM-512", C_ML_KEM_512, 1, 128},
  {"ML-KEM-768", C_ML_KEM_768, 3, 192},
  {"ML-KEM-1024", C_ML_KEM_1024, 5, 256},
  {"SLH-DSA-SHA2-128s", C_SLH_128, 1, 128},
  {"SLH-DSA-SHA2-128f", C_SLH_128, 1, 128},
  {"SLH-DSA-SHA2-192s", C_SLH_192, 3, 192},
  {"SLH-DSA-SHA2-192f", C_SLH_192, 3, 192},
  {"SLH-DSA-SHA2-256s", C_SLH_256, 5, 256},
  {"SLH-DSA-SHA2-256f", C_SLH_256, 5, 256},
  {"SLH-DSA-SHAKE-128s", C_SLH_128, 1, 128},
  {"SLH-DSA-SHAKE-128f", C_SLH_128, 1, 128},
  {"SLH-DSA-SHAKE-192s", C_SLH_192, 3, 192},
  {"SLH-DSA-SHAKE-192f", C_SLH_192, 3, 192},
  {"SLH-DSA-SHAKE-256s", C_SLH_256, 5, 256},
  {"SLH-DSA-SHAKE-256f", C_SLH_256, 5, 256},
};

const ComponentAlg *
find_component_alg(const char *name)
{
    std::string norm = normalize_name(name);
    for (const auto &row : COMPONENT_ALGS) {
        if (normalize_name(row.name) == norm) {
            return &row;
        }
    }
    return nullptr;
}

const ComponentAlg *
find_component_alg_by_feature(int feature)
{
    for (const auto &row : COMPONENT_ALGS) {
        if (row.feature == feature) {
            return &row;
        }
    }
    return nullptr;
}

/* Composite OpenPGP algorithms (RFC 9980 IDs 30-36 and the
 * draft-ietf-openpgp-nist-bp-comp IDs 37-44): the classical strength is the
 * minimum of the component strengths; the PQC category is the PQC
 * component's category. */
struct CompositeRow {
    const char *       algorithm;
    CompositeComponent parts[2];
};

const CompositeRow COMPOSITES[] = {
  {"ML-DSA-65+ED25519",
   {{"ML-DSA-65", C_ML_DSA_65, 0, 0, 3, 192},
    {"ED25519", PK_ED25519, 0, PGP_CURVE_ED25519, 0, 128}}},
  {"ML-DSA-87+ED448",
   {{"ML-DSA-87", C_ML_DSA_87, 0, 0, 5, 256},
    {"ED448", PK_ED448, 456, CURVE_ED448_COMPAT, 0, 224}}},
  {"ML-DSA-65+ECDSA-P384",
   {{"ML-DSA-65", C_ML_DSA_65, 0, 0, 3, 192},
    {"ECDSA", PGP_PKA_ECDSA, 384, PGP_CURVE_NIST_P_384, 0, 192}}},
  {"ML-DSA-87+ECDSA-P521",
   {{"ML-DSA-87", C_ML_DSA_87, 0, 0, 5, 256},
    {"ECDSA", PGP_PKA_ECDSA, 521, PGP_CURVE_NIST_P_521, 0, 256}}},
  {"ML-DSA-65+ECDSA-BP384",
   {{"ML-DSA-65", C_ML_DSA_65, 0, 0, 3, 192},
    {"ECDSA", PGP_PKA_ECDSA, 384, PGP_CURVE_BP384, 0, 192}}},
  {"ML-DSA-87+ECDSA-BP512",
   {{"ML-DSA-87", C_ML_DSA_87, 0, 0, 5, 256},
    {"ECDSA", PGP_PKA_ECDSA, 512, PGP_CURVE_BP512, 0, 256}}},
  {"ML-KEM-768+X25519",
   {{"ML-KEM-768", C_ML_KEM_768, 0, 0, 3, 192},
    {"X25519", PK_X25519, 0, PGP_CURVE_25519, 0, 128}}},
  {"ML-KEM-1024+X448",
   {{"ML-KEM-1024", C_ML_KEM_1024, 0, 0, 5, 256},
    {"X448", PK_X448, 448, CURVE_448_COMPAT, 0, 224}}},
  {"ML-KEM-768+ECDH-P384",
   {{"ML-KEM-768", C_ML_KEM_768, 0, 0, 3, 192},
    {"ECDH", PGP_PKA_ECDH, 384, PGP_CURVE_NIST_P_384, 0, 192}}},
  {"ML-KEM-1024+ECDH-P521",
   {{"ML-KEM-1024", C_ML_KEM_1024, 0, 0, 5, 256},
    {"ECDH", PGP_PKA_ECDH, 521, PGP_CURVE_NIST_P_521, 0, 256}}},
  {"ML-KEM-768+ECDH-BP384",
   {{"ML-KEM-768", C_ML_KEM_768, 0, 0, 3, 192},
    {"ECDH", PGP_PKA_ECDH, 384, PGP_CURVE_BP384, 0, 192}}},
  {"ML-KEM-1024+ECDH-BP512",
   {{"ML-KEM-1024", C_ML_KEM_1024, 0, 0, 5, 256},
    {"ECDH", PGP_PKA_ECDH, 512, PGP_CURVE_BP512, 0, 256}}},
};

const CompositeRow *
find_composite(const char *algorithm)
{
    if (!algorithm) {
        return nullptr;
    }
    for (const auto &row : COMPOSITES) {
        if (name_is(algorithm, row.algorithm)) {
            return &row;
        }
    }
    return nullptr;
}

const registry::AlgInfo *
registry_find_name_ci(const char *name, const char *preferred_type)
{
    if (!name) {
        return nullptr;
    }
    const registry::AlgInfo *info = registry::find(name);
    if (info) {
        return info;
    }
    std::string              norm = normalize_name(name);
    size_t                   count = 0;
    const registry::AlgInfo *algs = registry::algorithms(&count);
    for (size_t i = 0; i < count; i++) {
        if (normalize_name(algs[i].name) == norm) {
            if (preferred_type) {
                if (strcmp(preferred_type, "hash") == 0 &&
                    algs[i].type == registry::AlgType::Hash) {
                    return &algs[i];
                }
                if (strcmp(preferred_type, "cipher") == 0 &&
                    algs[i].type == registry::AlgType::SymmetricCipher) {
                    return &algs[i];
                }
                if (strcmp(preferred_type, "public-key") == 0 &&
                    registry::is_public_key(algs[i].type)) {
                    return &algs[i];
                }
                continue;
            }
            return &algs[i];
        }
    }
    return nullptr;
}

const registry::AlgInfo *
pk_info_by_feature(int feature)
{
    if (feature < 0) {
        return nullptr;
    }
    return registry::find_pk_by_id(static_cast<unsigned>(feature));
}

} // namespace

uint32_t
hash_collision_strength_bits(pgp_hash_alg_t alg) noexcept
{
    const registry::AlgInfo *info =
      registry::find_by_id(registry::AlgType::Hash, static_cast<unsigned>(alg));
    if (!info) {
        return 0;
    }
    if (info->strength.collision_broken) {
        return 0;
    }
    if (info->strength.collision_bits) {
        return info->strength.collision_bits;
    }
    return static_cast<uint32_t>(info->params.hash_size) * 8 / 2;
}

uint32_t
hash_preimage_strength_bits(pgp_hash_alg_t alg) noexcept
{
    const registry::AlgInfo *info =
      registry::find_by_id(registry::AlgType::Hash, static_cast<unsigned>(alg));
    if (!info) {
        return 0;
    }
    if (info->strength.preimage_bits) {
        return info->strength.preimage_bits;
    }
    return static_cast<uint32_t>(info->params.hash_size) * 8;
}

uint32_t
hash_second_preimage_strength_bits(pgp_hash_alg_t alg) noexcept
{
    /* SP 800-107 Rev. 1 section 4.2 lists message-length dependent ranges;
     * the digest length is the upper bound and the value a policy can rely
     * on for a bounded message. */
    return hash_preimage_strength_bits(alg);
}

uint32_t
hash_use_strength_bits(pgp_hash_alg_t alg, SecurityUsage usage) noexcept
{
    switch (usage) {
    case SecurityUsage::SignatureKey:
        return hash_second_preimage_strength_bits(alg);
    case SecurityUsage::SignatureV6:
    case SecurityUsage::EcdhKdf:
    case SecurityUsage::S2kKdf:
    case SecurityUsage::Hmac:
    case SecurityUsage::RandomBitGeneration:
        return hash_preimage_strength_bits(alg);
    case SecurityUsage::Fingerprint:
    case SecurityUsage::SignatureData:
    case SecurityUsage::Any:
    default:
        return hash_collision_strength_bits(alg);
    }
}

uint32_t
hash_collision_strength_by_name(const char *name, uint32_t digest_bits) noexcept
{
    const HashFacts *facts = find_hash_facts_by_name(name);
    if (!facts) {
        const registry::AlgInfo *info = registry_find_name_ci(name, "hash");
        if (!info) {
            return 0;
        }
        return static_cast<uint32_t>(info->params.hash_size) * 8 / 2;
    }
    return hash_collision_from_facts(*facts, digest_bits);
}

uint32_t
hash_preimage_strength_by_name(const char *name, uint32_t digest_bits) noexcept
{
    const HashFacts *facts = find_hash_facts_by_name(name);
    if (!facts) {
        const registry::AlgInfo *info = registry_find_name_ci(name, "hash");
        if (!info) {
            return 0;
        }
        return static_cast<uint32_t>(info->params.hash_size) * 8;
    }
    return hash_preimage_from_facts(*facts, digest_bits);
}

uint32_t
hash_use_strength_by_name(const char *name, uint32_t digest_bits, SecurityUsage usage) noexcept
{
    switch (usage) {
    case SecurityUsage::SignatureKey:
    case SecurityUsage::SignatureV6:
    case SecurityUsage::EcdhKdf:
    case SecurityUsage::S2kKdf:
    case SecurityUsage::Hmac:
    case SecurityUsage::RandomBitGeneration:
        return hash_preimage_strength_by_name(name, digest_bits);
    default:
        return hash_collision_strength_by_name(name, digest_bits);
    }
}

uint32_t
symmetric_strength_bits(pgp_symm_alg_t alg, uint32_t key_bits) noexcept
{
    const registry::AlgInfo *info =
      registry::find_by_id(registry::AlgType::SymmetricCipher, static_cast<unsigned>(alg));
    if (!info) {
        return 0;
    }
    if (strcmp(info->name, RNP_ALGNAME_TRIPLEDES) == 0) {
        if (key_bits) {
            /* Two-key TDEA is 80 bits, three-key TDEA is 112 bits. */
            return key_bits <= 128 ? 80 : 112;
        }
        return info->strength.strength ? info->strength.strength : 112;
    }
    if (info->strength.strength) {
        return info->strength.strength;
    }
    if (key_bits) {
        return key_bits;
    }
    return static_cast<uint32_t>(info->params.key_size) * 8;
}

uint32_t
symmetric_strength_by_name(const char *name, uint32_t key_bits) noexcept
{
    const registry::AlgInfo *info = registry_find_name_ci(name, "cipher");
    if (!info) {
        return key_bits;
    }
    return symmetric_strength_bits(static_cast<pgp_symm_alg_t>(registry::primary_id(*info)),
                                   key_bits);
}

uint32_t
symmetric_block_size_bits(pgp_symm_alg_t alg) noexcept
{
    const registry::AlgInfo *info =
      registry::find_by_id(registry::AlgType::SymmetricCipher, static_cast<unsigned>(alg));
    if (!info) {
        return 0;
    }
    return static_cast<uint32_t>(info->params.block_size) * 8;
}

double
rsa_security_strength_double(double bits) noexcept
{
    if (bits <= 0) {
        return 0;
    }
    const double ln2 = std::log(2.0);
    const double L = bits;
    const double x =
      1.923 * std::cbrt(L * ln2) * std::pow(std::log(L * ln2), 2.0 / 3.0) - 4.69;
    if (x <= 0) {
        return 0;
    }
    return x / ln2;
}

uint32_t
rsa_strength_bits(uint32_t bits) noexcept
{
    if (!bits) {
        return 0;
    }
    /* SP 800-57 Part 1 Rev. 5 Table 2 canonical rows. */
    switch (bits) {
    case 1024:
        return 80;
    case 2048:
        return 112;
    case 3072:
        return 128;
    case 7680:
        return 192;
    case 15360:
        return 256;
    default:
        break;
    }
    double x = rsa_security_strength_double(static_cast<double>(bits));
    if (x <= 0) {
        return 0;
    }
    /* SP 800-56B Rev. 2 Appendix D: round to the nearest multiple of 8. */
    return static_cast<uint32_t>(std::floor(x / 8.0 + 0.5)) * 8;
}

uint32_t
ffc_strength_bits(uint32_t L, uint32_t N) noexcept
{
    uint32_t x = rsa_strength_bits(L);
    if (!N) {
        return x;
    }
    uint32_t cap = N / 2;
    if (!x) {
        return cap;
    }
    return std::min(x, cap);
}

uint32_t
ecc_strength_bits(pgp_curve_t curve) noexcept
{
    switch (curve) {
    case PGP_CURVE_NIST_P_256:
    case PGP_CURVE_ED25519:
    case PGP_CURVE_25519:
    case PGP_CURVE_BP256:
    case PGP_CURVE_P256K1:
    case PGP_CURVE_SM2_P_256:
        return 128;
    case PGP_CURVE_NIST_P_384:
    case PGP_CURVE_BP384:
        return 192;
    case PGP_CURVE_NIST_P_521:
    case PGP_CURVE_BP512:
        return 256;
    case static_cast<pgp_curve_t>(CURVE_ED448_COMPAT):
    case static_cast<pgp_curve_t>(CURVE_448_COMPAT):
        return 224;
    default:
        return 0;
    }
}

uint32_t
ecc_strength_by_name(const char *name) noexcept
{
    if (!name) {
        return 0;
    }
    std::string norm = normalize_name(name);
    for (const auto &row : CURVE_FACTS) {
        if (normalize_name(row.name) == norm) {
            return row.strength;
        }
    }
    if (norm == "secp256r1" || norm == "prime256v1" || norm == "p256") {
        return 128;
    }
    if (norm == "secp384r1" || norm == "p384") {
        return 192;
    }
    if (norm == "secp521r1" || norm == "p521") {
        return 256;
    }
    if (norm == "secp224r1" || norm == "p224") {
        return 112;
    }
    if (norm == "sm2") {
        return 128;
    }
    return 0;
}

uint32_t
pqc_category_strength_bits(uint8_t category) noexcept
{
    switch (category) {
    case 1:
    case 2:
        return 128;
    case 3:
    case 4:
        return 192;
    case 5:
        return 256;
    default:
        return 0;
    }
}

uint8_t
public_key_pqc_category(pgp_pubkey_alg_t alg) noexcept
{
    const registry::AlgInfo *info = registry::find_pk_by_id(static_cast<unsigned>(alg));
    if (!info) {
        return 0;
    }
    return info->strength.pqc_category ? info->strength.pqc_category : info->quantum_level;
}

uint32_t
public_key_strength_bits(pgp_pubkey_alg_t alg, uint32_t bits, pgp_curve_t curve) noexcept
{
    const registry::AlgInfo *info = registry::find_pk_by_id(static_cast<unsigned>(alg));
    if (!info) {
        return 0;
    }
    const uint8_t category =
      info->strength.pqc_category ? info->strength.pqc_category : info->quantum_level;
    if (category) {
        uint32_t pqc_bits = pqc_category_strength_bits(category);
        if (info->strength.classical_cap) {
            return std::min<uint32_t>(pqc_bits, info->strength.classical_cap);
        }
        return pqc_bits;
    }
    if (info->strength.strength) {
        return info->strength.strength;
    }
    if (info->type == registry::AlgType::Kem) {
        /* ECDH / X25519 / X448 derive strength from the curve; ElGamal is
         * FFC. */
#if defined(ENABLE_CRYPTO_REFRESH)
        if (strcmp(info->name, RNP_ALGNAME_X25519) == 0) {
            return 128;
        }
        if (strcmp(info->name, RNP_ALGNAME_X448) == 0) {
            return 224;
        }
#endif
        if (strcmp(info->name, RNP_ALGNAME_ECDH) == 0) {
            if (curve) {
                return ecc_strength_bits(curve);
            }
            return 0;
        }
        if (strcmp(info->name, RNP_ALGNAME_ELGAMAL) == 0) {
            return ffc_strength_bits(bits, 0);
        }
    }
    if (strcmp(info->name, RNP_ALGNAME_RSA) == 0 || strcmp(info->name, RNP_ALGNAME_DSA) == 0) {
        return rsa_strength_bits(bits);
    }
    if (strcmp(info->name, RNP_ALGNAME_ECDSA) == 0) {
        if (curve) {
            return ecc_strength_bits(curve);
        }
        return 0;
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    if (strcmp(info->name, RNP_ALGNAME_ED25519) == 0) {
        return 128;
    }
    if (strcmp(info->name, RNP_ALGNAME_ED448) == 0) {
        return 224;
    }
#endif
    if (strcmp(info->name, RNP_ALGNAME_EDDSA) == 0) {
        /* Legacy EdDSA is Ed25519. */
        return 128;
    }
    if (strcmp(info->name, RNP_ALGNAME_SM2) == 0) {
        return 128;
    }
    if (strcmp(info->name, RNP_ALGNAME_PERSISTENT_SYMMETRIC) == 0) {
        return 256;
    }
    return 0;
}

uint32_t
public_key_strength_by_feature(int feature, uint32_t bits, int curve) noexcept
{
    if (feature >= SEC_STRENGTH_FEATURE_BASE) {
        const ComponentAlg *component = find_component_alg_by_feature(feature);
        return component ? component->strength : 0;
    }
    return public_key_strength_bits(
      static_cast<pgp_pubkey_alg_t>(feature), bits, static_cast<pgp_curve_t>(curve));
}

uint32_t
public_key_strength_by_name(const char *name, uint32_t bits, const char *curve) noexcept
{
    if (!name) {
        return 0;
    }
    pgp_curve_t curve_id = PGP_CURVE_UNKNOWN;
    if (curve) {
        static const struct {
            const char *name;
            pgp_curve_t id;
        } names[] = {
          {"NIST P-256", PGP_CURVE_NIST_P_256},
          {"NIST P-384", PGP_CURVE_NIST_P_384},
          {"NIST P-521", PGP_CURVE_NIST_P_521},
          {"Ed25519", PGP_CURVE_ED25519},
          {"Curve25519", PGP_CURVE_25519},
          {"brainpoolP256r1", PGP_CURVE_BP256},
          {"brainpoolP384r1", PGP_CURVE_BP384},
          {"brainpoolP512r1", PGP_CURVE_BP512},
          {"secp256k1", PGP_CURVE_P256K1},
          {"SM2 P-256", PGP_CURVE_SM2_P_256},
          {"Ed448", static_cast<pgp_curve_t>(CURVE_ED448_COMPAT)},
          {"Curve448", static_cast<pgp_curve_t>(CURVE_448_COMPAT)},
        };
        for (const auto &entry : names) {
            if (name_is(curve, entry.name)) {
                curve_id = entry.id;
                break;
            }
        }
    }
    const registry::AlgInfo *info = registry_find_name_ci(name, "public-key");
    if (!info) {
        const ComponentAlg *component = find_component_alg(name);
        return component ? component->strength : 0;
    }
    return public_key_strength_bits(
      static_cast<pgp_pubkey_alg_t>(registry::primary_id(*info)), bits, curve_id);
}

size_t
composite_components(const char *algorithm, const CompositeComponent *&components) noexcept
{
    components = nullptr;
    const CompositeRow *row = find_composite(algorithm);
    if (!row) {
        return 0;
    }
    components = row->parts;
    return 2;
}

int
strength_algorithm_feature(const char *name, FeatureType &type, std::string &canonical)
{
    if (!name) {
        return 0;
    }
    const registry::AlgInfo *info = registry_find_name_ci(name, nullptr);
    if (info) {
        switch (info->type) {
        case registry::AlgType::Hash:
            type = FeatureType::Hash;
            break;
        case registry::AlgType::SymmetricCipher:
            type = FeatureType::Cipher;
            break;
        case registry::AlgType::PublicKey:
        case registry::AlgType::Kem:
            type = FeatureType::PublicKey;
            break;
        case registry::AlgType::Aead:
            type = FeatureType::Aead;
            break;
        default:
            return 0;
        }
        canonical = info->name;
        return static_cast<int>(registry::primary_id(*info));
    }
    const ComponentAlg *component = find_component_alg(name);
    if (component) {
        type = FeatureType::PublicKey;
        canonical = component->name;
        return component->feature;
    }
    const HashFacts *facts = find_hash_facts_by_name(name);
    if (facts) {
        static const char *PSEUDO_HASHES[] = {
          "SHA-512/224", "SHA-512/256", "SHA3-224", "SHA3-384", "SHAKE128", "SHAKE256"};
        for (size_t i = 0; i < sizeof(PSEUDO_HASHES) / sizeof(PSEUDO_HASHES[0]); i++) {
            if (normalize_name(PSEUDO_HASHES[i]) == normalize_name(facts->name)) {
                type = FeatureType::Hash;
                canonical = facts->name;
                return static_cast<int>(SEC_STRENGTH_FEATURE_BASE + 100 + i);
            }
        }
    }
    return 0;
}

void
normalize_security_subject(SecuritySubject &subject)
{
    if (subject.feature < 0 && !subject.algorithm_name.empty()) {
        FeatureType declared = subject.type;
        std::string canonical;
        int         feature =
          strength_algorithm_feature(subject.algorithm_name.c_str(), declared, canonical);
        if (feature) {
            if (subject.type == FeatureType::Any) {
                subject.type = declared;
            }
            subject.feature = feature;
            if (subject.algorithm_name.empty()) {
                subject.algorithm_name = canonical;
            }
        }
    }
    if (subject.algorithm_name.empty() && subject.feature >= 0) {
        switch (subject.type) {
        case FeatureType::Hash:
            if (subject.feature >= SEC_STRENGTH_FEATURE_BASE) {
                const ComponentAlg *component = find_component_alg_by_feature(subject.feature);
                if (component) {
                    subject.algorithm_name = component->name;
                }
            } else {
                const char *name = registry::name_by_id(
                  registry::AlgType::Hash, static_cast<unsigned>(subject.feature));
                if (name) {
                    subject.algorithm_name = name;
                }
            }
            break;
        case FeatureType::Cipher: {
            const char *name = registry::name_by_id(registry::AlgType::SymmetricCipher,
                                                    static_cast<unsigned>(subject.feature));
            if (name) {
                subject.algorithm_name = name;
            }
            break;
        }
        case FeatureType::PublicKey:
            if (subject.feature >= SEC_STRENGTH_FEATURE_BASE) {
                const ComponentAlg *component = find_component_alg_by_feature(subject.feature);
                if (component) {
                    subject.algorithm_name = component->name;
                    subject.pqc_category = component->category;
                }
            } else {
                const char *name = registry::pk_name_by_id(subject.feature);
                if (name) {
                    subject.algorithm_name = name;
                }
            }
            break;
        case FeatureType::Aead: {
            const char *name = registry::name_by_id(registry::AlgType::Aead,
                                                    static_cast<unsigned>(subject.feature));
            if (name) {
                subject.algorithm_name = name;
            }
            break;
        }
        default:
            break;
        }
    }
    if (subject.type == FeatureType::Hash && subject.bits == 0) {
        if (subject.feature >= 0 && subject.feature < SEC_STRENGTH_FEATURE_BASE) {
            const registry::AlgInfo *info = registry::find_by_id(
              registry::AlgType::Hash, static_cast<unsigned>(subject.feature));
            if (info) {
                subject.bits = static_cast<uint32_t>(info->params.hash_size) * 8;
            }
        } else if (!subject.algorithm_name.empty()) {
            const HashFacts *facts = find_hash_facts_by_name(subject.algorithm_name.c_str());
            if (facts) {
                subject.bits = facts->digest_bits;
            }
        }
    }
    if (subject.type == FeatureType::Cipher && subject.bits == 0 && subject.feature >= 0) {
        const registry::AlgInfo *info = registry::find_by_id(
          registry::AlgType::SymmetricCipher, static_cast<unsigned>(subject.feature));
        if (info) {
            subject.bits = static_cast<uint32_t>(info->params.key_size) * 8;
        }
    }
    if (!subject.strength_set) {
        switch (subject.type) {
        case FeatureType::Hash: {
            uint32_t strength = 0;
            bool     known = false;
            if (subject.feature >= 0 && subject.feature < SEC_STRENGTH_FEATURE_BASE) {
                strength = hash_use_strength_bits(static_cast<pgp_hash_alg_t>(subject.feature),
                                                  subject.usage);
                known = true;
            } else if (!subject.algorithm_name.empty()) {
                strength = hash_use_strength_by_name(
                  subject.algorithm_name.c_str(), subject.bits, subject.usage);
                known = find_hash_facts_by_name(subject.algorithm_name.c_str()) != nullptr;
            }
            subject.strength = strength;
            subject.strength_set = known;
            break;
        }
        case FeatureType::Cipher: {
            uint32_t strength = 0;
            bool     known = false;
            if (subject.feature >= 0) {
                strength = symmetric_strength_bits(
                  static_cast<pgp_symm_alg_t>(subject.feature), subject.bits);
                known = strength != 0;
            } else if (!subject.algorithm_name.empty()) {
                strength =
                  symmetric_strength_by_name(subject.algorithm_name.c_str(), subject.bits);
                known = strength != 0;
            }
            subject.strength = strength;
            subject.strength_set = known;
            break;
        }
        case FeatureType::PublicKey: {
            uint32_t strength = 0;
            uint8_t  category = subject.pqc_category;
            bool     known = false;
            if (subject.feature >= 0) {
                if (subject.feature >= SEC_STRENGTH_FEATURE_BASE) {
                    const ComponentAlg *component =
                      find_component_alg_by_feature(subject.feature);
                    if (component) {
                        strength = component->strength;
                        category = component->category;
                        known = true;
                    }
                } else {
                    strength =
                      public_key_strength_bits(static_cast<pgp_pubkey_alg_t>(subject.feature),
                                               subject.bits,
                                               static_cast<pgp_curve_t>(subject.curve));
                    if (!category) {
                        category = public_key_pqc_category(
                          static_cast<pgp_pubkey_alg_t>(subject.feature));
                    }
                    const registry::AlgInfo *info = pk_info_by_feature(subject.feature);
                    if (info) {
                        if (category || info->strength.strength ||
                            info->strength.classical_cap) {
                            known = true;
                        } else if ((strcmp(info->name, RNP_ALGNAME_RSA) == 0) ||
                                   (strcmp(info->name, RNP_ALGNAME_DSA) == 0) ||
                                   (strcmp(info->name, RNP_ALGNAME_ELGAMAL) == 0)) {
                            known = subject.bits != 0;
                        } else if ((strcmp(info->name, RNP_ALGNAME_ECDSA) == 0) ||
                                   (strcmp(info->name, RNP_ALGNAME_ECDH) == 0)) {
                            known = subject.curve &&
                                    (ecc_strength_bits(
                                       static_cast<pgp_curve_t>(subject.curve)) != 0);
                        } else if ((strcmp(info->name, RNP_ALGNAME_EDDSA) == 0) ||
                                   (strcmp(info->name, RNP_ALGNAME_SM2) == 0) ||
                                   (strcmp(info->name, RNP_ALGNAME_PERSISTENT_SYMMETRIC) == 0)
#if defined(ENABLE_CRYPTO_REFRESH)
                                   || (strcmp(info->name, RNP_ALGNAME_X25519) == 0) ||
                                   (strcmp(info->name, RNP_ALGNAME_X448) == 0) ||
                                   (strcmp(info->name, RNP_ALGNAME_ED25519) == 0) ||
                                   (strcmp(info->name, RNP_ALGNAME_ED448) == 0)
#endif
                        ) {
                            known = true;
                        }
                    }
                }
            } else if (!subject.algorithm_name.empty()) {
                strength = public_key_strength_by_name(
                  subject.algorithm_name.c_str(), subject.bits, nullptr);
                known = strength != 0;
            }
            subject.pqc_category = category;
            subject.strength = strength;
            subject.strength_set = known;
            break;
        }
        default:
            break;
        }
    }
}

} // namespace rnp
