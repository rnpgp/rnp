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
 *  @brief Security strength derivation (NIST SP 800-57 Part 1 Rev. 5).
 *
 *  The algorithm registry stores facts (digest size, key size, block size,
 *  explicit overrides, PQC category); the policy engine derives the security
 *  strength of a subject per use at query time. The model follows:
 *
 *  - Hashes (SP 800-107 Rev. 1, FIPS 202 Appendix A): collision strength is
 *    digest/2 (SHA-1 less than 80 bits, MD5 broken), preimage and
 *    second-preimage strength is the digest size, SHAKE is capped at
 *    128/256 bits. SHA-224 collision strength is 112 bits.
 *  - Symmetric ciphers (SP 800-57 Table 2): key size is the strength, with
 *    explicit overrides (3TDEA 112 bits, 2TDEA 80 bits); 64-bit block ciphers
 *    carry the ~2^32-block birthday bound.
 *  - Integer factorization (RSA): the E(L) formula from FIPS 140-3 IG D.B,
 *    with the SP 800-57 Table 2 rows as canonical values
 *    (2048 -> 112, 3072 -> 128, 4096 -> 152, 7680 -> 192, 15360 -> 256).
 *  - Finite-field cryptography (DSA/DH/MQV/ElGamal): min(E(L), N/2).
 *  - Elliptic curves (SP 800-186 Table 1): strength follows the order length
 *    (P-224 112, P-256/Curve25519/Ed25519/X25519 128, P-384 192, P-521 256,
 *    Brainpool P-256/384/512 128/192/256, Curve448/X448/Ed448 224,
 *    secp256k1 128).
 *  - Post-quantum (FIPS 203/204/205): ML-KEM-512/768/1024 categories 1/3/5,
 *    ML-DSA-44/65/87 categories 2/3/5, SLH-DSA categories 1/3/5; the
 *    category-to-bits mapping is approximate (1,2 -> 128; 3,4 -> 192; 5 ->
 *    256). Composite classical strength is the minimum of the component
 *    strengths (ML-DSA-65+Ed25519 and ML-KEM-768+X25519 -> 128;
 *    ML-DSA-87+Ed448 and ML-KEM-1024+X448 -> 224), keeping the PQC category
 *    separate.
 *  - Signature strength is min(public-key strength, hash strength for the
 *    signature use); key establishment is min(key-establishment strength,
 *    symmetric strength); KDF/HMAC/RBG use the hash preimage strength.
 *
 *  Strength is derived from final NIST documents only; SP 800-131A Rev. 3 is
 *  a draft and is not encoded. MD5 and RIPEMD-160 are not NIST-approved
 *  algorithms and carry no NIST deprecation date.
 */

#ifndef RNP_SEC_STRENGTH_HPP_
#define RNP_SEC_STRENGTH_HPP_

#include <cstddef>
#include <cstdint>
#include <string>
#include "sec_profile_defs.hpp"

namespace rnp {

/** Base of pseudo feature ids for algorithm families that are components of
 *  composite OpenPGP algorithms (ML-DSA-65, ML-KEM-768, ...) or standalone
 *  parameter sets referenced by the strength model. These are not separate
 *  registry rows (the registry is the OpenPGP algorithm table). */
constexpr int SEC_STRENGTH_FEATURE_BASE = 0x4000;

/** Hash strength in bits for the distinguished uses (NIST SP 800-107 Rev. 1,
 *  FIPS 202 Appendix A.1). Returns 0 when the algorithm is unknown or its
 *  collision resistance is broken (MD5). */
uint32_t hash_collision_strength_bits(pgp_hash_alg_t alg) noexcept;
uint32_t hash_preimage_strength_bits(pgp_hash_alg_t alg) noexcept;
uint32_t hash_second_preimage_strength_bits(pgp_hash_alg_t alg) noexcept;
/** Strength of a hash for a use: collision resistance for data signatures,
 *  second preimage for key signatures, preimage for v6/PQ signatures,
 *  fingerprints, KDF, S2K, HMAC and RBG. */
uint32_t hash_use_strength_bits(pgp_hash_alg_t alg, SecurityUsage usage) noexcept;

/** Name-based hash strength helpers. They understand the OpenPGP registry
 *  names as well as SHA-512/224, SHA-512/256, SHA3-224/256/384/512 and
 *  SHAKE128/SHAKE256. `digest_bits` is used for the SHAKE output length
 *  (0 defaults to 256/512-bit output for SHAKE128/256). */
uint32_t hash_collision_strength_by_name(const char *name, uint32_t digest_bits = 0) noexcept;
uint32_t hash_preimage_strength_by_name(const char *name, uint32_t digest_bits = 0) noexcept;
uint32_t hash_use_strength_by_name(const char *  name,
                                   uint32_t      digest_bits,
                                   SecurityUsage usage) noexcept;

/** Symmetric cipher strength in bits. */
uint32_t symmetric_strength_bits(pgp_symm_alg_t alg, uint32_t key_bits = 0) noexcept;
uint32_t symmetric_strength_by_name(const char *name, uint32_t key_bits = 0) noexcept;
/** Block size in bits for the birthday-bound note (64-bit blocks: 2^32 blocks). */
uint32_t symmetric_block_size_bits(pgp_symm_alg_t alg) noexcept;

/** RSA E(L) formula from FIPS 140-3 IG D.B (successor to FIPS 140-2 IG 7.5),
 *  rounded to the nearest multiple of 8 (SP 800-56B Appendix D), with the
 *  SP 800-57 Table 2 rows as canonical values. */
double   rsa_security_strength_double(double bits) noexcept;
uint32_t rsa_strength_bits(uint32_t bits) noexcept;

/** FFC (DSA/DH/MQV/ElGamal) strength y = min(E(L), N/2); N = 0 (unknown
 *  subgroup order / safe-prime group) yields E(L). */
uint32_t ffc_strength_bits(uint32_t L, uint32_t N) noexcept;

/** Elliptic-curve strength in bits, from the order length (SP 800-186). */
uint32_t ecc_strength_bits(pgp_curve_t curve) noexcept;
uint32_t ecc_strength_by_name(const char *name) noexcept;

/** Approximate classical bits for a NIST PQC category (1,2 -> 128; 3,4 ->
 *  192; 5 -> 256; 0 -> 0). */
uint32_t pqc_category_strength_bits(uint8_t category) noexcept;
/** NIST PQC category of a public-key algorithm (0 for classical). */
uint8_t public_key_pqc_category(pgp_pubkey_alg_t alg) noexcept;
/** Classical security strength of a public-key algorithm given key size
 *  and/or curve. */
uint32_t public_key_strength_bits(pgp_pubkey_alg_t alg,
                                  uint32_t         bits = 0,
                                  pgp_curve_t      curve = PGP_CURVE_UNKNOWN) noexcept;
uint32_t public_key_strength_by_feature(int      feature,
                                        uint32_t bits = 0,
                                        int      curve = 0) noexcept;
uint32_t public_key_strength_by_name(const char *name,
                                     uint32_t    bits = 0,
                                     const char *curve = nullptr) noexcept;

/** One component of a composite/hybrid OpenPGP public-key algorithm. */
struct CompositeComponent {
    const char *name;
    int         feature;      /* registry id or SEC_STRENGTH_FEATURE_BASE pseudo id */
    uint32_t    bits;         /* key bits for bits-based classical components */
    int         curve;        /* pgp_curve_t for ECC components */
    uint8_t     pqc_category; /* NIST category; 0 for classical components */
    uint32_t    strength;     /* component strength in bits */
};

/** Components of a composite algorithm (by registry name). Returns the
 *  component count and sets `components`; returns 0 for non-composite rows. */
size_t composite_components(const char *               algorithm,
                            const CompositeComponent *&components) noexcept;

/** Resolve a strength-model algorithm name: registry algorithms, composite
 *  component parameter sets and the hash families above. Returns a registry
 *  or pseudo feature id, or 0 when unknown. */
int strength_algorithm_feature(const char *name, FeatureType &type, std::string &canonical);

/** Strength of a signature: min(public-key strength, hash strength). */
inline uint32_t
signature_strength(uint32_t public_key_strength, uint32_t hash_strength) noexcept
{
    if (!public_key_strength) {
        return hash_strength;
    }
    if (!hash_strength) {
        return public_key_strength;
    }
    return public_key_strength < hash_strength ? public_key_strength : hash_strength;
}

/** Strength of a key-establishment suite: min(key establishment, symmetric). */
inline uint32_t
key_establishment_strength(uint32_t key_est_strength, uint32_t symmetric_strength) noexcept
{
    if (!key_est_strength) {
        return symmetric_strength;
    }
    if (!symmetric_strength) {
        return key_est_strength;
    }
    return key_est_strength < symmetric_strength ? key_est_strength : symmetric_strength;
}

/** Fill derived descriptor attributes (bits, strength, pqc category/class,
 *  algorithm name) from registry facts. Does not overwrite values already
 *  set by the caller (`strength_set`, nonzero bits/curve/algorithm). */
void normalize_security_subject(SecuritySubject &subject);

} // namespace rnp

#endif // RNP_SEC_STRENGTH_HPP_
