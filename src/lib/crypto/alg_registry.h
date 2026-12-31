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
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/** @file
 *  @brief Single-source algorithm registry.
 *
 *  The registry is the one place where rnp authors algorithm metadata: the rnp
 *  algorithm name, the OpenPGP algorithm identifier code point(s) with their
 *  specification reference, the internal enum identifier(s), the algorithm
 *  type, backend availability, build gates, policy status, role capabilities,
 *  cipher/hash/key-generation parameters and the NIST quantum security level.
 *  Human-readable display names (packet dumps), key-generation user ID labels
 *  and command-line aliases are kept distinct from the canonical FFI name and
 *  from the wire identity.
 *
 *  It is a plain C++ table on purpose: it is small enough to read and diff, it
 *  needs no code-generation step in the build, and consumers (FFI name lookup,
 *  capability queries, key generation defaults, security-policy defaults,
 *  packet-dump names, the CLI capability dump, the CBOM and the docs matrix)
 *  can consume it directly.
 *
 *  This is an internal header: the registry is not part of the FFI API.
 */

#ifndef RNP_ALG_REGISTRY_H
#define RNP_ALG_REGISTRY_H

#include <stddef.h>
#include <stdint.h>
#include <string>
#include "repgp/repgp_def.h"

namespace rnp {
namespace registry {

/** Algorithm role. A row has exactly one type:
 *  - SymmetricCipher: OpenPGP symmetric cipher (mass encryption).
 *  - Hash:            hash algorithm.
 *  - PublicKey:       public-key algorithm that can sign (including the
 *                     post-quantum signature composites).
 *  - Kem:             public-key algorithm used for encryption / key
 *                     establishment (ECDH, ElGamal, X25519/X448, ML-KEM
 *                     composites).
 *  - Aead:            AEAD integrity-protection algorithm. */
enum class AlgType : uint8_t {
    SymmetricCipher = 0,
    Hash,
    PublicKey,
    Kem,
    Aead,
};

/** Compile-time build gates, i.e. the CMake feature switches a row requires.
 *  The configure step probes the selected backend and turns a switch off when
 *  the backend cannot provide the feature, so "all gates satisfied" means the
 *  algorithm is compiled in for this build. */
enum Gate : uint32_t {
    GateSM2 = 1u << 0,                      /* ENABLE_SM2: SM2/SM3/SM4 */
    GateIDEA = 1u << 1,                     /* ENABLE_IDEA */
    GateTwofish = 1u << 2,                  /* ENABLE_TWOFISH */
    GateRipeMD160 = 1u << 3,                /* ENABLE_RIPEMD160 */
    GateBlowfish = 1u << 4,                 /* ENABLE_BLOWFISH */
    GateCast5 = 1u << 5,                    /* ENABLE_CAST5 */
    GateBrainpool = 1u << 6,                /* ENABLE_BRAINPOOL (curves) */
    GateAead = 1u << 7,                     /* ENABLE_AEAD (master switch) */
    GateAeadEax = 1u << 8,                  /* ENABLE_AEAD_EAX */
    GateAeadOcb = 1u << 9,                  /* ENABLE_AEAD_OCB */
    GateAeadGcm = 1u << 10,                 /* ENABLE_AEAD_GCM */
    GateCryptoRefresh = 1u << 11,           /* ENABLE_CRYPTO_REFRESH (RFC 9580) */
    GatePQC = 1u << 12,                     /* ENABLE_PQC */
    GatePersistentSymmetricKeys = 1u << 13, /* ENABLE_PERSISTENT_SYMMETRIC_KEYS */
};

/** Crypto backends that ship an implementation of the algorithm. This is
 *  static "the code exists for this backend family" information; whether an
 *  algorithm is compiled in for a particular build is decided by
 *  backends + gates (see is_available()). The OpenSSL backend covers
 *  LibreSSL (same code path) except where noted. */
enum Backend : uint32_t {
    BackendBotan = 1u << 0,
    BackendOpenSSL = 1u << 1,
    BackendLibreSSL = 1u << 2,
};

/** Static policy status of the algorithm as shipped, aligned with the default
 *  security profile (src/lib/sec_profile.cpp). Runtime policy (user rules,
 *  FIPS mode, action/time/override checks) is enforced elsewhere; this field
 *  and the policy seed fields below document the shipped defaults only. */
enum class Policy : uint8_t {
    Default = 0, /* recommended for use */
    Deprecated,  /* allowed, but superseded; do not use for new data */
    Insecure,    /* cryptographically broken or legacy-only; off by default */
};

/** Role capabilities of an algorithm row. These describe what the algorithm
 *  can be used for, independent of the key-usage flags attached to individual
 *  internal identifiers. */
enum Capability : uint8_t {
    CapSign = 1u << 0,
    CapEncrypt = 1u << 1,
    CapWrap = 1u << 2,
    CapKdf = 1u << 3,
    CapHash = 1u << 4,
    CapAead = 1u << 5,
};

/** One OpenPGP algorithm identifier code point with the specification that
 *  assigns it. RFC 9980 code points (30-36), the Internet-Draft code points
 *  (37-44, draft-ietf-openpgp-nist-bp-comp, unassigned by IANA) and the
 *  classical RFC 9580 code points are kept distinct here on purpose. */
struct SpecCode {
    /* OpenPGP wire algorithm identifier. Code point 0 is a valid wire
     * identifier (used by persistent symmetric keys and the "None" AEAD row),
     * so the end of a row's list is marked by spec == NULL, not by code == 0. */
    uint8_t code;
    /* rnp internal enum value for this code point (for example
     * PGP_PKA_PERSISTENT_SYMMETRIC is represented by wire id 0 but internal
     * id 200). */
    uint16_t id;
    /* PGP_KF_* key-usage capability flags for this identifier; zero for
     * non-key algorithms. RSA and ElGamal carry separate flags for their
     * historical alias code points. */
    uint32_t key_flags;
    /* Specification reference string, NULL = end of list. */
    const char *spec;
    /* Optional per-code packet-dump display name; NULL = row display name. */
    const char *display;
    /* Optional per-code key-generation user ID label; NULL = row label. */
    const char *label;

    constexpr SpecCode(uint8_t     c = 0,
                       uint16_t    i = 0,
                       uint32_t    kf = 0,
                       const char *sp = nullptr,
                       const char *disp = nullptr,
                       const char *lbl = nullptr) noexcept
        : code(c), id(i), key_flags(kf), spec(sp), display(disp), label(lbl)
    {
    }
};

/** Maximum number of distinct OpenPGP code points per row (RSA carries three). */
const size_t MAX_CODES = 3;

/** Maximum number of command-line aliases per row. */
const size_t MAX_ALIASES = 3;

/** Sizes, default preference order and runtime fallback order. All fields are
 *  zero when not applicable. */
struct AlgParams {
    uint8_t key_size;      /* symmetric cipher key size in bytes */
    uint8_t block_size;    /* symmetric cipher block size in bytes */
    uint8_t hash_size;     /* hash digest size in bytes */
    uint8_t default_rank;  /* 1-based preference in key-generation defaults, 0 = none */
    uint8_t fallback_rank; /* 1-based preference when picking a runtime default, 0 = none */

    constexpr AlgParams(
      uint8_t ks = 0, uint8_t bs = 0, uint8_t hs = 0, uint8_t dr = 0, uint8_t fr = 0) noexcept
        : key_size(ks), block_size(bs), hash_size(hs), default_rank(dr), fallback_rank(fr)
    {
    }
};

/** Key-generation defaults and bounds for public-key algorithms. All fields
 *  are zero when not applicable. */
struct KeygenDefaults {
    uint16_t default_bits;  /* default generated key size in bits */
    uint16_t min_bits;      /* minimum accepted key size in bits (0 = unbounded) */
    uint16_t max_bits;      /* maximum accepted key size in bits (0 = unbounded) */
    int16_t  default_curve; /* pgp_curve_t default, 0 = none */
    uint16_t default_hash;  /* pgp_hash_alg_t default for this algorithm, 0 = global */
    uint16_t primary_flags; /* PGP_KF_* default flags for a primary key */
    uint16_t subkey_flags;  /* PGP_KF_* default flags for a subkey */

    constexpr KeygenDefaults(uint16_t db = 0,
                             uint16_t minb = 0,
                             uint16_t maxb = 0,
                             int16_t  curve = 0,
                             uint16_t hash = 0,
                             uint16_t pf = 0,
                             uint16_t sf = 0) noexcept
        : default_bits(db), min_bits(minb), max_bits(maxb), default_curve(curve),
          default_hash(hash), primary_flags(pf), subkey_flags(sf)
    {
    }
};

/** Seeds for the default security profile (src/lib/sec_profile.cpp). The
 *  profile adds these rules at startup; runtime rules, action/time checks and
 *  overrides live in SecurityProfile and are not represented here. */
struct PolicySeeds {
    /* Build gates that must be satisfied for the insecure seeds to apply. */
    uint32_t gates;
    /* Any-action Insecure rule start time (0 = no such rule). */
    uint64_t insecure_from;
    /* VerifyData-scoped Insecure rule start time (0 = no such rule). */
    uint64_t insecure_data_from;
    /* VerifyKey-scoped Insecure rule start time (0 = no such rule). */
    uint64_t insecure_key_from;
    /* Seed a Disabled rule (from time 0) when RNP_FIPS_MODE is defined. */
    bool fips_disabled;

    constexpr PolicySeeds(uint32_t g = 0,
                          uint64_t ifrom = 0,
                          uint64_t idata = 0,
                          uint64_t ikey = 0,
                          bool     fips = false) noexcept
        : gates(g), insecure_from(ifrom), insecure_data_from(idata), insecure_key_from(ikey),
          fips_disabled(fips)
    {
    }
};

/** Strength facts of an algorithm row. The registry stores facts; the policy
 *  engine derives per-use security strength from them at query time (NIST
 *  SP 800-57 Part 1 Rev. 5; see src/lib/sec_strength.hpp). All fields are
 *  zero when the generic derivation applies. */
struct StrengthFacts {
    /* Explicit total security strength in bits (for example 3TDEA is 112
     * bits, not its 192-bit key length). 0 = derive. */
    uint16_t strength;
    /* Hash collision resistance override in bits; 0 = derive digest/2. */
    uint16_t collision_bits;
    /* Hash preimage resistance override in bits; 0 = derive digest bits. */
    uint16_t preimage_bits;
    /* MD5: collision resistance is broken (no collision strength). */
    bool collision_broken;
    /* Composite/hybrid algorithms: classical component strength in bits,
     * which caps the PQC component's category strength. 0 = no classical
     * component. */
    uint16_t classical_cap;
    /* PQC component NIST category when it differs from quantum_level
     * (0 = use quantum_level). */
    uint8_t pqc_category;

    constexpr StrengthFacts(uint16_t strength_ = 0,
                            uint16_t collision_bits_ = 0,
                            uint16_t preimage_bits_ = 0,
                            bool     collision_broken_ = false,
                            uint16_t classical_cap_ = 0,
                            uint8_t  pqc_category_ = 0) noexcept
        : strength(strength_), collision_bits(collision_bits_), preimage_bits(preimage_bits_),
          collision_broken(collision_broken_), classical_cap(classical_cap_),
          pqc_category(pqc_category_)
    {
    }
};

/* Aggregate rows of the registry table in alg_registry.cpp. */
// cppcheck-suppress-begin uninitMemberVarNoCtor
struct AlgInfo {
    const char *name;    /* canonical rnp/FFI algorithm name (RNP_ALGNAME_* spelling) */
    const char *display; /* packet-dump display name; NULL = name */
    const char *label;   /* key-generation user ID label; NULL = name */
    AlgType     type;
    SpecCode    codes[MAX_CODES + 1]; /* NULL-spec terminated */
    uint32_t    gates;                /* Gate bitmask */
    uint32_t    backends;             /* Backend bitmask */
    Policy      policy;
    /* Static status reported in the capability metadata; the exact FIPS-mode
     * default rules are described by seeds.fips_disabled below. */
    bool           fips_prohibited;
    uint8_t        quantum_level; /* NIST PQC category (1/3/5), 0 = not quantum-resistant */
    uint8_t        capabilities;  /* Capability bitmask */
    AlgParams      params;
    KeygenDefaults keygen;
    PolicySeeds    seeds;
    const char *   aliases[MAX_ALIASES]; /* CLI aliases, NULL terminated; may be empty */
    StrengthFacts  strength;             /* explicit strength facts; zero = derive */
};
// cppcheck-suppress-end uninitMemberVarNoCtor

/** @return whether `type` is one of the public-key (signing or KEM) types. */
bool is_public_key(AlgType type);

/** @return the backend this build was compiled against. */
Backend current_backend(void);

/** @return the gates satisfied by this build (CMake feature switches). */
uint32_t enabled_gates(void);

/** An algorithm is available in this build when the compiled backend ships it
 *  and every build gate is satisfied.
 *  @return whether `info` is compiled in for the running build. */
bool is_available(const AlgInfo &info);

/** @return the whole registry table and its size in `count` (may be NULL). */
const AlgInfo *algorithms(size_t *count = nullptr);

/** Find a row by its canonical rnp algorithm name (case-sensitive,
 *  RNP_ALGNAME_* spelling).
 *  @return pointer to the row or NULL when unknown. */
const AlgInfo *find(const char *name);

/** Find a row of `type` by its canonical name (case-insensitive).
 *  @return pointer to the row or NULL when unknown. */
const AlgInfo *find_by_name(AlgType type, const char *name);

/** Find a public-key row (signing or KEM) by its canonical name
 *  (case-insensitive).
 *  @return pointer to the row or NULL when unknown. */
const AlgInfo *find_pk_by_name(const char *name);

/** Find a row of `type` containing `id` (internal enum value).
 *  @return pointer to the row or NULL when unknown. */
const AlgInfo *find_by_id(AlgType type, unsigned id);

/** Find a public-key row (signing or KEM) containing `id`.
 *  @return pointer to the row or NULL when unknown. */
const AlgInfo *find_pk_by_id(unsigned id);

/** Find the code entry for `id` within `info`.
 *  @return pointer to the code entry or NULL when `id` is not in the row. */
const SpecCode *find_code(const AlgInfo &info, unsigned id);

/** @return the canonical internal identifier of a row (its first code entry). */
unsigned primary_id(const AlgInfo &info);

/** @return the canonical rnp name for an internal identifier, or NULL. */
const char *name_by_id(AlgType type, unsigned id);

/** @return the canonical rnp name for a public-key internal identifier, or NULL. */
const char *pk_name_by_id(unsigned id);

/** @return the packet-dump display name for an internal identifier, or NULL. */
const char *display_name(AlgType type, unsigned id);

/** @return the packet-dump display name for a public-key internal identifier,
 *  or NULL. */
const char *pk_display_name(unsigned id);

/** @return the key-generation user ID label for an internal identifier, or NULL. */
const char *keygen_label(AlgType type, unsigned id);

/** @return the key-generation user ID label for a public-key internal
 *  identifier, or NULL. */
const char *pk_keygen_label(unsigned id);

/** @return the key-usage capability flags for an internal identifier, or 0. */
uint32_t key_flags_by_id(AlgType type, unsigned id);

/** @return the key-usage capability flags for a public-key internal
 *  identifier, or 0. */
uint32_t pk_key_flags_by_id(unsigned id);

/** @return whether `id` is compiled in for this build. */
bool is_available_id(AlgType type, unsigned id);

/** Resolve a command-line alias (case-insensitive) to its canonical name.
 *  @return the canonical name or NULL when `alias` is not a registered alias. */
const char *canonical_alias(const char *alias);

/** @return the internal identifier of the default row for `type` (rank 1),
 *  or 0 when none is marked. */
unsigned default_algorithm_id(AlgType type);

/** Collect the internal identifiers of the rows marked as key-generation
 *  defaults for `type`, ordered by rank.
 *  @return the number of identifiers written. */
size_t default_algorithm_ids(AlgType type, unsigned *ids, size_t max_ids);

/** Pick the first available row of `type` by fallback rank.
 *  @return its internal identifier, or `fallback` when none is available. */
unsigned fallback_algorithm_id(AlgType type, unsigned fallback);

/** Key-generation defaults for a public-key algorithm. All return 0 when the
 *  algorithm has no such default or is unknown. */
int keygen_default_bits(unsigned pk_id);
int keygen_min_bits(unsigned pk_id);
int keygen_max_bits(unsigned pk_id);
int keygen_default_curve(unsigned pk_id);
int keygen_default_hash(unsigned pk_id);
int keygen_primary_flags(unsigned pk_id);
int keygen_subkey_flags(unsigned pk_id);

/** @return the default algorithm identifiers of the shipped defaults. */
pgp_hash_alg_t   default_hash_alg(void);
pgp_symm_alg_t   default_symm_alg(void);
pgp_aead_alg_t   default_aead_alg(void);
pgp_pubkey_alg_t default_pubkey_alg(void);

/** Serialize the registry for this build as a JSON document: rnp/backend
 *  versions followed by one object per algorithm with type, code points,
 *  spec references, availability, backends, gates, policy, capabilities,
 *  parameters and quantum level. This is the machine-readable capability dump
 *  consumed by `rnp --capabilities` and, later, by the docs matrix and the CBOM.
 *  @return the JSON document as a string. */
std::string dump_json(void);

} // namespace registry
} // namespace rnp

#endif // RNP_ALG_REGISTRY_H
