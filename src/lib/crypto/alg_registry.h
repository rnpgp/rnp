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
 *  specification reference, the algorithm type, backend availability, build
 *  gates, policy status and the NIST quantum security level.
 *
 *  It is a plain C++ table on purpose: it is small enough to read and diff, it
 *  needs no code-generation step in the build, and consumers (the CLI
 *  capability dump, tests and the future CBOM) can consume it directly. The
 *  registry-consistency test (src/tests/algorithm-registry.cpp) is the drift
 *  guard: it fails when a compiled-in algorithm is missing from the table or
 *  when a table entry claims availability the build does not have.
 *
 *  This is an internal header: the registry is not part of the FFI API.
 */

#ifndef RNP_ALG_REGISTRY_H
#define RNP_ALG_REGISTRY_H

#include <stddef.h>
#include <stdint.h>
#include <string>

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
 *  FIPS mode) is enforced elsewhere; this field documents the shipped stance. */
enum class Policy : uint8_t {
    Default = 0, /* recommended for use */
    Deprecated,  /* allowed, but superseded; do not use for new data */
    Insecure,    /* cryptographically broken or legacy-only; off by default */
};

/** One OpenPGP algorithm identifier code point with the specification that
 *  assigns it. RFC 9980 code points (30-36), the Internet-Draft code points
 *  (37-44, draft-ietf-openpgp-nist-bp-comp, unassigned by IANA) and the
 *  classical RFC 9580 code points are kept distinct here on purpose. */
struct SpecCode {
    /* OpenPGP algorithm identifier. Code point 0 is a valid wire identifier
     * (used by persistent symmetric keys and the "None" AEAD row), so the
     * end of a row's list is marked by spec == NULL, not by code == 0. */
    uint8_t     code;
    const char *spec; /* specification reference string, NULL = end of list */
};

/** Maximum number of distinct OpenPGP code points per row (RSA carries three). */
const size_t MAX_CODES = 3;

struct AlgInfo {
    const char *name; /* rnp algorithm name (RNP_ALGNAME_* spelling) */
    AlgType     type;
    SpecCode    codes[MAX_CODES + 1]; /* NULL-spec terminated */
    uint32_t    gates;                /* Gate bitmask */
    uint32_t    backends;             /* Backend bitmask */
    Policy      policy;
    bool        fips_prohibited; /* prohibited by the FIPS-mode security profile */
    uint8_t     quantum_level;   /* NIST PQC category (1/3/5), 0 = not quantum-resistant */
};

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

/** Find a row by its rnp algorithm name (case-sensitive, RNP_ALGNAME_* spelling).
 *  @return pointer to the row or NULL when unknown. */
const AlgInfo *find(const char *name);

/** Serialize the registry for this build as a JSON document: rnp/backend
 *  versions followed by one object per algorithm with type, code points,
 *  spec references, availability, backends, gates, policy and quantum level.
 *  This is the machine-readable capability dump consumed by `rnp
 *  --capabilities` and, later, by the docs matrix and the CBOM.
 *  @return the JSON document as a string. */
std::string dump_json(void);

} // namespace registry
} // namespace rnp

#endif // RNP_ALG_REGISTRY_H
