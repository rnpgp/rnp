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
 *  @brief Single-source algorithm registry: the table and its consumers.
 *
 *  @see alg_registry.h for the field semantics and the design rationale.
 */

#include "config.h"
#include "crypto/alg_registry.h"
#include <rnp/rnp.h>
#include <algorithm>
#include <cstring>
#include <nlohmann/json.hpp>

namespace rnp {
namespace registry {

/* OpenPGP specification reference strings. RFC 9980 code points (30-36), the
 * Internet-Draft code points (37-44) and the classical RFC 9580 code points
 * are kept distinct here on purpose; do not merge them. */
static const char SPEC_RFC9580[] = "RFC 9580";
static const char SPEC_RFC9580_DEPR[] = "RFC 9580 (deprecated)";
static const char SPEC_RFC9580_LEGACY[] = "RFC 9580 (legacy identifier, MUST NOT generate)";
static const char SPEC_RFC9980[] = "RFC 9980";
static const char SPEC_RFC9980_MLDSA[] =
  "RFC 9980 (code point); RFC 9881 (ML-DSA private key format)";
static const char SPEC_ID_BP_COMP[] =
  "draft-ietf-openpgp-nist-bp-comp (Internet-Draft; code point unassigned)";
static const char SPEC_PSK[] = "draft-ietf-openpgp-persistent-symmetric-keys (algorithm ID 0)";
static const char SPEC_SM_EXT[] = "OpenPGP SM extension (code point unassigned)";

/* Gate shorthands for the table below. */
static const uint32_t G_SM2 = GateSM2;
static const uint32_t G_IDEA = GateIDEA;
static const uint32_t G_TWOFISH = GateTwofish;
static const uint32_t G_RIPEMD160 = GateRipeMD160;
static const uint32_t G_BLOWFISH = GateBlowfish;
static const uint32_t G_CAST5 = GateCast5;
static const uint32_t G_AEAD_EAX = GateAeadEax;
static const uint32_t G_AEAD_OCB = GateAeadOcb;
static const uint32_t G_AEAD_GCM = GateAeadGcm;
static const uint32_t G_REFRESH = GateCryptoRefresh;
static const uint32_t G_PQC = GatePQC;
static const uint32_t G_PQC_REFRESH = GatePQC | GateCryptoRefresh;
static const uint32_t G_PSK = GatePersistentSymmetricKeys | GateCryptoRefresh | GateAead;

/* Backend-set shorthands. */
static const uint32_t B_ALL = BackendBotan | BackendOpenSSL | BackendLibreSSL;
static const uint32_t B_NO_PQC = BackendBotan | BackendOpenSSL; /* no LibreSSL */
static const uint32_t B_SM = BackendBotan | BackendOpenSSL;     /* no LibreSSL */
static const uint32_t B_BOTAN = BackendBotan;

/*
 * The registry table. One row per rnp algorithm name, grouped by type.
 * Names use the RNP_ALGNAME_* spelling; the AEAD row names match the FFI
 * feature names ("None", "EAX", "OCB", "GCM").
 */
static const AlgInfo REGISTRY[] = {
  /* ----------------------- Symmetric ciphers ----------------------- */
  {"IDEA",
   AlgType::SymmetricCipher,
   {{1, SPEC_RFC9580_DEPR}, {0, NULL}},
   G_IDEA,
   B_ALL,
   Policy::Insecure,
   true,
   0},
  {"TRIPLEDES",
   AlgType::SymmetricCipher,
   {{2, SPEC_RFC9580_DEPR}, {0, NULL}},
   0,
   B_ALL,
   Policy::Insecure,
   true,
   0},
  {"CAST5",
   AlgType::SymmetricCipher,
   {{3, SPEC_RFC9580_DEPR}, {0, NULL}},
   G_CAST5,
   B_ALL,
   Policy::Insecure,
   true,
   0},
  {"BLOWFISH",
   AlgType::SymmetricCipher,
   {{4, SPEC_RFC9580_DEPR}, {0, NULL}},
   G_BLOWFISH,
   B_ALL,
   Policy::Insecure,
   true,
   0},
  {"AES128",
   AlgType::SymmetricCipher,
   {{7, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"AES192",
   AlgType::SymmetricCipher,
   {{8, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"AES256",
   AlgType::SymmetricCipher,
   {{9, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"TWOFISH",
   AlgType::SymmetricCipher,
   {{10, SPEC_RFC9580}, {0, NULL}},
   G_TWOFISH,
   B_BOTAN,
   Policy::Default,
   true,
   0},
  {"CAMELLIA128",
   AlgType::SymmetricCipher,
   {{11, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"CAMELLIA192",
   AlgType::SymmetricCipher,
   {{12, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"CAMELLIA256",
   AlgType::SymmetricCipher,
   {{13, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"SM4",
   AlgType::SymmetricCipher,
   {{105, SPEC_SM_EXT}, {0, NULL}},
   G_SM2,
   B_SM,
   Policy::Default,
   true,
   0},
  /* ------------------------------ Hashes ---------------------------- */
  {"MD5",
   AlgType::Hash,
   {{1, SPEC_RFC9580_DEPR}, {0, NULL}},
   0,
   B_ALL,
   Policy::Insecure,
   true,
   0},
  {"SHA1",
   AlgType::Hash,
   {{2, SPEC_RFC9580_DEPR}, {0, NULL}},
   0,
   B_ALL,
   Policy::Insecure,
   true,
   0},
  {"RIPEMD160",
   AlgType::Hash,
   {{3, SPEC_RFC9580_DEPR}, {0, NULL}},
   G_RIPEMD160,
   B_ALL,
   Policy::Insecure,
   true,
   0},
  {"SHA224",
   AlgType::Hash,
   {{11, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"SHA256",
   AlgType::Hash,
   {{8, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"SHA384",
   AlgType::Hash,
   {{9, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"SHA512",
   AlgType::Hash,
   {{10, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"SHA3-256",
   AlgType::Hash,
   {{12, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"SHA3-512",
   AlgType::Hash,
   {{14, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"SM3",
   AlgType::Hash,
   {{105, SPEC_SM_EXT}, {0, NULL}},
   G_SM2,
   B_SM,
   Policy::Default,
   true,
   0},
  /* ------------------- Public-key (signature-capable) ---------------- */
  {"RSA",
   AlgType::PublicKey,
   {{1, SPEC_RFC9580}, {2, SPEC_RFC9580_LEGACY}, {3, SPEC_RFC9580_LEGACY}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"DSA",
   AlgType::PublicKey,
   {{17, SPEC_RFC9580_DEPR}, {0, NULL}},
   0,
   B_ALL,
   Policy::Deprecated,
   false,
   0},
  {"ECDSA",
   AlgType::PublicKey,
   {{19, SPEC_RFC9580}, {0, NULL}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"EDDSA",
   AlgType::PublicKey,
   {{22, SPEC_RFC9580_LEGACY}, {0, NULL}},
   0,
   B_ALL,
   Policy::Deprecated,
   true,
   0},
  {"ED25519",
   AlgType::PublicKey,
   {{27, SPEC_RFC9580}, {0, NULL}},
   G_REFRESH,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"ED448",
   AlgType::PublicKey,
   {{28, SPEC_RFC9580}, {0, NULL}},
   G_REFRESH,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"SM2",
   AlgType::PublicKey,
   {{99, SPEC_SM_EXT}, {0, NULL}},
   G_SM2,
   B_SM,
   Policy::Default,
   true,
   0},
  /* The persistent symmetric algorithm both signs and encrypts; like RSA it
   * is represented by a single PublicKey row. Its OpenPGP algorithm ID is 0,
   * a special placeholder that has no public key representation. */
  {"Persistent Symmetric",
   AlgType::PublicKey,
   {{0, SPEC_PSK}, {0, NULL}},
   G_PSK,
   B_ALL,
   Policy::Default,
   true,
   0},
  {"ML-DSA-65+ED25519",
   AlgType::PublicKey,
   {{30, SPEC_RFC9980_MLDSA}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3},
  {"ML-DSA-87+ED448",
   AlgType::PublicKey,
   {{31, SPEC_RFC9980_MLDSA}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5},
  {"SLH-DSA-SHAKE-128s",
   AlgType::PublicKey,
   {{32, SPEC_RFC9980}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   1},
  {"SLH-DSA-SHAKE-128f",
   AlgType::PublicKey,
   {{33, SPEC_RFC9980}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   1},
  {"SLH-DSA-SHAKE-256s",
   AlgType::PublicKey,
   {{34, SPEC_RFC9980}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5},
  {"ML-DSA-65+ECDSA-P384",
   AlgType::PublicKey,
   {{41, SPEC_ID_BP_COMP}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3},
  {"ML-DSA-87+ECDSA-P521",
   AlgType::PublicKey,
   {{42, SPEC_ID_BP_COMP}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5},
  {"ML-DSA-65+ECDSA-BP384",
   AlgType::PublicKey,
   {{43, SPEC_ID_BP_COMP}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3},
  {"ML-DSA-87+ECDSA-BP512",
   AlgType::PublicKey,
   {{44, SPEC_ID_BP_COMP}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5},
  /* --------------- Public-key (encryption / key establishment) ------- */
  {"ELGAMAL",
   AlgType::Kem,
   {{16, SPEC_RFC9580_DEPR}, {20, SPEC_RFC9580_LEGACY}, {0, NULL}},
   0,
   B_ALL,
   Policy::Deprecated,
   true,
   0},
  {"ECDH", AlgType::Kem, {{18, SPEC_RFC9580}, {0, NULL}}, 0, B_ALL, Policy::Default, false, 0},
  {"X25519",
   AlgType::Kem,
   {{25, SPEC_RFC9580}, {0, NULL}},
   G_REFRESH,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"X448",
   AlgType::Kem,
   {{26, SPEC_RFC9580}, {0, NULL}},
   G_REFRESH,
   B_ALL,
   Policy::Default,
   false,
   0},
  {"ML-KEM-768+X25519",
   AlgType::Kem,
   {{35, SPEC_RFC9980}, {0, NULL}},
   G_PQC,
   B_NO_PQC,
   Policy::Default,
   false,
   3},
  {"ML-KEM-1024+X448",
   AlgType::Kem,
   {{36, SPEC_RFC9980}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5},
  {"ML-KEM-768+ECDH-P384",
   AlgType::Kem,
   {{37, SPEC_ID_BP_COMP}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3},
  {"ML-KEM-1024+ECDH-P521",
   AlgType::Kem,
   {{38, SPEC_ID_BP_COMP}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5},
  {"ML-KEM-768+ECDH-BP384",
   AlgType::Kem,
   {{39, SPEC_ID_BP_COMP}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3},
  {"ML-KEM-1024+ECDH-BP512",
   AlgType::Kem,
   {{40, SPEC_ID_BP_COMP}, {0, NULL}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5},
  /* ------------------------------- AEAD ------------------------------ */
  {"None", AlgType::Aead, {{0, SPEC_RFC9580}, {0, NULL}}, 0, B_ALL, Policy::Default, false, 0},
  {"EAX",
   AlgType::Aead,
   {{1, SPEC_RFC9580}, {0, NULL}},
   G_AEAD_EAX,
   B_BOTAN,
   Policy::Default,
   false,
   0},
  {"OCB",
   AlgType::Aead,
   {{2, SPEC_RFC9580}, {0, NULL}},
   G_AEAD_OCB,
   B_NO_PQC,
   Policy::Default,
   false,
   0},
  {"GCM",
   AlgType::Aead,
   {{3, SPEC_RFC9580}, {0, NULL}},
   G_AEAD_GCM,
   B_ALL,
   Policy::Default,
   false,
   0},
};

static const size_t REGISTRY_SIZE = sizeof(REGISTRY) / sizeof(REGISTRY[0]);

Backend
current_backend(void)
{
    /* rnp_backend_string() is the exported, compile-time backend identity
     * ("Botan", "OpenSSL" or "LibreSSL"); going through it keeps this file
     * free of backend headers, so the CLI can compile it without linking the
     * backend directly. */
    static const Backend backend = [] {
        const char *name = rnp_backend_string();
        if (strcmp(name, "Botan") == 0) {
            return BackendBotan;
        }
        if (strcmp(name, "LibreSSL") == 0) {
            return BackendLibreSSL;
        }
        return BackendOpenSSL;
    }();
    return backend;
}

uint32_t
enabled_gates(void)
{
    uint32_t gates = 0;
#if defined(ENABLE_SM2)
    gates |= GateSM2;
#endif
#if defined(ENABLE_IDEA)
    gates |= GateIDEA;
#endif
#if defined(ENABLE_TWOFISH)
    gates |= GateTwofish;
#endif
#if defined(ENABLE_RIPEMD160)
    gates |= GateRipeMD160;
#endif
#if defined(ENABLE_BLOWFISH)
    gates |= GateBlowfish;
#endif
#if defined(ENABLE_CAST5)
    gates |= GateCast5;
#endif
#if defined(ENABLE_BRAINPOOL)
    gates |= GateBrainpool;
#endif
#if defined(ENABLE_AEAD)
    gates |= GateAead;
#endif
#if defined(ENABLE_AEAD_EAX)
    gates |= GateAeadEax;
#endif
#if defined(ENABLE_AEAD_OCB)
    gates |= GateAeadOcb;
#endif
#if defined(ENABLE_AEAD_GCM)
    gates |= GateAeadGcm;
#endif
#if defined(ENABLE_CRYPTO_REFRESH)
    gates |= GateCryptoRefresh;
#endif
#if defined(ENABLE_PQC)
    gates |= GatePQC;
#endif
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    gates |= GatePersistentSymmetricKeys;
#endif
    return gates;
}

bool
is_available(const AlgInfo &info)
{
    if (!(info.backends & current_backend())) {
        return false;
    }
    return (info.gates & ~enabled_gates()) == 0;
}

const AlgInfo *
algorithms(size_t *count)
{
    if (count) {
        *count = REGISTRY_SIZE;
    }
    return REGISTRY;
}

const AlgInfo *
find(const char *name)
{
    if (!name) {
        return NULL;
    }
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        if (strcmp(REGISTRY[i].name, name) == 0) {
            return &REGISTRY[i];
        }
    }
    return NULL;
}

static const char *
type_str(AlgType type)
{
    switch (type) {
    case AlgType::SymmetricCipher:
        return "cipher";
    case AlgType::Hash:
        return "hash";
    case AlgType::PublicKey:
        return "public-key";
    case AlgType::Kem:
        return "kem";
    case AlgType::Aead:
        return "aead";
    }
    return "unknown";
}

static const char *
policy_str(Policy policy)
{
    switch (policy) {
    case Policy::Default:
        return "default";
    case Policy::Deprecated:
        return "deprecated";
    case Policy::Insecure:
        return "insecure";
    }
    return "unknown";
}

static const char *
backend_str(Backend backend)
{
    switch (backend) {
    case BackendBotan:
        return "botan";
    case BackendOpenSSL:
        return "openssl";
    case BackendLibreSSL:
        return "libressl";
    }
    return "unknown";
}

static const char *
gate_str(uint32_t gate)
{
    switch (gate) {
    case GateSM2:
        return "SM2";
    case GateIDEA:
        return "IDEA";
    case GateTwofish:
        return "TWOFISH";
    case GateRipeMD160:
        return "RIPEMD160";
    case GateBlowfish:
        return "BLOWFISH";
    case GateCast5:
        return "CAST5";
    case GateBrainpool:
        return "BRAINPOOL";
    case GateAead:
        return "AEAD";
    case GateAeadEax:
        return "AEAD_EAX";
    case GateAeadOcb:
        return "AEAD_OCB";
    case GateAeadGcm:
        return "AEAD_GCM";
    case GateCryptoRefresh:
        return "CRYPTO_REFRESH";
    case GatePQC:
        return "PQC";
    case GatePersistentSymmetricKeys:
        return "PERSISTENT_SYMMETRIC_KEYS";
    }
    return "unknown";
}

std::string
dump_json(void)
{
    nlohmann::ordered_json doc;
    doc["rnpVersion"] = rnp_version_string();
    doc["backend"] = rnp_backend_string();
    doc["backendVersion"] = rnp_backend_version();
    nlohmann::ordered_json algs = nlohmann::ordered_json::array();
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        const AlgInfo &        info = REGISTRY[i];
        nlohmann::ordered_json row;
        row["name"] = info.name;
        row["type"] = type_str(info.type);
        nlohmann::ordered_json codes = nlohmann::ordered_json::array();
        for (size_t c = 0; c < MAX_CODES && info.codes[c].spec; c++) {
            nlohmann::ordered_json code;
            code["code"] = info.codes[c].code;
            code["spec"] = info.codes[c].spec;
            codes.push_back(code);
        }
        row["openpgp"] = codes;
        row["available"] = is_available(info);
        nlohmann::ordered_json backends = nlohmann::ordered_json::array();
        for (uint32_t b = BackendBotan; b <= BackendLibreSSL; b <<= 1) {
            if (info.backends & b) {
                backends.push_back(backend_str(static_cast<Backend>(b)));
            }
        }
        row["backends"] = backends;
        nlohmann::ordered_json gates = nlohmann::ordered_json::array();
        for (uint32_t g = 1; g <= GatePersistentSymmetricKeys; g <<= 1) {
            if (info.gates & g) {
                gates.push_back(gate_str(static_cast<Gate>(g)));
            }
        }
        row["gates"] = gates;
        row["policy"] = policy_str(info.policy);
        row["fipsProhibited"] = info.fips_prohibited;
        row["nistQuantumSecurityLevel"] = info.quantum_level;
        algs.push_back(row);
    }
    doc["algorithms"] = algs;
    return doc.dump(2);
}

} // namespace registry
} // namespace rnp
