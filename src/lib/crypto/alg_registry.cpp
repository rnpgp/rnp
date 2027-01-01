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
 *  @see alg_registry.h for the field semantics.
 */

#include "config.h"
#include "crypto/alg_registry.h"
#include "sec_profile_defs.hpp"
#include <rnp/rnp.h>
#include <rnp/rnp_err.h>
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

/* Key-usage flag shorthands (PGP_KF_*). */
static const uint32_t KF_SIGN_CERT = PGP_KF_SIGN | PGP_KF_CERTIFY;
static const uint32_t KF_SIGN_CERT_AUTH = PGP_KF_SIGN | PGP_KF_CERTIFY | PGP_KF_AUTH;
static const uint32_t KF_SIGN_CERT_AUTH_ENC =
  PGP_KF_SIGN | PGP_KF_CERTIFY | PGP_KF_AUTH | PGP_KF_ENCRYPT;
static const uint32_t KF_ENCRYPT = PGP_KF_ENCRYPT;
static const uint32_t KF_SIGN = PGP_KF_SIGN;
static const uint32_t KF_PSK =
  PGP_KF_SIGN | PGP_KF_CERTIFY | PGP_KF_ENCRYPT_COMMS | PGP_KF_ENCRYPT_STORAGE | PGP_KF_AUTH;

/* Curve ids for ED448/448 are omitted from pgp_curve_t when
 * ENABLE_CRYPTO_REFRESH is off. They directly follow PGP_CURVE_SM2_P_256 in
 * that enum, so their numeric values are fixed; report them regardless of
 * the build gate so the capability metadata does not change with it. */
#if defined(ENABLE_CRYPTO_REFRESH)
static const int16_t C_ED448 = PGP_CURVE_ED448;
static const int16_t C_448 = PGP_CURVE_448;
#else
static const int16_t C_ED448 = 11;
static const int16_t C_448 = 12;
#endif

/* Role capability shorthands. */
static const uint8_t CAP_CIPHER = CapEncrypt | CapWrap;
static const uint8_t CAP_HASH = CapHash;
static const uint8_t CAP_SIGN = CapSign;
static const uint8_t CAP_SIGN_ENC = CapSign | CapEncrypt;
static const uint8_t CAP_PSK = CapSign | CapEncrypt | CapWrap;
static const uint8_t CAP_KEM = CapEncrypt | CapKdf;
static const uint8_t CAP_KEM_PKE = CapEncrypt;
static const uint8_t CAP_AEAD = CapAead;

/*
 * The registry table. One row per rnp algorithm name, grouped by type.
 * Names use the RNP_ALGNAME_* spelling; the AEAD row names match the FFI
 * feature names ("None", "EAX", "OCB", "GCM"). The display, label and alias
 * fields are intentionally separate from the canonical name and the wire id.
 */
static const AlgInfo REGISTRY[] = {
  /* ----------------------- Symmetric ciphers ----------------------- */
  {"IDEA",
   "IDEA",
   NULL,
   AlgType::SymmetricCipher,
   {{1, 1, 0, SPEC_RFC9580_DEPR}, {}},
   G_IDEA,
   B_ALL,
   Policy::Insecure,
   true,
   0,
   CAP_CIPHER,
   {16, 8},
   {},
   {0, 1727730000, 0, 0, true},
   {}},
  {"TRIPLEDES",
   "TripleDES",
   NULL,
   AlgType::SymmetricCipher,
   {{2, 2, 0, SPEC_RFC9580_DEPR}, {}},
   0,
   B_ALL,
   Policy::Insecure,
   true,
   0,
   CAP_CIPHER,
   {24, 8},
   {},
   {0, 1727730000, 0, 0, true},
   {"3DES", "3-DES"},
   {112}},
  {"CAST5",
   "CAST5",
   NULL,
   AlgType::SymmetricCipher,
   {{3, 3, 0, SPEC_RFC9580_DEPR}, {}},
   G_CAST5,
   B_ALL,
   Policy::Insecure,
   true,
   0,
   CAP_CIPHER,
   {16, 8},
   {},
   {0, 1727730000, 0, 0, true},
   {"CAST-5"}},
  {"BLOWFISH",
   "Blowfish",
   NULL,
   AlgType::SymmetricCipher,
   {{4, 4, 0, SPEC_RFC9580_DEPR}, {}},
   G_BLOWFISH,
   B_ALL,
   Policy::Insecure,
   true,
   0,
   CAP_CIPHER,
   {16, 8},
   {},
   {0, 1727730000, 0, 0, true},
   {}},
  {"AES128",
   "AES-128",
   NULL,
   AlgType::SymmetricCipher,
   {{7, 7, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_CIPHER,
   {16, 16, 0, 3},
   {},
   {},
   {"AES", "AES-128"}},
  {"AES192",
   "AES-192",
   NULL,
   AlgType::SymmetricCipher,
   {{8, 8, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_CIPHER,
   {24, 16, 0, 2},
   {},
   {},
   {"AES-192"}},
  {"AES256",
   "AES-256",
   NULL,
   AlgType::SymmetricCipher,
   {{9, 9, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_CIPHER,
   {32, 16, 0, 1},
   {},
   {},
   {"AES-256"}},
  {"TWOFISH",
   "Twofish",
   NULL,
   AlgType::SymmetricCipher,
   {{10, 10, 0, SPEC_RFC9580}, {}},
   G_TWOFISH,
   B_BOTAN,
   Policy::Default,
   true,
   0,
   CAP_CIPHER,
   {32, 16},
   {},
   {0, 0, 0, 0, true},
   {}},
  {"CAMELLIA128",
   "Camellia-128",
   NULL,
   AlgType::SymmetricCipher,
   {{11, 11, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_CIPHER,
   {16, 16},
   {},
   {},
   {"CAMELLIA-128"}},
  {"CAMELLIA192",
   "Camellia-192",
   NULL,
   AlgType::SymmetricCipher,
   {{12, 12, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_CIPHER,
   {24, 16},
   {},
   {},
   {"CAMELLIA-192"}},
  {"CAMELLIA256",
   "Camellia-256",
   NULL,
   AlgType::SymmetricCipher,
   {{13, 13, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_CIPHER,
   {32, 16},
   {},
   {},
   {"CAMELLIA-256"}},
  {"SM4",
   "SM4",
   NULL,
   AlgType::SymmetricCipher,
   {{105, 105, 0, SPEC_SM_EXT}, {}},
   G_SM2,
   B_SM,
   Policy::Default,
   true,
   0,
   CAP_CIPHER,
   {16, 16},
   {},
   {0, 0, 0, 0, true},
   {}},
  /* ------------------------------ Hashes ---------------------------- */
  {"MD5",
   NULL,
   NULL,
   AlgType::Hash,
   {{1, 1, 0, SPEC_RFC9580_DEPR}, {}},
   0,
   B_ALL,
   Policy::Insecure,
   true,
   0,
   CAP_HASH,
   {0, 0, 16},
   {},
   {0, 1325376000, 0, 0, true},
   {},
   StrengthFacts{0, 0, 0, true}},
  {"SHA1",
   NULL,
   NULL,
   AlgType::Hash,
   {{2, 2, 0, SPEC_RFC9580_DEPR}, {}},
   0,
   B_ALL,
   Policy::Insecure,
   true,
   0,
   CAP_HASH,
   {0, 0, 20},
   {},
   {0, 0, 1547856000, 1705629600, true},
   {"SHA", "SHA-1"},
   StrengthFacts{0, 79}},
  {"RIPEMD160",
   NULL,
   NULL,
   AlgType::Hash,
   {{3, 3, 0, SPEC_RFC9580_DEPR}, {}},
   G_RIPEMD160,
   B_ALL,
   Policy::Insecure,
   true,
   0,
   CAP_HASH,
   {0, 0, 20},
   {},
   {GateCryptoRefresh, 1705629600, 0, 0, true},
   {"RIPEMD-160"}},
  {"SHA224",
   NULL,
   NULL,
   AlgType::Hash,
   {{11, 11, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_HASH,
   {0, 0, 28, 4},
   {},
   {},
   {"SHA-224"}},
  {"SHA256",
   NULL,
   NULL,
   AlgType::Hash,
   {{8, 8, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_HASH,
   {0, 0, 32, 1},
   {},
   {},
   {"SHA-256"}},
  {"SHA384",
   NULL,
   NULL,
   AlgType::Hash,
   {{9, 9, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_HASH,
   {0, 0, 48, 2},
   {},
   {},
   {"SHA-384"}},
  {"SHA512",
   NULL,
   NULL,
   AlgType::Hash,
   {{10, 10, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_HASH,
   {0, 0, 64, 3},
   {},
   {},
   {"SHA-512"}},
  {"SHA3-256",
   NULL,
   NULL,
   AlgType::Hash,
   {{12, 12, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_HASH,
   {0, 0, 32},
   {},
   {},
   {}},
  {"SHA3-512",
   NULL,
   NULL,
   AlgType::Hash,
   {{14, 14, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_HASH,
   {0, 0, 64},
   {},
   {},
   {}},
  {"SM3",
   NULL,
   NULL,
   AlgType::Hash,
   {{105, 105, 0, SPEC_SM_EXT}, {}},
   G_SM2,
   B_SM,
   Policy::Default,
   true,
   0,
   CAP_HASH,
   {0, 0, 32},
   {},
   {0, 0, 0, 0, true},
   {}},
  /* ------------------- Public-key (signature-capable) ---------------- */
  {"RSA",
   "RSA (Encrypt or Sign)",
   "RSA (Encrypt or Sign)",
   AlgType::PublicKey,
   {{1, 1, KF_SIGN_CERT_AUTH_ENC, SPEC_RFC9580},
    {2, 2, KF_ENCRYPT, SPEC_RFC9580_LEGACY, "RSA (Encrypt-Only)", "RSA Encrypt-Only"},
    {3, 3, KF_SIGN, SPEC_RFC9580_LEGACY, "RSA (Sign-Only)", "RSA Sign-Only"},
    {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_SIGN_ENC,
   {0, 0, 0, 1},
   {3072, 1024, 4096, 0, 0, KF_SIGN_CERT, KF_ENCRYPT},
   {},
   {}},
  {"DSA",
   NULL,
   NULL,
   AlgType::PublicKey,
   {{17, 17, KF_SIGN_CERT_AUTH, SPEC_RFC9580_DEPR}, {}},
   0,
   B_ALL,
   Policy::Deprecated,
   false,
   0,
   CAP_SIGN,
   {},
   {2048, 1024, 3072, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {}},
  {"ECDSA",
   NULL,
   NULL,
   AlgType::PublicKey,
   {{19, 19, KF_SIGN_CERT_AUTH, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {}},
  {"EDDSA",
   "EdDSA",
   "EdDSA",
   AlgType::PublicKey,
   {{22, 22, KF_SIGN_CERT_AUTH, SPEC_RFC9580_LEGACY}, {}},
   0,
   B_ALL,
   Policy::Deprecated,
   true,
   0,
   CAP_SIGN,
   {},
   {0, 0, 0, PGP_CURVE_ED25519, 0, KF_SIGN_CERT, KF_SIGN},
   {0, 0, 0, 0, true},
   {}},
  {"ED25519",
   "Ed25519",
   NULL,
   AlgType::PublicKey,
   {{27, 27, KF_SIGN_CERT_AUTH, SPEC_RFC9580}, {}},
   G_REFRESH,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_SIGN,
   {},
   {0, 0, 0, PGP_CURVE_ED25519, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {}},
  {"ED448",
   "Ed448",
   NULL,
   AlgType::PublicKey,
   {{28, 28, KF_SIGN_CERT_AUTH, SPEC_RFC9580}, {}},
   G_REFRESH,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_SIGN,
   {},
   {0, 0, 0, C_ED448, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {}},
  {"SM2",
   NULL,
   NULL,
   AlgType::PublicKey,
   {{99, 99, KF_SIGN_CERT_AUTH_ENC, SPEC_SM_EXT}, {}},
   G_SM2,
   B_SM,
   Policy::Default,
   true,
   0,
   CAP_SIGN_ENC,
   {},
   {0, 0, 0, PGP_CURVE_SM2_P_256, PGP_HASH_SM3, KF_SIGN_CERT, KF_ENCRYPT},
   {0, 0, 0, 0, true},
   {}},
  /* The persistent symmetric algorithm both signs and encrypts; like RSA it
   * is represented by a single PublicKey row. Its OpenPGP algorithm ID is 0,
   * a special placeholder that has no public key representation. */
  {"Persistent Symmetric",
   "Persistent Symmetric (algorithm ID 0)",
   NULL,
   AlgType::PublicKey,
   {{0, PGP_PKA_PERSISTENT_SYMMETRIC, KF_PSK, SPEC_PSK}, {}},
   G_PSK,
   B_ALL,
   Policy::Default,
   true,
   0,
   CAP_PSK,
   {},
   {256, 0, 0, 0, 0, KF_PSK, KF_PSK},
   {0, 0, 0, 0, true},
   {},
   StrengthFacts{256}},
  {"ML-DSA-65+ED25519",
   "ML-DSA-65 + Ed25519",
   NULL,
   AlgType::PublicKey,
   {{30, 30, KF_SIGN_CERT_AUTH, SPEC_RFC9980_MLDSA}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 128}},
  {"ML-DSA-87+ED448",
   "ML-DSA-87 + Ed448",
   NULL,
   AlgType::PublicKey,
   {{31, 31, KF_SIGN_CERT_AUTH, SPEC_RFC9980_MLDSA}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 224}},
  {"SLH-DSA-SHAKE-128s",
   NULL,
   NULL,
   AlgType::PublicKey,
   {{32, 32, KF_SIGN_CERT_AUTH, SPEC_RFC9980}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   1,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {}},
  {"SLH-DSA-SHAKE-128f",
   NULL,
   NULL,
   AlgType::PublicKey,
   {{33, 33, KF_SIGN_CERT_AUTH, SPEC_RFC9980}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   1,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {}},
  {"SLH-DSA-SHAKE-256s",
   NULL,
   NULL,
   AlgType::PublicKey,
   {{34, 34, KF_SIGN_CERT_AUTH, SPEC_RFC9980}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {}},
  {"ML-DSA-65+ECDSA-P384",
   "ML-DSA-65 + NIST P-384",
   NULL,
   AlgType::PublicKey,
   {{41, 41, KF_SIGN_CERT_AUTH, SPEC_ID_BP_COMP}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 192}},
  {"ML-DSA-87+ECDSA-P521",
   "ML-DSA-87 + NIST P-521",
   NULL,
   AlgType::PublicKey,
   {{42, 42, KF_SIGN_CERT_AUTH, SPEC_ID_BP_COMP}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 256}},
  {"ML-DSA-65+ECDSA-BP384",
   "ML-DSA-65 + brainpoolP384r1",
   NULL,
   AlgType::PublicKey,
   {{43, 43, KF_SIGN_CERT_AUTH, SPEC_ID_BP_COMP}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 192}},
  {"ML-DSA-87+ECDSA-BP512",
   "ML-DSA-87 + brainpoolP512r1",
   NULL,
   AlgType::PublicKey,
   {{44, 44, KF_SIGN_CERT_AUTH, SPEC_ID_BP_COMP}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5,
   CAP_SIGN,
   {},
   {0, 0, 0, 0, 0, KF_SIGN_CERT, KF_SIGN},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 256}},
  /* --------------- Public-key (encryption / key establishment) ------- */
  {"ELGAMAL",
   "Elgamal (Encrypt-Only)",
   "Elgamal (Encrypt-Only)",
   AlgType::Kem,
   {{16, 16, KF_ENCRYPT, SPEC_RFC9580_DEPR},
    {20, 20, 0, SPEC_RFC9580_LEGACY, "Elgamal", "Elgamal"},
    {}},
   0,
   B_ALL,
   Policy::Deprecated,
   true,
   0,
   CAP_KEM_PKE,
   {},
   {2048, 1024, 4096, 0, 0, KF_ENCRYPT, KF_ENCRYPT},
   {0, 0, 0, 0, true},
   {}},
  {"ECDH",
   NULL,
   NULL,
   AlgType::Kem,
   {{18, 18, KF_ENCRYPT, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_KEM,
   {},
   {0, 0, 0, 0, 0, KF_ENCRYPT, KF_ENCRYPT},
   {},
   {}},
  {"X25519",
   NULL,
   NULL,
   AlgType::Kem,
   {{25, 25, KF_ENCRYPT, SPEC_RFC9580}, {}},
   G_REFRESH,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_KEM,
   {},
   {0, 0, 0, PGP_CURVE_25519, 0, KF_ENCRYPT, KF_ENCRYPT},
   {},
   {}},
  {"X448",
   NULL,
   NULL,
   AlgType::Kem,
   {{26, 26, KF_ENCRYPT, SPEC_RFC9580}, {}},
   G_REFRESH,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_KEM,
   {},
   {0, 0, 0, C_448, 0, KF_ENCRYPT, KF_ENCRYPT},
   {},
   {}},
  {"ML-KEM-768+X25519",
   "ML-KEM-768 + X25519",
   NULL,
   AlgType::Kem,
   {{35, 35, KF_ENCRYPT, SPEC_RFC9980}, {}},
   G_PQC,
   B_NO_PQC,
   Policy::Default,
   false,
   3,
   CAP_KEM,
   {},
   {0, 0, 0, 0, 0, KF_ENCRYPT, KF_ENCRYPT},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 128}},
  {"ML-KEM-1024+X448",
   "ML-KEM-1024 + X448",
   NULL,
   AlgType::Kem,
   {{36, 36, KF_ENCRYPT, SPEC_RFC9980}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5,
   CAP_KEM,
   {},
   {0, 0, 0, 0, 0, KF_ENCRYPT, KF_ENCRYPT},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 224}},
  {"ML-KEM-768+ECDH-P384",
   "ML-KEM-768 + NIST P-384",
   NULL,
   AlgType::Kem,
   {{37, 37, KF_ENCRYPT, SPEC_ID_BP_COMP}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3,
   CAP_KEM,
   {},
   {0, 0, 0, 0, 0, KF_ENCRYPT, KF_ENCRYPT},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 192}},
  {"ML-KEM-1024+ECDH-P521",
   "ML-KEM-1024 + NIST P-521",
   NULL,
   AlgType::Kem,
   {{38, 38, KF_ENCRYPT, SPEC_ID_BP_COMP}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5,
   CAP_KEM,
   {},
   {0, 0, 0, 0, 0, KF_ENCRYPT, KF_ENCRYPT},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 256}},
  {"ML-KEM-768+ECDH-BP384",
   "ML-KEM-768 + brainpoolP384r1",
   NULL,
   AlgType::Kem,
   {{39, 39, KF_ENCRYPT, SPEC_ID_BP_COMP}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   3,
   CAP_KEM,
   {},
   {0, 0, 0, 0, 0, KF_ENCRYPT, KF_ENCRYPT},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 192}},
  {"ML-KEM-1024+ECDH-BP512",
   "ML-KEM-1024 + brainpoolP512r1",
   NULL,
   AlgType::Kem,
   {{40, 40, KF_ENCRYPT, SPEC_ID_BP_COMP}, {}},
   G_PQC_REFRESH,
   B_NO_PQC,
   Policy::Default,
   false,
   5,
   CAP_KEM,
   {},
   {0, 0, 0, 0, 0, KF_ENCRYPT, KF_ENCRYPT},
   {},
   {},
   StrengthFacts{0, 0, 0, false, 256}},
  /* ------------------------------- AEAD ------------------------------ */
  {"None",
   NULL,
   NULL,
   AlgType::Aead,
   {{0, 0, 0, SPEC_RFC9580}, {}},
   0,
   B_ALL,
   Policy::Default,
   false,
   0,
   0,
   {},
   {},
   {},
   {}},
  {"EAX",
   NULL,
   NULL,
   AlgType::Aead,
   {{1, 1, 0, SPEC_RFC9580}, {}},
   G_AEAD_EAX,
   B_BOTAN,
   Policy::Default,
   false,
   0,
   CAP_AEAD,
   {0, 0, 0, 0, 3},
   {},
   {},
   {}},
  {"OCB",
   NULL,
   NULL,
   AlgType::Aead,
   {{2, 2, 0, SPEC_RFC9580}, {}},
   G_AEAD_OCB,
   B_NO_PQC,
   Policy::Default,
   false,
   0,
   CAP_AEAD,
   {0, 0, 0, 1, 1},
   {},
   {},
   {}},
  {"GCM",
   NULL,
   NULL,
   AlgType::Aead,
   {{3, 3, 0, SPEC_RFC9580}, {}},
   G_AEAD_GCM,
   B_ALL,
   Policy::Default,
   false,
   0,
   CAP_AEAD,
   {0, 0, 0, 0, 2},
   {},
   {},
   {}},
};

static const size_t REGISTRY_SIZE = sizeof(REGISTRY) / sizeof(REGISTRY[0]);

static bool
name_eq(const char *a, const char *b)
{
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        char ca = *a;
        char cb = *b;
        if ((ca >= 'A') && (ca <= 'Z')) {
            ca = (char) (ca - 'A' + 'a');
        }
        if ((cb >= 'A') && (cb <= 'Z')) {
            cb = (char) (cb - 'A' + 'a');
        }
        if (ca != cb) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

bool
is_public_key(AlgType type)
{
    return (type == AlgType::PublicKey) || (type == AlgType::Kem);
}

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

const AlgInfo *
find_by_name(AlgType type, const char *name)
{
    if (!name) {
        return NULL;
    }
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        if ((REGISTRY[i].type == type) && name_eq(REGISTRY[i].name, name)) {
            return &REGISTRY[i];
        }
    }
    return NULL;
}

const AlgInfo *
find_pk_by_name(const char *name)
{
    if (!name) {
        return NULL;
    }
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        if (is_public_key(REGISTRY[i].type) && name_eq(REGISTRY[i].name, name)) {
            return &REGISTRY[i];
        }
    }
    return NULL;
}

const SpecCode *
find_code(const AlgInfo &info, unsigned id)
{
    for (size_t c = 0; c < MAX_CODES && info.codes[c].spec; c++) {
        if (info.codes[c].id == id) {
            return &info.codes[c];
        }
    }
    return NULL;
}

const AlgInfo *
find_by_id(AlgType type, unsigned id)
{
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        if ((REGISTRY[i].type == type) && find_code(REGISTRY[i], id)) {
            return &REGISTRY[i];
        }
    }
    return NULL;
}

const AlgInfo *
find_pk_by_id(unsigned id)
{
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        if (is_public_key(REGISTRY[i].type) && find_code(REGISTRY[i], id)) {
            return &REGISTRY[i];
        }
    }
    return NULL;
}

unsigned
primary_id(const AlgInfo &info)
{
    return info.codes[0].id;
}

const char *
name_by_id(AlgType type, unsigned id)
{
    const AlgInfo *info = find_by_id(type, id);
    return info ? info->name : NULL;
}

const char *
pk_name_by_id(unsigned id)
{
    const AlgInfo *info = find_pk_by_id(id);
    return info ? info->name : NULL;
}

const char *
display_name(AlgType type, unsigned id)
{
    const AlgInfo *info = find_by_id(type, id);
    if (!info) {
        return NULL;
    }
    const SpecCode *code = find_code(*info, id);
    if (code && code->display) {
        return code->display;
    }
    return info->display ? info->display : info->name;
}

const char *
pk_display_name(unsigned id)
{
    const AlgInfo *info = find_pk_by_id(id);
    if (!info) {
        return NULL;
    }
    const SpecCode *code = find_code(*info, id);
    if (code && code->display) {
        return code->display;
    }
    return info->display ? info->display : info->name;
}

const char *
keygen_label(AlgType type, unsigned id)
{
    const AlgInfo *info = find_by_id(type, id);
    if (!info) {
        return NULL;
    }
    const SpecCode *code = find_code(*info, id);
    if (code && code->label) {
        return code->label;
    }
    return info->label ? info->label : info->name;
}

const char *
pk_keygen_label(unsigned id)
{
    const AlgInfo *info = find_pk_by_id(id);
    if (!info) {
        return NULL;
    }
    const SpecCode *code = find_code(*info, id);
    if (code && code->label) {
        return code->label;
    }
    return info->label ? info->label : info->name;
}

uint32_t
key_flags_by_id(AlgType type, unsigned id)
{
    const AlgInfo *info = find_by_id(type, id);
    if (!info) {
        return 0;
    }
    const SpecCode *code = find_code(*info, id);
    return code ? code->key_flags : 0;
}

uint32_t
pk_key_flags_by_id(unsigned id)
{
    const AlgInfo *info = find_pk_by_id(id);
    if (!info) {
        return 0;
    }
    const SpecCode *code = find_code(*info, id);
    return code ? code->key_flags : 0;
}

bool
is_available_id(AlgType type, unsigned id)
{
    const AlgInfo *info = find_by_id(type, id);
    return info && is_available(*info);
}

const char *
canonical_alias(const char *alias)
{
    if (!alias) {
        return NULL;
    }
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        for (size_t a = 0; a < MAX_ALIASES && REGISTRY[i].aliases[a]; a++) {
            if (name_eq(REGISTRY[i].aliases[a], alias)) {
                return REGISTRY[i].name;
            }
        }
    }
    return NULL;
}

unsigned
default_algorithm_id(AlgType type)
{
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        if ((REGISTRY[i].type == type) && (REGISTRY[i].params.default_rank == 1)) {
            return primary_id(REGISTRY[i]);
        }
    }
    return 0;
}

size_t
default_algorithm_ids(AlgType type, unsigned *ids, size_t max_ids)
{
    if (!ids || !max_ids) {
        return 0;
    }
    size_t   count = 0;
    unsigned last_rank = 0;
    while (count < max_ids) {
        unsigned best_rank = 0xffffffffu;
        unsigned best_id = 0;
        for (size_t i = 0; i < REGISTRY_SIZE; i++) {
            if (REGISTRY[i].type != type) {
                continue;
            }
            unsigned rank = REGISTRY[i].params.default_rank;
            if (rank && (rank > last_rank) && (rank < best_rank)) {
                best_rank = rank;
                best_id = primary_id(REGISTRY[i]);
            }
        }
        if (best_rank == 0xffffffffu) {
            break;
        }
        ids[count++] = best_id;
        last_rank = best_rank;
    }
    return count;
}

unsigned
fallback_algorithm_id(AlgType type, unsigned fallback)
{
    unsigned best_rank = 0xffffffffu;
    unsigned best_id = fallback;
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        if (REGISTRY[i].type != type) {
            continue;
        }
        unsigned rank = REGISTRY[i].params.fallback_rank;
        if (rank && (rank < best_rank) && is_available(REGISTRY[i])) {
            best_rank = rank;
            best_id = primary_id(REGISTRY[i]);
        }
    }
    return best_id;
}

static const KeygenDefaults *
pk_keygen_defaults(unsigned pk_id)
{
    const AlgInfo *info = find_pk_by_id(pk_id);
    return (info && (primary_id(*info) == pk_id)) ? &info->keygen : NULL;
}

int
keygen_default_bits(unsigned pk_id)
{
    const KeygenDefaults *k = pk_keygen_defaults(pk_id);
    return k ? (int) k->default_bits : 0;
}

int
keygen_min_bits(unsigned pk_id)
{
    const KeygenDefaults *k = pk_keygen_defaults(pk_id);
    return k ? (int) k->min_bits : 0;
}

int
keygen_max_bits(unsigned pk_id)
{
    const KeygenDefaults *k = pk_keygen_defaults(pk_id);
    return k ? (int) k->max_bits : 0;
}

int
keygen_default_curve(unsigned pk_id)
{
    const KeygenDefaults *k = pk_keygen_defaults(pk_id);
    return k ? (int) k->default_curve : 0;
}

int
keygen_default_hash(unsigned pk_id)
{
    const KeygenDefaults *k = pk_keygen_defaults(pk_id);
    return k ? (int) k->default_hash : 0;
}

int
keygen_primary_flags(unsigned pk_id)
{
    const KeygenDefaults *k = pk_keygen_defaults(pk_id);
    return k ? (int) k->primary_flags : 0;
}

int
keygen_subkey_flags(unsigned pk_id)
{
    const KeygenDefaults *k = pk_keygen_defaults(pk_id);
    return k ? (int) k->subkey_flags : 0;
}

pgp_hash_alg_t
default_hash_alg(void)
{
    return static_cast<pgp_hash_alg_t>(default_algorithm_id(AlgType::Hash));
}

pgp_symm_alg_t
default_symm_alg(void)
{
    return static_cast<pgp_symm_alg_t>(default_algorithm_id(AlgType::SymmetricCipher));
}

pgp_aead_alg_t
default_aead_alg(void)
{
    return static_cast<pgp_aead_alg_t>(default_algorithm_id(AlgType::Aead));
}

pgp_pubkey_alg_t
default_pubkey_alg(void)
{
    return static_cast<pgp_pubkey_alg_t>(default_algorithm_id(AlgType::PublicKey));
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

static const struct {
    uint8_t     bit;
    const char *name;
} CAPABILITY_NAMES[] = {
  {CapSign, "sign"},
  {CapEncrypt, "encrypt"},
  {CapWrap, "wrap"},
  {CapKdf, "kdf"},
  {CapHash, "hash"},
  {CapAead, "aead"},
};

static nlohmann::ordered_json
params_json(const AlgInfo &info)
{
    nlohmann::ordered_json params = nlohmann::ordered_json::object();
    if (info.params.key_size) {
        params["keySize"] = info.params.key_size;
    }
    if (info.params.block_size) {
        params["blockSize"] = info.params.block_size;
    }
    if (info.params.hash_size) {
        params["hashSize"] = info.params.hash_size;
    }
    if (info.params.default_rank) {
        params["defaultRank"] = info.params.default_rank;
    }
    if (info.params.fallback_rank) {
        params["fallbackRank"] = info.params.fallback_rank;
    }
    if (info.keygen.default_bits) {
        params["defaultBits"] = info.keygen.default_bits;
    }
    if (info.keygen.min_bits) {
        params["minBits"] = info.keygen.min_bits;
    }
    if (info.keygen.max_bits) {
        params["maxBits"] = info.keygen.max_bits;
    }
    if (info.keygen.default_curve) {
        params["defaultCurve"] = info.keygen.default_curve;
    }
    if (info.keygen.default_hash) {
        const char *name = name_by_id(AlgType::Hash, info.keygen.default_hash);
        params["defaultHash"] = name ? name : "";
    }
    return params;
}

std::string
dump_json(void)
{
    nlohmann::ordered_json doc;
    doc["rnpVersion"] = rnp_version_string();
    doc["backend"] = rnp_backend_string();
    doc["backendVersion"] = rnp_backend_version();
#if defined(RNP_FIPS_MODE)
    doc["fipsMode"] = true;
#else
    doc["fipsMode"] = false;
#endif
    /* Runtime OpenSSL FIPS provider boundary, separate from the compile-time
     * ENABLE_FIPS_MODE switch above. */
    size_t provider_available = 0;
    size_t provider_active = 0;
    if (rnp_get_fips_provider_status(&provider_available, &provider_active) == RNP_SUCCESS) {
        nlohmann::ordered_json provider;
        provider["available"] = provider_available != 0;
        provider["active"] = provider_active != 0;
        doc["fipsProvider"] = std::move(provider);
    }
    nlohmann::ordered_json algs = nlohmann::ordered_json::array();
    for (size_t i = 0; i < REGISTRY_SIZE; i++) {
        const AlgInfo &        info = REGISTRY[i];
        nlohmann::ordered_json row;
        row["name"] = info.name;
        const char *display = display_name(info.type, primary_id(info));
        row["displayName"] = display ? display : info.name;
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
        nlohmann::ordered_json capabilities = nlohmann::ordered_json::array();
        for (const auto &cap : CAPABILITY_NAMES) {
            if (info.capabilities & cap.bit) {
                capabilities.push_back(cap.name);
            }
        }
        row["capabilities"] = capabilities;
        row["parameters"] = params_json(info);
        algs.push_back(row);
    }
    nlohmann::ordered_json    profiles = nlohmann::ordered_json::array();
    size_t                    profile_count = 0;
    const BuiltinProfileSpec *specs = builtin_profiles(&profile_count);
    for (size_t i = 0; i < profile_count; i++) {
        const auto &           spec = specs[i];
        nlohmann::ordered_json row;
        row["name"] = spec.name;
        nlohmann::ordered_json aliases = nlohmann::ordered_json::array();
        for (const char *const *alias = spec.aliases; *alias; alias++) {
            aliases.push_back(*alias);
        }
        row["aliases"] = aliases;
        const BuiltinProfileSpec *base = builtin_profile_by_id(spec.base);
        if (base) {
            row["base"] = base->name;
        } else {
            row["base"] = nullptr;
        }
        nlohmann::ordered_json usage = nlohmann::ordered_json::array();
        if (spec.usage & ProfileUsageEncrypt) {
            usage.push_back("encrypt");
        }
        if (spec.usage & ProfileUsageGenerateKey) {
            usage.push_back("generate-key");
        }
        if (spec.usage & ProfileUsageUpdateKey) {
            usage.push_back("update-key");
        }
        row["usage"] = usage;
        profiles.push_back(row);
    }
    doc["securityProfiles"] = profiles;
    doc["algorithms"] = algs;
    return doc.dump(2);
}

} // namespace registry
} // namespace rnp
