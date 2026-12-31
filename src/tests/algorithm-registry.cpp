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
 *  @brief Registry-consistency and projection tests: the algorithm registry
 *  must agree with every consumer that is derived from it (the FFI capability
 *  report and name lookups, key capabilities and defaults, the security-policy
 *  defaults, dump names and cipher/hash parameters), in both directions.
 *  This is the CI check that fails when a compiled-in algorithm is missing
 *  from the registry, when a registry entry claims an algorithm the build does
 *  not support, or when a consumer drifts from the registry.
 */

#include <algorithm>
#include <gtest/gtest.h>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
#include <rnp/rnp.h>
#include "crypto/alg_registry.h"
#include "crypto/hash.hpp"
#include "crypto/symmetric.h"
#include "defaults.h"
#include "rnp_tests.h"
#include "support.h"
#include "librepgp/stream-ctx.h"
#include "key.hpp"
#include "ffi-priv-types.h"
#include "ffi-operations.h"
#include "key_material.hpp"
#include "keygen.hpp"

using rnp::registry::AlgInfo;
using rnp::registry::AlgType;
using rnp::registry::Capability;
using rnp::registry::SpecCode;

static const char *
feature_type_for(rnp::registry::AlgType type)
{
    switch (type) {
    case rnp::registry::AlgType::SymmetricCipher:
        return RNP_FEATURE_SYMM_ALG;
    case rnp::registry::AlgType::Hash:
        return RNP_FEATURE_HASH_ALG;
    case rnp::registry::AlgType::PublicKey:
    case rnp::registry::AlgType::Kem:
        return RNP_FEATURE_PK_ALG;
    case rnp::registry::AlgType::Aead:
        return RNP_FEATURE_AEAD_ALG;
    }
    return NULL;
}

static void
ffi_features(const char *type, std::set<std::string> &names)
{
    char *result = NULL;
    assert_rnp_success(rnp_supported_features(type, &result));
    assert_non_null(result);
    auto json = nlohmann::ordered_json::parse(result);
    for (auto &entry : json) {
        names.insert(entry.get<std::string>());
    }
    rnp_buffer_destroy(result);
}

static size_t
code_count(const AlgInfo &info)
{
    size_t count = 0;
    while (count < rnp::registry::MAX_CODES && info.codes[count].spec) {
        count++;
    }
    return count;
}

/* Registry invariant: the table is well-formed on its own terms. */
TEST_F(rnp_tests, test_algorithm_registry_table_sane)
{
    size_t         count = 0;
    const AlgInfo *algs = rnp::registry::algorithms(&count);
    assert_non_null(algs);
    assert_greater_than((int) count, 0);

    std::set<std::string>                  names;
    std::set<std::string>                  aliases;
    std::set<std::pair<AlgType, unsigned>> codes;
    std::set<std::pair<AlgType, unsigned>> ids;
    std::map<AlgType, std::set<unsigned>>  default_ranks;
    std::map<AlgType, std::set<unsigned>>  fallback_ranks;

    for (size_t i = 0; i < count; i++) {
        const AlgInfo &info = algs[i];
        /* names are non-empty and unique */
        assert_true(info.name && *info.name);
        assert_true(names.insert(info.name).second) << "duplicate name: " << info.name;
        /* every row resolves a non-empty display name and keygen label */
        assert_non_null(
          rnp::registry::display_name(info.type, rnp::registry::primary_id(info)));
        assert_non_null(
          rnp::registry::keygen_label(info.type, rnp::registry::primary_id(info)));
        /* aliases are non-empty, unique and do not shadow canonical names */
        for (size_t a = 0; a < rnp::registry::MAX_ALIASES && info.aliases[a]; a++) {
            assert_true(*info.aliases[a]) << info.name;
            assert_true(aliases.insert(info.aliases[a]).second)
              << "duplicate alias: " << info.aliases[a];
            assert_null(rnp::registry::find_by_name(info.type, info.aliases[a]))
              << "alias shadows canonical name: " << info.aliases[a];
        }
        /* every row has at least one OpenPGP code point with a spec reference */
        assert_non_null(info.codes[0].spec);
        assert_true(code_count(info) >= 1);
        for (size_t c = 0; c < rnp::registry::MAX_CODES && info.codes[c].spec; c++) {
            const SpecCode &code = info.codes[c];
            assert_true(codes.insert({info.type, code.code}).second)
              << "duplicate code point " << (int) code.code << " for " << info.name;
            assert_true(ids.insert({info.type, code.id}).second)
              << "duplicate internal id " << (int) code.id << " for " << info.name;
            /* the lookup helpers find every code through either identifier */
            assert_true(rnp::registry::find_by_id(info.type, code.id) == &info) << info.name;
            assert_string_equal(rnp::registry::name_by_id(info.type, code.id), info.name);
            assert_non_null(rnp::registry::display_name(info.type, code.id));
            assert_non_null(rnp::registry::keygen_label(info.type, code.id));
            /* quantum-resistant rows are gated on PQC */
            if (info.quantum_level > 0) {
                assert_true(info.gates & rnp::registry::GatePQC) << info.name;
                assert_true(info.quantum_level == 1 || info.quantum_level == 3 ||
                            info.quantum_level == 5)
                  << info.name;
            }
            /* RFC 9980 vs Internet-Draft code points stay distinct per the docs */
            const char *spec = code.spec;
            if (strstr(spec, "RFC 9980")) {
                assert_true(code.code >= 30 && code.code <= 36) << info.name;
            }
            if (strstr(spec, "Internet-Draft")) {
                assert_true(code.code >= 37 && code.code <= 44) << info.name;
            }
            /* key-usage flags belong to the public-key rows only */
            if (rnp::registry::is_public_key(info.type)) {
                const uint32_t valid = PGP_KF_CERTIFY | PGP_KF_SIGN | PGP_KF_ENCRYPT_COMMS |
                                       PGP_KF_ENCRYPT_STORAGE | PGP_KF_SPLIT | PGP_KF_AUTH |
                                       PGP_KF_SHARED;
                assert_true((code.key_flags & ~valid) == 0) << info.name;
            } else {
                assert_int_equal(code.key_flags, 0) << info.name;
            }
        }

        /* role capability invariants */
        switch (info.type) {
        case AlgType::SymmetricCipher:
            assert_true(info.capabilities & rnp::registry::CapEncrypt) << info.name;
            assert_true(info.capabilities & rnp::registry::CapWrap) << info.name;
            assert_true(info.params.key_size > 0) << info.name;
            assert_true(info.params.block_size > 0) << info.name;
            assert_int_equal(info.params.hash_size, 0) << info.name;
            break;
        case AlgType::Hash:
            assert_int_equal(info.capabilities, rnp::registry::CapHash) << info.name;
            assert_true(info.params.hash_size > 0) << info.name;
            assert_int_equal(info.params.key_size, 0) << info.name;
            assert_int_equal(info.params.block_size, 0) << info.name;
            break;
        case AlgType::Aead:
            if (strcmp(info.name, "None") == 0) {
                assert_int_equal(info.capabilities, 0);
            } else {
                assert_int_equal(info.capabilities, rnp::registry::CapAead) << info.name;
            }
            break;
        case AlgType::PublicKey:
        case AlgType::Kem: {
            bool can_sign = false;
            bool can_encrypt = false;
            for (size_t c = 0; c < code_count(info); c++) {
                if (info.codes[c].key_flags & (PGP_KF_SIGN | PGP_KF_CERTIFY)) {
                    can_sign = true;
                }
                if (info.codes[c].key_flags & PGP_KF_ENCRYPT) {
                    can_encrypt = true;
                }
            }
            assert_int_equal((info.capabilities & rnp::registry::CapSign) != 0, can_sign)
              << info.name;
            if (info.type == AlgType::Kem) {
                can_encrypt = true;
            }
            assert_int_equal((info.capabilities & rnp::registry::CapEncrypt) != 0, can_encrypt)
              << info.name;
            break;
        }
        }

        /* default and fallback ranks are unique, starting at 1 per type */
        if (info.params.default_rank) {
            assert_true(default_ranks[info.type].insert(info.params.default_rank).second)
              << info.name;
        }
        if (info.params.fallback_rank) {
            assert_true(fallback_ranks[info.type].insert(info.params.fallback_rank).second)
              << info.name;
        }

        /* key-generation bounds are ordered and contain the default */
        if (info.keygen.min_bits && info.keygen.max_bits) {
            assert_true(info.keygen.min_bits <= info.keygen.max_bits) << info.name;
        }
        if (info.keygen.default_bits) {
            if (info.keygen.min_bits) {
                assert_true(info.keygen.default_bits >= info.keygen.min_bits) << info.name;
            }
            if (info.keygen.max_bits) {
                assert_true(info.keygen.default_bits <= info.keygen.max_bits) << info.name;
            }
        }
        if (info.keygen.default_curve) {
            /* ED448/X448 keep fixed curve ids when ENABLE_CRYPTO_REFRESH is off,
             * where pgp_curve_t omits them and PGP_CURVE_MAX stops before them. */
            const int max_curve_id = std::max<int>(PGP_CURVE_MAX, 13);
            assert_true(info.keygen.default_curve > 0 &&
                        info.keygen.default_curve < max_curve_id)
              << info.name;
        }

        /* policy seeds are consistent with the static policy metadata */
        if (info.seeds.insecure_from || info.seeds.insecure_data_from ||
            info.seeds.insecure_key_from) {
            assert_true(info.policy == rnp::registry::Policy::Insecure) << info.name;
        }
        if (info.policy == rnp::registry::Policy::Insecure) {
            assert_true(info.seeds.insecure_from || info.seeds.insecure_data_from ||
                        info.seeds.insecure_key_from)
              << info.name;
        }
        if (info.seeds.fips_disabled) {
            assert_true(info.fips_prohibited) << info.name;
        }
        const uint32_t all_gates =
          rnp::registry::GateSM2 | rnp::registry::GateIDEA | rnp::registry::GateTwofish |
          rnp::registry::GateRipeMD160 | rnp::registry::GateBlowfish |
          rnp::registry::GateCast5 | rnp::registry::GateBrainpool | rnp::registry::GateAead |
          rnp::registry::GateAeadEax | rnp::registry::GateAeadOcb |
          rnp::registry::GateAeadGcm | rnp::registry::GateCryptoRefresh |
          rnp::registry::GatePQC | rnp::registry::GatePersistentSymmetricKeys;
        assert_int_equal(info.gates & ~all_gates, 0) << info.name;
        assert_int_equal(info.seeds.gates & ~all_gates, 0) << info.name;
    }

    /* rank sequences are contiguous starting from 1 */
    for (auto &pair : default_ranks) {
        unsigned expected = 1;
        for (unsigned rank : pair.second) {
            assert_int_equal(rank, expected++);
        }
    }
    for (auto &pair : fallback_ranks) {
        unsigned expected = 1;
        for (unsigned rank : pair.second) {
            assert_int_equal(rank, expected++);
        }
    }
}

/* Bidirectional check against the runtime capability reports:
 * 1. every algorithm the FFI reports as compiled in is in the registry and
 *    the registry marks it available for this build (no missing entries);
 * 2. every registry row marked available is reported by the FFI (no false
 *    claims). */
TEST_F(rnp_tests, test_algorithm_registry_consistency)
{
    size_t         count = 0;
    const AlgInfo *algs = rnp::registry::algorithms(&count);

    /* collect the FFI feature lists once */
    std::map<std::string, std::set<std::string>> ffi;
    ffi_features(RNP_FEATURE_SYMM_ALG, ffi[RNP_FEATURE_SYMM_ALG]);
    ffi_features(RNP_FEATURE_HASH_ALG, ffi[RNP_FEATURE_HASH_ALG]);
    ffi_features(RNP_FEATURE_PK_ALG, ffi[RNP_FEATURE_PK_ALG]);
    ffi_features(RNP_FEATURE_AEAD_ALG, ffi[RNP_FEATURE_AEAD_ALG]);

    /* 1. registry coverage of compiled-in algorithms */
    for (const auto &pair : ffi) {
        for (const auto &name : pair.second) {
            const AlgInfo *info = rnp::registry::find(name.c_str());
            assert_non_null(info)
              << "compiled-in algorithm missing from the registry: " << name;
            if (!info) {
                continue;
            }
            assert_true(rnp::registry::is_available(*info))
              << "registry entry for compiled-in algorithm " << name
              << " claims the build does not support it";
            const char *ftype = feature_type_for(info->type);
            assert_string_equal(ftype, pair.first.c_str()) << name;
        }
    }

    /* 2. no registry row claims availability the build does not have, and the
     * per-name support query agrees with the same availability */
    std::map<std::string, std::set<std::string>> expected;
    for (size_t i = 0; i < count; i++) {
        const AlgInfo &info = algs[i];
        const char *   ftype = feature_type_for(info.type);
        assert_non_null(ftype) << info.name;
        bool supported = false;
        assert_rnp_success(rnp_supports_feature(ftype, info.name, &supported));
        assert_int_equal(supported, rnp::registry::is_available(info)) << info.name;
        if (!rnp::registry::is_available(info)) {
            continue;
        }
        expected[ftype].insert(info.name);
        assert_true(ffi[ftype].count(info.name))
          << "registry entry " << info.name
          << " claims availability but the FFI does not report it";
    }
    /* the full feature lists contain exactly the available rows */
    for (const auto &pair : expected) {
        assert_true(ffi[pair.first] == pair.second) << pair.first;
    }
    /* unknown names are tolerated and reported as unsupported */
    for (const auto &pair : ffi) {
        bool supported = true;
        assert_rnp_success(
          rnp_supports_feature(pair.first.c_str(), "NoSuchAlgorithm", &supported));
        assert_false(supported);
    }
}

/* The machine-readable capability dump is valid JSON with the expected shape. */
TEST_F(rnp_tests, test_algorithm_registry_capabilities_dump)
{
    std::string dump = rnp::registry::dump_json();
    auto        doc = nlohmann::ordered_json::parse(dump);
    assert_true(doc.contains("rnpVersion"));
    assert_true(doc.contains("backend"));
    assert_true(doc.contains("backendVersion"));
    assert_true(doc.contains("fipsMode"));
    assert_true(doc["fipsMode"].is_boolean());
#if defined(RNP_FIPS_MODE)
    assert_true(doc["fipsMode"].get<bool>());
#else
    assert_false(doc["fipsMode"].get<bool>());
#endif
    assert_true(doc.contains("fipsProvider"));
    assert_true(doc["fipsProvider"].is_object());
    assert_true(doc["fipsProvider"].contains("available"));
    assert_true(doc["fipsProvider"].contains("active"));
    {
        size_t available = 99;
        size_t active = 99;
        assert_rnp_success(rnp_get_fips_provider_status(&available, &active));
        assert_int_equal(doc["fipsProvider"]["available"].get<bool>(), available != 0);
        assert_int_equal(doc["fipsProvider"]["active"].get<bool>(), active != 0);
    }
    assert_true(doc.contains("algorithms"));
    assert_true(doc["algorithms"].is_array());

    size_t count = 0;
    rnp::registry::algorithms(&count);
    assert_int_equal(doc["algorithms"].size(), count);

    for (auto &row : doc["algorithms"]) {
        assert_true(row.contains("name"));
        assert_true(row.contains("displayName"));
        assert_true(row.contains("type"));
        assert_true(row.contains("openpgp"));
        assert_true(row.contains("available"));
        assert_true(row.contains("backends"));
        assert_true(row.contains("gates"));
        assert_true(row.contains("policy"));
        assert_true(row.contains("fipsProhibited"));
        assert_true(row.contains("nistQuantumSecurityLevel"));
        assert_true(row.contains("capabilities"));
        assert_true(row.contains("parameters"));
        const AlgInfo *info = rnp::registry::find(row["name"].get<std::string>().c_str());
        assert_non_null(info);
        assert_int_equal(row["available"].get<bool>(), rnp::registry::is_available(*info));
        assert_string_equal(
          row["displayName"].get<std::string>().c_str(),
          rnp::registry::display_name(info->type, rnp::registry::primary_id(*info)));
        /* capabilities array matches the row capability bits */
        std::set<std::string> caps;
        for (auto &cap : row["capabilities"]) {
            caps.insert(cap.get<std::string>());
        }
        assert_int_equal(caps.count("sign") != 0,
                         (info->capabilities & Capability::CapSign) != 0);
        assert_int_equal(caps.count("encrypt") != 0,
                         (info->capabilities & Capability::CapEncrypt) != 0);
        assert_int_equal(caps.count("wrap") != 0,
                         (info->capabilities & Capability::CapWrap) != 0);
        assert_int_equal(caps.count("kdf") != 0,
                         (info->capabilities & Capability::CapKdf) != 0);
        assert_int_equal(caps.count("hash") != 0,
                         (info->capabilities & Capability::CapHash) != 0);
        assert_int_equal(caps.count("aead") != 0,
                         (info->capabilities & Capability::CapAead) != 0);
        if (info->params.key_size) {
            assert_int_equal(row["parameters"]["keySize"].get<int>(), info->params.key_size);
        }
        if (info->params.block_size) {
            assert_int_equal(row["parameters"]["blockSize"].get<int>(),
                             info->params.block_size);
        }
        if (info->params.hash_size) {
            assert_int_equal(row["parameters"]["hashSize"].get<int>(), info->params.hash_size);
        }
        if (info->keygen.default_bits) {
            assert_int_equal(row["parameters"]["defaultBits"].get<int>(),
                             info->keygen.default_bits);
        }
        /* backend label is one of the three known backends */
        std::string backend = doc["backend"].get<std::string>();
        assert_true(backend == "Botan" || backend == "OpenSSL" || backend == "LibreSSL");
    }
}

/* Names, aliases and display names are distinct and unknown identifiers are
 * tolerated by every lookup helper. */
TEST_F(rnp_tests, test_algorithm_registry_names)
{
    /* canonical name vs display name vs wire/internal identity */
    assert_string_equal(rnp::registry::name_by_id(AlgType::SymmetricCipher, PGP_SA_AES_128),
                        "AES128");
    assert_string_equal(rnp::registry::display_name(AlgType::SymmetricCipher, PGP_SA_AES_128),
                        "AES-128");
    assert_string_equal(
      rnp::registry::display_name(AlgType::SymmetricCipher, PGP_SA_TRIPLEDES), "TripleDES");
    assert_string_equal(rnp::registry::display_name(AlgType::SymmetricCipher, PGP_SA_SM4),
                        "SM4");
    assert_string_equal(rnp::registry::display_name(AlgType::Hash, PGP_HASH_SHA3_256),
                        "SHA3-256");
    assert_string_equal(rnp::registry::display_name(AlgType::Aead, PGP_AEAD_OCB), "OCB");

    /* alias ids share the canonical FFI name but keep their dump display name */
    assert_string_equal(rnp::registry::pk_name_by_id(PGP_PKA_RSA), "RSA");
    assert_string_equal(rnp::registry::pk_name_by_id(PGP_PKA_RSA_ENCRYPT_ONLY), "RSA");
    assert_string_equal(rnp::registry::pk_name_by_id(PGP_PKA_RSA_SIGN_ONLY), "RSA");
    assert_string_equal(rnp::registry::pk_name_by_id(PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN),
                        "ELGAMAL");
    assert_string_equal(rnp::registry::pk_display_name(PGP_PKA_RSA), "RSA (Encrypt or Sign)");
    assert_string_equal(rnp::registry::pk_display_name(PGP_PKA_RSA_ENCRYPT_ONLY),
                        "RSA (Encrypt-Only)");
    assert_string_equal(rnp::registry::pk_display_name(PGP_PKA_RSA_SIGN_ONLY),
                        "RSA (Sign-Only)");
    assert_string_equal(rnp::registry::pk_display_name(PGP_PKA_ELGAMAL),
                        "Elgamal (Encrypt-Only)");
    assert_string_equal(rnp::registry::pk_display_name(PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN),
                        "Elgamal");
#if defined(ENABLE_CRYPTO_REFRESH)
    assert_string_equal(rnp::registry::pk_display_name(PGP_PKA_ED25519), "Ed25519");
    assert_string_equal(rnp::registry::pk_keygen_label(PGP_PKA_ED25519), "ED25519");
#endif
    assert_string_equal(rnp::registry::pk_keygen_label(PGP_PKA_RSA), "RSA (Encrypt or Sign)");
    assert_string_equal(rnp::registry::pk_keygen_label(PGP_PKA_RSA_ENCRYPT_ONLY),
                        "RSA Encrypt-Only");
    assert_string_equal(rnp::registry::pk_keygen_label(PGP_PKA_EDDSA), "EdDSA");

    /* persistent symmetric keys separate the wire id (0) from the internal id (200) */
    const AlgInfo *psk =
      rnp::registry::find_by_name(AlgType::PublicKey, "Persistent Symmetric");
    assert_non_null(psk);
    if (psk) {
        assert_int_equal(psk->codes[0].code, 0);
        assert_int_equal(psk->codes[0].id, PGP_PKA_PERSISTENT_SYMMETRIC);
        assert_int_equal(rnp::registry::primary_id(*psk), PGP_PKA_PERSISTENT_SYMMETRIC);
        assert_string_equal(rnp::registry::pk_display_name(psk->codes[0].id),
                            "Persistent Symmetric (algorithm ID 0)");
        assert_string_equal(rnp::registry::pk_keygen_label(psk->codes[0].id),
                            "Persistent Symmetric");
    }

    /* command-line aliases resolve to the canonical FFI names */
    assert_string_equal(rnp::registry::canonical_alias("3DES"), "TRIPLEDES");
    assert_string_equal(rnp::registry::canonical_alias("3-DES"), "TRIPLEDES");
    assert_string_equal(rnp::registry::canonical_alias("aes-128"), "AES128");
    assert_string_equal(rnp::registry::canonical_alias("AES"), "AES128");
    assert_string_equal(rnp::registry::canonical_alias("CAST-5"), "CAST5");
    assert_string_equal(rnp::registry::canonical_alias("SHA-256"), "SHA256");
    assert_string_equal(rnp::registry::canonical_alias("RIPEMD-160"), "RIPEMD160");
    assert_null(rnp::registry::canonical_alias("no-such-alias"));
    assert_null(rnp::registry::canonical_alias(NULL));

    /* unknown identifiers are tolerated everywhere */
    assert_null(rnp::registry::find(NULL));
    assert_null(rnp::registry::find_by_name(AlgType::Hash, "NoSuchAlgorithm"));
    assert_null(rnp::registry::find_pk_by_name("NoSuchAlgorithm"));
    assert_null(rnp::registry::find_by_id(AlgType::Hash, 250));
    assert_null(rnp::registry::find_pk_by_id(250));
    assert_null(rnp::registry::find_by_name(AlgType::Hash, NULL));
    assert_null(rnp::registry::name_by_id(AlgType::SymmetricCipher, 250));
    assert_null(rnp::registry::pk_name_by_id(250));
    assert_null(rnp::registry::display_name(AlgType::Aead, 250));
    assert_null(rnp::registry::pk_display_name(250));
    assert_null(rnp::registry::keygen_label(AlgType::PublicKey, 250));
    assert_null(rnp::registry::pk_keygen_label(250));
    assert_int_equal(rnp::registry::key_flags_by_id(AlgType::PublicKey, 250), 0);
    assert_int_equal(rnp::registry::pk_key_flags_by_id(250), 0);
    assert_false(rnp::registry::is_available_id(AlgType::Hash, 250));
    assert_int_equal(rnp::registry::keygen_default_bits(250), 0);
}

/* Hash sizes, cipher sizes, key capabilities and key-generation defaults are
 * the same facts as the registry rows. */
TEST_F(rnp_tests, test_algorithm_registry_key_projection)
{
    size_t         count = 0;
    const AlgInfo *algs = rnp::registry::algorithms(&count);

    for (size_t i = 0; i < count; i++) {
        const AlgInfo &info = algs[i];
        for (size_t c = 0; c < code_count(info); c++) {
            const SpecCode &code = info.codes[c];
            switch (info.type) {
            case AlgType::Hash:
                assert_int_equal((int) rnp::Hash::alg(info.name), (int) code.id);
                assert_string_equal(rnp::Hash::name(static_cast<pgp_hash_alg_t>(code.id)),
                                    info.name);
                assert_int_equal((int) rnp::Hash::size(static_cast<pgp_hash_alg_t>(code.id)),
                                 (int) info.params.hash_size);
                break;
            case AlgType::SymmetricCipher:
                assert_int_equal((int) pgp_key_size(static_cast<pgp_symm_alg_t>(code.id)),
                                 (int) info.params.key_size);
                assert_int_equal((int) pgp_block_size(static_cast<pgp_symm_alg_t>(code.id)),
                                 (int) info.params.block_size);
                break;
            case AlgType::PublicKey:
            case AlgType::Kem:
                assert_int_equal(
                  (int) pgp_pk_alg_capabilities(static_cast<pgp_pubkey_alg_t>(code.id)),
                  (int) code.key_flags)
                  << info.name;
                assert_int_equal((int) rnp::ffi::KeygenRequest::default_key_flags(
                                   static_cast<pgp_pubkey_alg_t>(code.id), false),
                                 rnp::registry::keygen_primary_flags(code.id))
                  << info.name;
                assert_int_equal((int) rnp::ffi::KeygenRequest::default_key_flags(
                                   static_cast<pgp_pubkey_alg_t>(code.id), true),
                                 rnp::registry::keygen_subkey_flags(code.id))
                  << info.name;
                break;
            case AlgType::Aead:
                break;
            }
        }
    }

    /* unknown identifiers */
    assert_true(rnp::Hash::alg("NoSuchHash") == PGP_HASH_UNKNOWN);
    assert_null(rnp::Hash::name(PGP_HASH_UNKNOWN));
    assert_int_equal(rnp::Hash::size(PGP_HASH_UNKNOWN), 0);
    assert_int_equal((int) pgp_key_size(PGP_SA_UNKNOWN), 0);
    assert_int_equal((int) pgp_block_size(PGP_SA_UNKNOWN), 0);
    assert_int_equal((int) pgp_pk_alg_capabilities(static_cast<pgp_pubkey_alg_t>(250)),
                     (int) PGP_KF_NONE);

    /* fixed legacy capability behaviour */
    assert_int_equal((int) pgp_pk_alg_capabilities(PGP_PKA_RSA),
                     (int) (PGP_KF_SIGN | PGP_KF_CERTIFY | PGP_KF_AUTH | PGP_KF_ENCRYPT));
    assert_int_equal((int) pgp_pk_alg_capabilities(PGP_PKA_RSA_SIGN_ONLY), (int) PGP_KF_SIGN);
    assert_int_equal((int) pgp_pk_alg_capabilities(PGP_PKA_RSA_ENCRYPT_ONLY),
                     (int) PGP_KF_ENCRYPT);
    assert_int_equal((int) pgp_pk_alg_capabilities(PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN),
                     (int) PGP_KF_NONE);
    assert_int_equal((int) rnp::ffi::KeygenRequest::default_key_flags(PGP_PKA_RSA, false),
                     (int) (PGP_KF_SIGN | PGP_KF_CERTIFY));
    assert_int_equal((int) rnp::ffi::KeygenRequest::default_key_flags(PGP_PKA_RSA, true),
                     (int) PGP_KF_ENCRYPT);
    assert_int_equal((int) rnp::ffi::KeygenRequest::default_key_flags(PGP_PKA_DSA, true),
                     (int) PGP_KF_SIGN);
    assert_int_equal((int) rnp::ffi::KeygenRequest::default_key_flags(PGP_PKA_ECDH, true),
                     (int) PGP_KF_ENCRYPT);
    assert_int_equal(
      (int) rnp::ffi::KeygenRequest::default_key_flags(PGP_PKA_RSA_SIGN_ONLY, false),
      (int) PGP_KF_NONE);
    assert_int_equal(
      (int) rnp::ffi::KeygenRequest::default_key_flags(PGP_PKA_RSA_ENCRYPT_ONLY, false),
      (int) PGP_KF_NONE);
    assert_int_equal(
      (int) rnp::ffi::KeygenRequest::default_key_flags(PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN, false),
      (int) PGP_KF_NONE);

    /* key parameter defaults for every compiled-in public-key algorithm */
    for (size_t i = 0; i < count; i++) {
        const AlgInfo &info = algs[i];
        if (!rnp::registry::is_public_key(info.type) || !rnp::registry::is_available(info)) {
            continue;
        }
        unsigned                        id = rnp::registry::primary_id(info);
        std::unique_ptr<pgp::KeyParams> params;
        ASSERT_NO_THROW(params = pgp::KeyParams::create(static_cast<pgp_pubkey_alg_t>(id)));
        assert_non_null(params.get());
        if (!params) {
            continue;
        }
        if (!info.keygen.default_curve) {
            int bits = rnp::registry::keygen_default_bits(id);
            if (bits) {
                assert_int_equal(params->bits(), (size_t) bits) << info.name;
            }
        } else {
            auto *ecc = dynamic_cast<const pgp::ECCKeyParams *>(params.get());
            assert_non_null(ecc) << info.name;
            if (ecc) {
                assert_int_equal((int) ecc->curve(), (int) info.keygen.default_curve)
                  << info.name;
            }
        }
    }

    /* default algorithm selections */
    assert_true(rnp::registry::default_hash_alg() == PGP_HASH_SHA256);
    assert_true(rnp::registry::default_symm_alg() == PGP_SA_AES_256);
    assert_true(rnp::registry::default_aead_alg() == PGP_AEAD_OCB);
    assert_true(rnp::registry::default_pubkey_alg() == PGP_PKA_RSA);
    assert_true(DEFAULT_PK_ALG == PGP_PKA_RSA);

    unsigned ids[8];
    size_t   n = rnp::registry::default_algorithm_ids(
      AlgType::SymmetricCipher, ids, sizeof(ids) / sizeof(ids[0]));
    assert_int_equal(n, 3);
    assert_true(ids[0] == PGP_SA_AES_256);
    assert_true(ids[1] == PGP_SA_AES_192);
    assert_true(ids[2] == PGP_SA_AES_128);

    n = rnp::registry::default_algorithm_ids(AlgType::Hash, ids, sizeof(ids) / sizeof(ids[0]));
    assert_int_equal(n, 4);
    assert_true(ids[0] == PGP_HASH_SHA256);
    assert_true(ids[1] == PGP_HASH_SHA384);
    assert_true(ids[2] == PGP_HASH_SHA512);
    assert_true(ids[3] == PGP_HASH_SHA224);

    n = rnp::registry::default_algorithm_ids(AlgType::Aead, ids, sizeof(ids) / sizeof(ids[0]));
    assert_int_equal(n, 1);
    assert_true(ids[0] == PGP_AEAD_OCB);

    /* user-preference defaults agree with the registry ranks */
    rnp::UserPrefs prefs;
    prefs.check_defaults(PGP_V4, PGP_PKA_RSA);
    assert_int_equal(prefs.symm_algs.size(), 3);
    if (prefs.symm_algs.size() == 3) {
        assert_true(prefs.symm_algs[0] == PGP_SA_AES_256);
        assert_true(prefs.symm_algs[1] == PGP_SA_AES_192);
        assert_true(prefs.symm_algs[2] == PGP_SA_AES_128);
    }
    assert_int_equal(prefs.hash_algs.size(), 4);
    if (prefs.hash_algs.size() == 4) {
        assert_true(prefs.hash_algs[0] == PGP_HASH_SHA256);
        assert_true(prefs.hash_algs[1] == PGP_HASH_SHA384);
        assert_true(prefs.hash_algs[2] == PGP_HASH_SHA512);
        assert_true(prefs.hash_algs[3] == PGP_HASH_SHA224);
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    rnp::UserPrefs v6prefs;
    v6prefs.check_defaults(PGP_V6, PGP_PKA_RSA);
    assert_int_equal(v6prefs.aead_prefs.size(), 6);
    for (size_t i = 0; i + 1 < v6prefs.aead_prefs.size(); i += 2) {
        assert_true(v6prefs.aead_prefs[i + 1] == PGP_AEAD_OCB);
    }
#endif

    /* keygen defaults agree with the registry */
    rnp::KeygenParams rsa(PGP_PKA_RSA, global_ctx);
    rsa.check_defaults();
    assert_true(rsa.hash() == PGP_HASH_SHA256);
    assert_int_equal((int) rsa.key_params().bits(), 3072);
    assert_int_equal(DEFAULT_RSA_NUMBITS, 3072);
    assert_int_equal(DSA_DEFAULT_P_BITLEN, 2048);
    assert_int_equal(DEFAULT_ELGAMAL_NUMBITS, 2048);
}

/* The default security profile is seeded from the registry rows; runtime
 * action/time/override behaviour stays in the profile. */
TEST_F(rnp_tests, test_algorithm_registry_policy_seeds)
{
    size_t         count = 0;
    const AlgInfo *algs = rnp::registry::algorithms(&count);
    const uint32_t gates = rnp::registry::enabled_gates();
    const auto &   rules = global_ctx.profile.rules();

    /* Default-profile rows added by the security policy v2 that are not
     * seeded from registry rows: historical legacy-use warn rules for SHA-1
     * (verify-data + verify-key), MD5 and RIPEMD-160; the v6 digest strength
     * rule; the MDC-less integrity rule; the legacy S2K KDF hash rules; and
     * the key-usage strength thresholds shared with `rnpkeys --audit`. */
#if defined(ENABLE_CRYPTO_REFRESH)
    const size_t ripemd_rules = 1;
#else
    const size_t ripemd_rules = 0;
#endif
    const size_t policy_v2_rules = 2 /* SHA-1 historical */ + 2 /* MD5 historical */ +
                                   2 * ripemd_rules /* RIPEMD-160 historical */ +
                                   1 /* v6 digest strength */ + 1 /* MDC-less integrity */ +
                                   2 + ripemd_rules /* S2K KDF hashes */ +
                                   13 /* key-usage strength thresholds */;
#if defined(RNP_FIPS_MODE)
    const size_t fips_disabled_rules = 15;  /* seeds.fips_disabled rows */
    const size_t fips_s2k_rules = 4;        /* Disabled S2K mechanism rows */
    const size_t fips_transition_rules = 9; /* NIST transition rows */
#else
    const size_t fips_disabled_rules = 0;
    const size_t fips_s2k_rules = 0;
    const size_t fips_transition_rules = 0;
#endif

    size_t expected = policy_v2_rules + fips_s2k_rules + fips_transition_rules;
    for (size_t i = 0; i < count; i++) {
        const AlgInfo &info = algs[i];
        if (info.type == AlgType::Aead) {
            continue;
        }
        if ((info.seeds.gates & ~gates) == 0) {
            expected += (info.seeds.insecure_from ? 1 : 0) +
                        (info.seeds.insecure_data_from ? 1 : 0) +
                        (info.seeds.insecure_key_from ? 1 : 0);
        }
        /* Action-aware default-profile rules. */
        if (strcmp(info.name, RNP_ALGNAME_SHA1) == 0) {
            expected += 2; /* SignData + SignKey */
        }
        if ((strcmp(info.name, RNP_ALGNAME_RSA) == 0) ||
            (strcmp(info.name, RNP_ALGNAME_ELGAMAL) == 0)) {
            expected += code_count(info); /* Encrypt */
        }
#if defined(RNP_FIPS_MODE)
        if (info.seeds.fips_disabled) {
            expected += code_count(info);
        }
#endif
    }
    assert_int_equal(rules.size(), expected);
    /* Pin the shipped rule count independently of the seed traversal:
     * 2 SHA-1 verify rules + MD5 + 4 legacy ciphers + optional RIPEMD-160,
     * the policy v2 rows, plus the FIPS-mode rows (15 Disabled algorithm rules,
     * 4 Disabled S2K rules and the 9 NIST transition rules) when that mode is
     * compiled in. */
    assert_int_equal(rules.size(),
                     3 + 4 + ripemd_rules + 2 /* SHA1 signing */ +
                       5 /* RSA + ELGAMAL codes */ + policy_v2_rules + fips_disabled_rules +
                       fips_s2k_rules + fips_transition_rules);

    auto has_rule = [&rules](rnp::FeatureType    type,
                             int                 feature,
                             rnp::SecurityLevel  level,
                             uint64_t            from,
                             rnp::SecurityAction action) {
        for (const auto &rule : rules) {
            if ((rule.type == type) && (rule.feature == feature) && (rule.level == level) &&
                (rule.from == from) && (rule.action == action)) {
                return true;
            }
        }
        return false;
    };

    for (size_t i = 0; i < count; i++) {
        const AlgInfo &info = algs[i];
        if (info.type == AlgType::Aead) {
            continue;
        }
        rnp::FeatureType ftype;
        switch (info.type) {
        case AlgType::Hash:
            ftype = rnp::FeatureType::Hash;
            break;
        case AlgType::SymmetricCipher:
            ftype = rnp::FeatureType::Cipher;
            break;
        default:
            ftype = rnp::FeatureType::PublicKey;
            break;
        }
        if ((info.seeds.gates & ~gates) == 0) {
            int id = static_cast<int>(rnp::registry::primary_id(info));
            if (info.seeds.insecure_from) {
                const rnp::SecurityAction action = (info.type == AlgType::SymmetricCipher) ?
                                                     rnp::SecurityAction::Encrypt :
                                                     rnp::SecurityAction::Any;
                assert_true(has_rule(
                  ftype, id, rnp::SecurityLevel::Insecure, info.seeds.insecure_from, action))
                  << info.name;
            }
            if (info.seeds.insecure_data_from) {
                assert_true(has_rule(ftype,
                                     id,
                                     rnp::SecurityLevel::Insecure,
                                     info.seeds.insecure_data_from,
                                     rnp::SecurityAction::VerifyData))
                  << info.name;
            }
            if (info.seeds.insecure_key_from) {
                assert_true(has_rule(ftype,
                                     id,
                                     rnp::SecurityLevel::Insecure,
                                     info.seeds.insecure_key_from,
                                     rnp::SecurityAction::VerifyKey))
                  << info.name;
            }
        }
#if defined(RNP_FIPS_MODE)
        if (info.seeds.fips_disabled) {
            for (size_t c = 0; c < code_count(info); c++) {
                assert_true(has_rule(ftype,
                                     static_cast<int>(info.codes[c].id),
                                     rnp::SecurityLevel::Disabled,
                                     0,
                                     rnp::SecurityAction::Any))
                  << info.name;
            }
        }
#endif
    }

    /* Action-aware default rules. */
    assert_true(has_rule(rnp::FeatureType::Hash,
                         PGP_HASH_SHA1,
                         rnp::SecurityLevel::Insecure,
                         1547856000,
                         rnp::SecurityAction::SignData));
    assert_true(has_rule(rnp::FeatureType::Hash,
                         PGP_HASH_SHA1,
                         rnp::SecurityLevel::Insecure,
                         1705629600,
                         rnp::SecurityAction::SignKey));
    for (int feature : {PGP_PKA_RSA,
                        PGP_PKA_RSA_ENCRYPT_ONLY,
                        PGP_PKA_RSA_SIGN_ONLY,
                        PGP_PKA_ELGAMAL,
                        PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN}) {
        assert_true(has_rule(rnp::FeatureType::PublicKey,
                             feature,
                             rnp::SecurityLevel::Insecure,
                             0,
                             rnp::SecurityAction::Encrypt));
    }

    /* Runtime policy remains independent of the seed data: an override added
     * to the profile is honoured (and can be removed) without touching the
     * registry. */
    rnp::SecurityRule override_rule(rnp::FeatureType::Hash,
                                    PGP_HASH_MD5,
                                    rnp::SecurityLevel::Default,
                                    0,
                                    rnp::SecurityAction::Any);
    override_rule.override = true;
    global_ctx.profile.add_rule(override_rule);
    assert_true(global_ctx.profile.has_rule(rnp::FeatureType::Hash, PGP_HASH_MD5, 0));
    assert_int_equal(
      global_ctx.profile.get_rule(rnp::FeatureType::Hash, PGP_HASH_MD5, 0).override, true);
    assert_true(global_ctx.profile.del_rule(override_rule));
    /* The registry metadata is unchanged. */
    assert_true(rnp::registry::find("MD5")->policy == rnp::registry::Policy::Insecure);
}
