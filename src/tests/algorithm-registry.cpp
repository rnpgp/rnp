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
 *  @brief Registry-consistency tests: the algorithm registry must agree with
 *  the compiled-in capabilities that the FFI reports, in both directions.
 *  This is the CI check that fails when a compiled-in algorithm is missing
 *  from the registry, or when a registry entry claims an algorithm the build
 *  does not support.
 */

#include <gtest/gtest.h>
#include <map>
#include <set>
#include <string>
#include <nlohmann/json.hpp>
#include <rnp/rnp.h>
#include "crypto/alg_registry.h"
#include "rnp_tests.h"
#include "support.h"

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

/* Registry invariant: the table is well-formed on its own terms. */
TEST_F(rnp_tests, test_algorithm_registry_table_sane)
{
    size_t                        count = 0;
    const rnp::registry::AlgInfo *algs = rnp::registry::algorithms(&count);
    assert_non_null(algs);
    assert_greater_than((int) count, 0);

    std::set<std::string>                                 names;
    std::set<std::pair<rnp::registry::AlgType, unsigned>> codes;
    for (size_t i = 0; i < count; i++) {
        const rnp::registry::AlgInfo &info = algs[i];
        /* names are non-empty and unique */
        assert_true(info.name && *info.name);
        assert_true(names.insert(info.name).second) << "duplicate name: " << info.name;
        /* every row has at least one OpenPGP code point with a spec reference */
        assert_non_null(info.codes[0].spec);
        for (size_t c = 0; c < rnp::registry::MAX_CODES && info.codes[c].spec; c++) {
            assert_true(codes.insert({info.type, info.codes[c].code}).second)
              << "duplicate code point " << (int) info.codes[c].code << " for " << info.name;
            /* quantum-resistant rows are gated on PQC */
            if (info.quantum_level > 0) {
                assert_true(info.gates & rnp::registry::GatePQC) << info.name;
                assert_true(info.quantum_level == 1 || info.quantum_level == 3 ||
                            info.quantum_level == 5)
                  << info.name;
            }
            /* RFC 9980 vs Internet-Draft code points stay distinct per the docs */
            const char *spec = info.codes[c].spec;
            if (strstr(spec, "RFC 9980")) {
                assert_true(info.codes[c].code >= 30 && info.codes[c].code <= 36) << info.name;
            }
            if (strstr(spec, "Internet-Draft")) {
                assert_true(info.codes[c].code >= 37 && info.codes[c].code <= 44) << info.name;
            }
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
    size_t                        count = 0;
    const rnp::registry::AlgInfo *algs = rnp::registry::algorithms(&count);

    /* collect the FFI feature lists once */
    std::map<std::string, std::set<std::string>> ffi;
    ffi_features(RNP_FEATURE_SYMM_ALG, ffi[RNP_FEATURE_SYMM_ALG]);
    ffi_features(RNP_FEATURE_HASH_ALG, ffi[RNP_FEATURE_HASH_ALG]);
    ffi_features(RNP_FEATURE_PK_ALG, ffi[RNP_FEATURE_PK_ALG]);
    ffi_features(RNP_FEATURE_AEAD_ALG, ffi[RNP_FEATURE_AEAD_ALG]);

    /* 1. registry coverage of compiled-in algorithms */
    for (const auto &pair : ffi) {
        for (const auto &name : pair.second) {
            const rnp::registry::AlgInfo *info = rnp::registry::find(name.c_str());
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

    /* 2. no registry row claims availability the build does not have */
    for (size_t i = 0; i < count; i++) {
        const rnp::registry::AlgInfo &info = algs[i];
        if (!rnp::registry::is_available(info)) {
            continue;
        }
        const char *ftype = feature_type_for(info.type);
        assert_non_null(ftype) << info.name;
        assert_true(ffi[ftype].count(info.name))
          << "registry entry " << info.name
          << " claims availability but the FFI does not report it";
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
    assert_true(doc.contains("algorithms"));
    assert_true(doc["algorithms"].is_array());

    size_t count = 0;
    rnp::registry::algorithms(&count);
    assert_int_equal(doc["algorithms"].size(), count);

    for (auto &row : doc["algorithms"]) {
        assert_true(row.contains("name"));
        assert_true(row.contains("type"));
        assert_true(row.contains("openpgp"));
        assert_true(row.contains("available"));
        assert_true(row.contains("backends"));
        assert_true(row.contains("gates"));
        assert_true(row.contains("policy"));
        assert_true(row.contains("fipsProhibited"));
        assert_true(row.contains("nistQuantumSecurityLevel"));
        const rnp::registry::AlgInfo *info =
          rnp::registry::find(row["name"].get<std::string>().c_str());
        assert_non_null(info);
        assert_int_equal(row["available"].get<bool>(), rnp::registry::is_available(*info));
        /* backend label is one of the three known backends */
        std::string backend = doc["backend"].get<std::string>();
        assert_true(backend == "Botan" || backend == "OpenSSL" || backend == "LibreSSL");
    }
}
