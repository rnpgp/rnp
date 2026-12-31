/*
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

#include <rnp/rnp.h>
#include "rnp_tests.h"
#include "support.h"
#include "env-utils.h"
#include "librekey/key_store_cache.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

const uint64_t PERF_TIME = 1700000000;

#define PERF_TRY(expr)                                              \
    do {                                                            \
        rnp_result_t _perf_res = (expr);                            \
        if (_perf_res != RNP_SUCCESS) {                             \
            ADD_FAILURE() << #expr << " failed with " << _perf_res; \
            return false;                                           \
        }                                                           \
    } while (0)

double
now_ms()
{
    using namespace std::chrono;
    return duration<double, std::milli>(steady_clock::now().time_since_epoch()).count();
}

size_t
env_size(const char *name, size_t fallback, size_t minimum, size_t maximum)
{
    std::string val;
    if (!rnp::getenv_utf8(name, val) || val.empty()) {
        return fallback;
    }
    char *    end = nullptr;
    long long parsed = std::strtoll(val.c_str(), &end, 10);
    if (!end || (*end != '\0') || (parsed < (long long) minimum)) {
        return fallback;
    }
    return std::min((size_t) parsed, maximum);
}

bool
save_keys_to_file(rnp_ffi_t ffi, const std::string &path, uint32_t flags)
{
    rnp_output_t out = NULL;
    PERF_TRY(rnp_output_to_file(&out, path.c_str(), RNP_OUTPUT_FILE_OVERWRITE));
    rnp_result_t ret = rnp_save_keys(ffi, "GPG", out, flags);
    rnp_output_destroy(out);
    if (ret != RNP_SUCCESS) {
        ADD_FAILURE() << "rnp_save_keys failed with " << ret;
        return false;
    }
    return true;
}

bool
load_keys_from_file(rnp_ffi_t ffi, const std::string &path, uint32_t flags)
{
    rnp_input_t input = NULL;
    PERF_TRY(rnp_input_from_path(&input, path.c_str()));
    rnp_result_t ret = rnp_load_keys(ffi, "GPG", input, flags);
    rnp_input_destroy(input);
    if (ret != RNP_SUCCESS) {
        ADD_FAILURE() << "rnp_load_keys(" << path << ") failed with " << ret;
        return false;
    }
    return true;
}

/* Generate a synthetic public keyring with `n` cross-certified keys.
 *
 * Each key has a primary EdDSA key, `uid_count` user IDs and one Curve25519
 * encryption subkey. Every primary key is certified by the next primary key
 * (cyclically), so each user ID has a self-certification and a third-party
 * certification.
 */
bool
build_synthetic_keyring(const std::string &       pub_path,
                        const std::string &       sec_path,
                        size_t                    n,
                        size_t                    uid_count,
                        std::vector<std::string> &primary_fps,
                        std::vector<std::string> &primary_uids,
                        double &                  gen_ms)
{
    if (n < 2) {
        return false;
    }
    double    start = now_ms();
    rnp_ffi_t ffi = NULL;
    PERF_TRY(rnp_ffi_create(&ffi, "GPG", "GPG"));
    PERF_TRY(rnp_set_timestamp(ffi, PERF_TIME));
    std::vector<rnp_key_handle_t> keys;
    keys.reserve(n);
    for (size_t idx = 0; idx < n; idx++) {
        std::string uid =
          "perf-" + std::to_string(idx) + " <perf-" + std::to_string(idx) + "@rnp.test>";
        rnp_op_generate_t op = NULL;
        if (rnp_op_generate_create(&op, ffi, "EDDSA") != RNP_SUCCESS) {
            goto fail;
        }
        if (rnp_op_generate_set_userid(op, uid.c_str()) ||
            rnp_op_generate_add_usage(op, "certify") ||
            rnp_op_generate_add_usage(op, "sign") || rnp_op_generate_set_expiration(op, 0) ||
            rnp_op_generate_execute(op)) {
            rnp_op_generate_destroy(op);
            goto fail;
        }
        rnp_key_handle_t key = NULL;
        if (rnp_op_generate_get_key(op, &key)) {
            rnp_op_generate_destroy(op);
            goto fail;
        }
        rnp_op_generate_destroy(op);
        keys.push_back(key);
        primary_uids.push_back(uid);
        for (size_t u = 1; u < uid_count; u++) {
            std::string alt = "perf-" + std::to_string(idx) + "-uid" + std::to_string(u) +
                              " <perf-" + std::to_string(idx) + "-uid" + std::to_string(u) +
                              "@rnp.test>";
            if (rnp_key_add_uid(key, alt.c_str(), "SHA256", 0, 0, false) != RNP_SUCCESS) {
                goto fail;
            }
        }
        rnp_op_generate_t subop = NULL;
        if (rnp_op_generate_subkey_create(&subop, ffi, key, "ECDH") ||
            rnp_op_generate_set_curve(subop, "Curve25519") ||
            rnp_op_generate_add_usage(subop, "encrypt") ||
            rnp_op_generate_set_expiration(subop, 0) || rnp_op_generate_execute(subop)) {
            if (subop) {
                rnp_op_generate_destroy(subop);
            }
            goto fail;
        }
        rnp_key_handle_t sub = NULL;
        if (rnp_op_generate_get_key(subop, &sub)) {
            rnp_op_generate_destroy(subop);
            goto fail;
        }
        rnp_op_generate_destroy(subop);
        rnp_key_handle_destroy(sub);
        char *fp = NULL;
        if (rnp_key_get_fprint(key, &fp)) {
            goto fail;
        }
        primary_fps.emplace_back(fp);
        rnp_buffer_destroy(fp);
    }
    /* Cross-certify every key with the next key's primary key. */
    for (size_t idx = 0; idx < n; idx++) {
        rnp_key_handle_t       signer = keys[(idx + 1) % n];
        rnp_uid_handle_t       uid_handle = NULL;
        rnp_signature_handle_t sig = NULL;
        if (rnp_key_get_uid_handle_at(keys[idx], 0, &uid_handle) ||
            rnp_key_certification_create(signer, uid_handle, NULL, &sig) ||
            rnp_key_signature_sign(sig)) {
            if (uid_handle) {
                rnp_uid_handle_destroy(uid_handle);
            }
            if (sig) {
                rnp_signature_handle_destroy(sig);
            }
            goto fail;
        }
        rnp_signature_handle_destroy(sig);
        rnp_uid_handle_destroy(uid_handle);
    }
    if (!save_keys_to_file(ffi, pub_path, RNP_LOAD_SAVE_PUBLIC_KEYS) ||
        !save_keys_to_file(ffi, sec_path, RNP_LOAD_SAVE_SECRET_KEYS)) {
        goto fail;
    }
    for (auto key : keys) {
        rnp_key_handle_destroy(key);
    }
    rnp_ffi_destroy(ffi);
    gen_ms = now_ms() - start;
    return true;

fail:
    ADD_FAILURE() << "failed to generate the synthetic keyring";
    for (auto key : keys) {
        rnp_key_handle_destroy(key);
    }
    rnp_ffi_destroy(ffi);
    return false;
}

void
remove_cache(const std::string &path)
{
    std::remove((path + ".cache").c_str());
}

/* Resolve a key by user ID. */
rnp_key_handle_t
key_by_userid(rnp_ffi_t ffi, const std::string &uid)
{
    rnp_key_handle_t key = NULL;
    rnp_result_t     ret = rnp_locate_key(ffi, "userid", uid.c_str(), &key);
    EXPECT_EQ(RNP_SUCCESS, ret);
    EXPECT_NE(nullptr, key);
    return key;
}

} // namespace

/*
 * Issue #1360: exercise the main FFI operations over a synthetic keyring with
 * cross-certified keys, multiple user IDs and subkeys, while measuring the
 * time spent in each operation. The default size is small enough for normal
 * CI runs; set RNP_PERF_KEYRING_KEYS (and optionally RNP_PERF_KEYRING_UIDS) to
 * run the same benchmark with a larger keyring (for example 10000 or 20000).
 */
TEST_F(rnp_tests, test_keyring_perf_synthetic_keyring)
{
    const size_t      n = env_size("RNP_PERF_KEYRING_KEYS", 16, 2, 20000);
    const size_t      uids = env_size("RNP_PERF_KEYRING_UIDS", 2, 1, 8);
    const std::string pub = "perf-pubring.gpg";
    const std::string sec = "perf-secring.gpg";
    remove_cache(pub);
    remove_cache(sec);

    std::vector<std::string> primary_fps;
    std::vector<std::string> primary_uids;
    double                   gen_ms = 0;
    ASSERT_TRUE(build_synthetic_keyring(pub, sec, n, uids, primary_fps, primary_uids, gen_ms));
    ASSERT_EQ(n, primary_fps.size());

    const size_t expected_public = n * 2; /* primary key + one subkey each */

    /* Cold load with the keyring cache enabled: parses every key, validates every
     * signature and writes both cache sections. */
    rnp::KeyStoreCache::reset_stats();
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(ffi, PERF_TIME + 1000));
    double t0 = now_ms();
    assert_true(load_keys_from_file(ffi, pub, RNP_LOAD_SAVE_PUBLIC_KEYS));
    double cold_pub_ms = now_ms() - t0;
    t0 = now_ms();
    assert_true(load_keys_from_file(ffi, sec, RNP_LOAD_SAVE_SECRET_KEYS));
    double cold_sec_ms = now_ms() - t0;
    double cold_load_ms = cold_pub_ms + cold_sec_ms;
    size_t count = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(count, expected_public);
    rnp_ffi_destroy(ffi);

    /* Cached public keyring load: parsed keys and validation results are restored. */
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(ffi, PERF_TIME + 1000));
    t0 = now_ms();
    assert_true(load_keys_from_file(ffi, pub, RNP_LOAD_SAVE_PUBLIC_KEYS));
    double cached_pub_ms = now_ms() - t0;
    auto   cache_stats = rnp::KeyStoreCache::stats();
    assert_int_equal(cache_stats.hits, 1);
    assert_int_equal(cache_stats.validation_hits, 1);
    assert_true(cache_stats.validation_signatures > 0);
    t0 = now_ms();
    assert_true(load_keys_from_file(ffi, sec, RNP_LOAD_SAVE_SECRET_KEYS));
    double cached_sec_ms = now_ms() - t0;
    double cached_load_ms = cached_pub_ms + cached_sec_ms;
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(count, expected_public);

    /* List keys. */
    t0 = now_ms();
    rnp_identifier_iterator_t it = NULL;
    assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "fingerprint"));
    const char *fp = NULL;
    size_t      iterated = 0;
    while (!rnp_identifier_iterator_next(it, &fp) && fp) {
        iterated++;
    }
    rnp_identifier_iterator_destroy(it);
    double list_keys_ms = now_ms() - t0;
    assert_int_equal(iterated, expected_public);

    /* List user IDs and signatures for every primary key and its subkey. */
    t0 = now_ms();
    for (size_t idx = 0; idx < n; idx++) {
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "fingerprint", primary_fps[idx].c_str(), &key));
        assert_non_null(key);
        size_t uid_count = 0;
        assert_rnp_success(rnp_key_get_uid_count(key, &uid_count));
        assert_int_equal(uid_count, uids);
        char *primary_uid = NULL;
        assert_rnp_success(rnp_key_get_primary_uid(key, &primary_uid));
        assert_non_null(primary_uid);
        rnp_buffer_destroy(primary_uid);
        for (size_t u = 0; u < uid_count; u++) {
            char *uid_str = NULL;
            assert_rnp_success(rnp_key_get_uid_at(key, u, &uid_str));
            assert_non_null(uid_str);
            if (u == 0) {
                assert_string_equal(uid_str, primary_uids[idx].c_str());
            }
            rnp_buffer_destroy(uid_str);
            rnp_uid_handle_t uid = NULL;
            assert_rnp_success(rnp_key_get_uid_handle_at(key, u, &uid));
            size_t sig_count = 0;
            assert_rnp_success(rnp_uid_get_signature_count(uid, &sig_count));
            /* Self-certification plus the cross-certification on the primary UID. */
            assert_int_equal(sig_count, u == 0 ? 2 : 1);
            for (size_t s = 0; s < sig_count; s++) {
                rnp_signature_handle_t sig = NULL;
                assert_rnp_success(rnp_uid_get_signature_at(uid, s, &sig));
                assert_non_null(sig);
                char *sig_type = NULL;
                assert_rnp_success(rnp_signature_get_type(sig, &sig_type));
                assert_non_null(sig_type);
                rnp_buffer_destroy(sig_type);
                rnp_signature_handle_destroy(sig);
            }
            rnp_uid_handle_destroy(uid);
        }
        size_t key_sig_count = 0;
        assert_rnp_success(rnp_key_get_signature_count(key, &key_sig_count));
        assert_int_equal(key_sig_count, 0);
        size_t sub_count = 0;
        assert_rnp_success(rnp_key_get_subkey_count(key, &sub_count));
        assert_int_equal(sub_count, 1);
        rnp_key_handle_t sub = NULL;
        assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
        size_t sub_sig_count = 0;
        assert_rnp_success(rnp_key_get_signature_count(sub, &sub_sig_count));
        assert_int_equal(sub_sig_count, 1);
        rnp_signature_handle_t sub_sig = NULL;
        assert_rnp_success(rnp_key_get_signature_at(sub, 0, &sub_sig));
        assert_rnp_success(rnp_signature_is_valid(sub_sig, 0));
        rnp_signature_handle_destroy(sub_sig);
        rnp_key_handle_destroy(sub);
        rnp_key_handle_destroy(key);
    }
    double list_details_ms = now_ms() - t0;

    /* Look up keys via fingerprint many times: map lookup, independent of N. */
    const size_t fp_lookups = std::max((size_t) 200, n * 4);
    t0 = now_ms();
    for (size_t i = 0; i < fp_lookups; i++) {
        size_t           idx = (i * 7 + 3) % n;
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "fingerprint", primary_fps[idx].c_str(), &key));
        assert_non_null(key);
        assert_rnp_success(rnp_key_handle_destroy(key));
    }
    double fp_lookup_ms = now_ms() - t0;

    /* Look up keys via user ID, spread across the whole keyring so that both ends
     * of the linear scan are exercised. */
    const size_t uid_lookups = std::min(n, (size_t) 32);
    t0 = now_ms();
    for (size_t i = 0; i < uid_lookups; i++) {
        size_t           idx = (i * n) / uid_lookups;
        rnp_key_handle_t key = key_by_userid(ffi, primary_uids[idx]);
        assert_non_null(key);
        char *found = NULL;
        assert_rnp_success(rnp_key_get_fprint(key, &found));
        assert_string_equal(found, primary_fps[idx].c_str());
        rnp_buffer_destroy(found);
        rnp_key_handle_destroy(key);
    }
    double uid_lookup_ms = now_ms() - t0;

    /* Sign and verify. */
    t0 = now_ms();
    rnp_key_handle_t signer = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "fingerprint", primary_fps[0].c_str(), &signer));
    const std::string msg = "issue 1360 performance test message";
    {
        rnp_input_t   input = NULL;
        rnp_output_t  output = NULL;
        rnp_op_sign_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
        assert_rnp_success(rnp_op_sign_add_signature(op, signer, NULL));
        assert_rnp_success(rnp_op_sign_execute(op));
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));

        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        std::vector<uint8_t> signed_data(buf, buf + len);
        assert_rnp_success(rnp_output_destroy(output));
        assert_false(signed_data.empty());

        rnp_input_t     vinput = NULL;
        rnp_output_t    voutput = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&vinput, signed_data.data(), signed_data.size(), false));
        assert_rnp_success(rnp_output_to_memory(&voutput, 0));
        assert_rnp_success(rnp_op_verify_create(&verify, ffi, vinput, voutput));
        assert_rnp_success(rnp_op_verify_execute(verify));
        size_t                    sigcount = 0;
        rnp_op_verify_signature_t vsig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
        assert_int_equal(sigcount, 1);
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &vsig));
        assert_rnp_success(rnp_op_verify_signature_get_status(vsig));
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(vinput));
        assert_rnp_success(rnp_output_destroy(voutput));
    }
    double sign_verify_ms = now_ms() - t0;

    /* Encrypt and decrypt using the key's encryption subkey. */
    t0 = now_ms();
    {
        rnp_key_handle_t sub = NULL;
        assert_rnp_success(rnp_key_get_subkey_at(signer, 0, &sub));
        rnp_input_t      input = NULL;
        rnp_output_t     output = NULL;
        rnp_op_encrypt_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, sub));
        assert_rnp_success(rnp_op_encrypt_execute(op));
        assert_rnp_success(rnp_op_encrypt_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));

        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        std::vector<uint8_t> encrypted(buf, buf + len);
        assert_rnp_success(rnp_output_destroy(output));
        assert_false(encrypted.empty());

        rnp_input_t  dinput = NULL;
        rnp_output_t doutput = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&dinput, encrypted.data(), encrypted.size(), false));
        assert_rnp_success(rnp_output_to_memory(&doutput, 0));
        assert_rnp_success(rnp_decrypt(ffi, dinput, doutput));
        uint8_t *plain = NULL;
        size_t   plen = 0;
        assert_rnp_success(rnp_output_memory_get_buf(doutput, &plain, &plen, false));
        assert_int_equal(plen, msg.size());
        assert_memory_equal(plain, msg.data(), msg.size());
        assert_rnp_success(rnp_input_destroy(dinput));
        assert_rnp_success(rnp_output_destroy(doutput));
        rnp_key_handle_destroy(sub);
    }
    double encrypt_decrypt_ms = now_ms() - t0;

    /* Add and remove a user ID. */
    t0 = now_ms();
    {
        size_t uid_count = 0;
        assert_rnp_success(rnp_key_get_uid_count(signer, &uid_count));
        assert_int_equal(uid_count, uids);
        assert_rnp_success(
          rnp_key_add_uid(signer, "perf-added <perf-added@rnp.test>", "SHA256", 0, 0, false));
        assert_rnp_success(rnp_key_get_uid_count(signer, &uid_count));
        assert_int_equal(uid_count, uids + 1);
        rnp_uid_handle_t uid = NULL;
        assert_rnp_success(rnp_key_get_uid_handle_at(signer, uid_count - 1, &uid));
        assert_rnp_success(rnp_uid_remove(signer, uid));
        assert_rnp_success(rnp_uid_handle_destroy(uid));
        assert_rnp_success(rnp_key_get_uid_count(signer, &uid_count));
        assert_int_equal(uid_count, uids);
    }
    double uid_add_remove_ms = now_ms() - t0;

    /* Add a certification from another key and remove non-self signatures. */
    t0 = now_ms();
    {
        rnp_key_handle_t target = NULL;
        rnp_key_handle_t certifier = NULL;
        assert_rnp_success(
          rnp_locate_key(ffi, "fingerprint", primary_fps[1].c_str(), &certifier));
        assert_rnp_success(
          rnp_locate_key(ffi, "fingerprint", primary_fps[0].c_str(), &target));
        const size_t     cert_uid = (uids > 1) ? 1 : 0;
        rnp_uid_handle_t uid = NULL;
        assert_rnp_success(rnp_key_get_uid_handle_at(target, cert_uid, &uid));
        size_t sig_before = 0;
        assert_rnp_success(rnp_uid_get_signature_count(uid, &sig_before));
        rnp_signature_handle_t cert = NULL;
        assert_rnp_success(rnp_key_certification_create(certifier, uid, NULL, &cert));
        assert_rnp_success(rnp_key_signature_sign(cert));
        rnp_signature_handle_destroy(cert);
        size_t sig_after = 0;
        assert_rnp_success(rnp_uid_get_signature_count(uid, &sig_after));
        assert_int_equal(sig_after, sig_before + 1);
        rnp_uid_handle_destroy(uid);
        assert_rnp_success(
          rnp_key_remove_signatures(target, RNP_KEY_SIGNATURE_NON_SELF_SIG, NULL, NULL));
        assert_rnp_success(rnp_key_get_uid_handle_at(target, cert_uid, &uid));
        assert_rnp_success(rnp_uid_get_signature_count(uid, &sig_after));
        /* Only the self-certification remains after removing non-self signatures. */
        assert_int_equal(sig_after, 1);
        rnp_uid_handle_destroy(uid);
        rnp_key_handle_destroy(target);
        rnp_key_handle_destroy(certifier);
    }
    double cert_remove_ms = now_ms() - t0;

    /* Generate a new key, add subkeys, delete a subkey and delete the key. */
    t0 = now_ms();
    {
        size_t pub_before = 0;
        assert_rnp_success(rnp_get_public_key_count(ffi, &pub_before));
        rnp_op_generate_t gen = NULL;
        assert_rnp_success(rnp_op_generate_create(&gen, ffi, "EDDSA"));
        assert_rnp_success(rnp_op_generate_set_userid(gen, "perf-new <perf-new@rnp.test>"));
        assert_rnp_success(rnp_op_generate_add_usage(gen, "certify"));
        assert_rnp_success(rnp_op_generate_add_usage(gen, "sign"));
        assert_rnp_success(rnp_op_generate_execute(gen));
        rnp_key_handle_t newkey = NULL;
        assert_rnp_success(rnp_op_generate_get_key(gen, &newkey));
        rnp_op_generate_destroy(gen);
        size_t pub_after = 0;
        assert_rnp_success(rnp_get_public_key_count(ffi, &pub_after));
        assert_int_equal(pub_after, pub_before + 1);

        for (int s = 0; s < 2; s++) {
            rnp_op_generate_t subop = NULL;
            assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, newkey, "ECDH"));
            assert_rnp_success(rnp_op_generate_set_curve(subop, "Curve25519"));
            assert_rnp_success(rnp_op_generate_add_usage(subop, "encrypt"));
            assert_rnp_success(rnp_op_generate_execute(subop));
            rnp_key_handle_t sub = NULL;
            assert_rnp_success(rnp_op_generate_get_key(subop, &sub));
            rnp_key_handle_destroy(sub);
            rnp_op_generate_destroy(subop);
        }
        size_t sub_count = 0;
        assert_rnp_success(rnp_key_get_subkey_count(newkey, &sub_count));
        assert_int_equal(sub_count, 2);

        rnp_key_handle_t sub = NULL;
        assert_rnp_success(rnp_key_get_subkey_at(newkey, 0, &sub));
        assert_rnp_success(rnp_key_remove(sub, RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET));
        rnp_key_handle_destroy(sub);
        assert_rnp_success(rnp_key_get_subkey_count(newkey, &sub_count));
        assert_int_equal(sub_count, 1);

        char *newfp = NULL;
        assert_rnp_success(rnp_key_get_fprint(newkey, &newfp));
        assert_rnp_success(rnp_key_remove(
          newkey, RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET | RNP_KEY_REMOVE_SUBKEYS));
        rnp_key_handle_destroy(newkey);
        rnp_key_handle_t gone = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "fingerprint", newfp, &gone));
        assert_null(gone);
        rnp_buffer_destroy(newfp);
        assert_rnp_success(rnp_get_public_key_count(ffi, &pub_after));
        assert_int_equal(pub_after, pub_before);
    }
    double keygen_delete_ms = now_ms() - t0;

    rnp_key_handle_destroy(signer);
    rnp_ffi_destroy(ffi);
    remove_cache(pub);
    remove_cache(sec);

    std::cout << "keyring-perf: keys=" << n << " uids=" << uids << " generate_ms=" << gen_ms
              << " cold_pub_ms=" << cold_pub_ms << " cold_sec_ms=" << cold_sec_ms
              << " cached_pub_ms=" << cached_pub_ms << " cached_sec_ms=" << cached_sec_ms
              << " list_keys_ms=" << list_keys_ms << " list_details_ms=" << list_details_ms
              << " fp_lookup_ms=" << fp_lookup_ms << " (" << fp_lookups
              << " lookups) uid_lookup_ms=" << uid_lookup_ms << " (" << uid_lookups
              << " lookups) sign_verify_ms=" << sign_verify_ms
              << " encrypt_decrypt_ms=" << encrypt_decrypt_ms
              << " uid_add_remove_ms=" << uid_add_remove_ms
              << " cert_remove_ms=" << cert_remove_ms
              << " keygen_delete_ms=" << keygen_delete_ms << std::endl;

    /* Generous runtime guards: these catch accidental quadratic behaviour and
     * catastrophic regressions without making normal CI timing-sensitive. The
     * per-lookup and per-key bounds are independent of the keyring size, so they
     * remain meaningful when RNP_PERF_KEYRING_KEYS is raised for a large run. */
    assert_greater_than(cold_load_ms, 0.0);
    ASSERT_LT(cold_load_ms, 300000.0);
    ASSERT_LT(cached_load_ms, 300000.0);
    ASSERT_LT(cached_pub_ms, 60000.0);
    ASSERT_LT(cached_pub_ms / n, 500.0);
    ASSERT_LT(list_keys_ms, 60000.0);
    ASSERT_LT(list_keys_ms / expected_public, 20.0);
    ASSERT_LT(list_details_ms, 300000.0);
    ASSERT_LT(list_details_ms / n, 100.0);
    ASSERT_LT(fp_lookup_ms, 60000.0);
    ASSERT_LT(fp_lookup_ms / fp_lookups, 5.0);
    ASSERT_LT(uid_lookup_ms, 300000.0);
    ASSERT_LT(sign_verify_ms, 60000.0);
    ASSERT_LT(encrypt_decrypt_ms, 60000.0);
    ASSERT_LT(uid_add_remove_ms, 60000.0);
    ASSERT_LT(cert_remove_ms, 60000.0);
    ASSERT_LT(keygen_delete_ms, 60000.0);
}
