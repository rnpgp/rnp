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
#include "librekey/key_store_cache.h"
#include "key.hpp"
#include "crypto/hash.hpp"
#include "librepgp/stream-packet.h"
#include "librepgp/stream-key.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

void
write_file_bytes(const std::string &path, const std::vector<uint8_t> &data)
{
    std::ofstream stream(path, std::ios::out | std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(stream.good());
    stream.write(reinterpret_cast<const char *>(data.data()), data.size());
    ASSERT_TRUE(stream.good());
}

void
copy_file(const std::string &from, const std::string &to)
{
    write_file_bytes(to, file_to_vec(from));
}

rnp_result_t
load_file_keys(rnp_ffi_t ffi, const std::string &path, const char *format, uint32_t flags)
{
    rnp_input_t  input = NULL;
    rnp_result_t ret = rnp_input_from_path(&input, path.c_str());
    if (ret) {
        return ret;
    }
    ret = rnp_load_keys(ffi, format, input, flags);
    rnp_input_destroy(input);
    return ret;
}

/* Stable textual summary of everything the FFI exposes about the loaded keys. It
 * reads validity, revocation, flags, expiration and user ID status so that a cached
 * load is compared against a full parse including lazily computed status. */
std::string
signature_summary(rnp_signature_handle_t sig)
{
    rnp_result_t ret = rnp_signature_is_valid(sig, 0);
    std::string  res = " rv=" + std::to_string((int) ret);
    size_t       errors = 0;
    if (!rnp_signature_error_count(sig, &errors)) {
        res += " errs=" + std::to_string(errors);
        for (size_t idx = 0; idx < errors; idx++) {
            rnp_result_t err = 0;
            if (!rnp_signature_error_at(sig, idx, &err)) {
                res += "," + std::to_string((int) err);
            }
        }
    }
    return res;
}

std::string
keyring_summary(rnp_ffi_t ffi)
{
    std::string summary;
    size_t      count = 0;
    if (rnp_get_public_key_count(ffi, &count)) {
        return "<error>";
    }
    summary += "count=" + std::to_string(count) + "\n";

    rnp_identifier_iterator_t it = NULL;
    if (rnp_identifier_iterator_create(ffi, &it, "fingerprint")) {
        return "<error>";
    }
    std::vector<std::string> fps;
    const char *             fp = NULL;
    while (!rnp_identifier_iterator_next(it, &fp) && fp) {
        fps.emplace_back(fp);
    }
    rnp_identifier_iterator_destroy(it);
    std::sort(fps.begin(), fps.end());

    for (const auto &fprint : fps) {
        rnp_key_handle_t key = NULL;
        if (rnp_locate_key(ffi, "fingerprint", fprint.c_str(), &key) || !key) {
            summary += "locate-error " + fprint + "\n";
            rnp_key_handle_destroy(key);
            continue;
        }
        bool     valid = false;
        bool     revoked = false;
        bool     expired = false;
        uint32_t flags = 0;
        uint32_t expiration = 0;
        char *   primary_uid = NULL;
        size_t   uid_count = 0;
        rnp_key_is_valid(key, &valid);
        rnp_key_is_revoked(key, &revoked);
        rnp_key_is_expired(key, &expired);
        rnp_key_get_key_flags(key, &flags);
        rnp_key_get_expiration(key, &expiration);
        rnp_key_get_uid_count(key, &uid_count);
        rnp_key_get_primary_uid(key, &primary_uid);
        summary += "fp=" + fprint;
        summary += " valid=" + std::to_string(valid);
        summary += " revoked=" + std::to_string(revoked);
        summary += " expired=" + std::to_string(expired);
        summary += " flags=" + std::to_string(flags);
        summary += " expiration=" + std::to_string(expiration);
        summary += " primary_uid=" + (primary_uid ? std::string(primary_uid) : "<none>");
        size_t keysig_count = 0;
        rnp_key_get_signature_count(key, &keysig_count);
        summary += " sigs=" + std::to_string(keysig_count);
        for (size_t idx = 0; idx < keysig_count; idx++) {
            rnp_signature_handle_t sig = NULL;
            if (rnp_key_get_signature_at(key, idx, &sig) || !sig) {
                summary += " ksig-error-" + std::to_string(idx);
                continue;
            }
            summary += " ksig=" + std::to_string(idx) + signature_summary(sig);
            rnp_signature_handle_destroy(sig);
        }
        summary += "\n";
        rnp_buffer_destroy(primary_uid);
        for (size_t idx = 0; idx < uid_count; idx++) {
            rnp_uid_handle_t uid = NULL;
            if (rnp_key_get_uid_handle_at(key, idx, &uid) || !uid) {
                summary += " uid-error-" + std::to_string(idx) + "\n";
                continue;
            }
            bool  uid_valid = false;
            bool  uid_revoked = false;
            char *uid_str = NULL;
            rnp_uid_is_valid(uid, &uid_valid);
            rnp_uid_is_revoked(uid, &uid_revoked);
            rnp_key_get_uid_at(key, idx, &uid_str);
            summary += " uid=" + std::string(uid_str ? uid_str : "");
            summary += " valid=" + std::to_string(uid_valid);
            summary += " revoked=" + std::to_string(uid_revoked);
            size_t uid_sig_count = 0;
            rnp_uid_get_signature_count(uid, &uid_sig_count);
            summary += " sigs=" + std::to_string(uid_sig_count);
            for (size_t sidx = 0; sidx < uid_sig_count; sidx++) {
                rnp_signature_handle_t sig = NULL;
                if (rnp_uid_get_signature_at(uid, sidx, &sig) || !sig) {
                    summary += " uid-sig-error-" + std::to_string(sidx);
                    continue;
                }
                summary += " uid-sig=" + std::to_string(sidx) + signature_summary(sig);
                rnp_signature_handle_destroy(sig);
            }
            summary += "\n";
            rnp_buffer_destroy(uid_str);
            rnp_uid_handle_destroy(uid);
        }
        rnp_key_handle_destroy(key);
    }
    return summary;
}

std::string
summary_with_setup(const std::string &                   path,
                   const char *                          format,
                   uint64_t                              timestamp,
                   uint32_t                              flags,
                   const std::function<void(rnp_ffi_t)> &setup = {})
{
    rnp_ffi_t ffi = NULL;
    EXPECT_EQ(RNP_SUCCESS, rnp_ffi_create(&ffi, format, "GPG"));
    if (timestamp) {
        EXPECT_EQ(RNP_SUCCESS, rnp_set_timestamp(ffi, timestamp));
    }
    if (setup) {
        setup(ffi);
    }
    EXPECT_EQ(RNP_SUCCESS, load_file_keys(ffi, path, format, flags));
    auto summary = keyring_summary(ffi);
    rnp_ffi_destroy(ffi);
    return summary;
}

std::string
full_parse_summary(const std::string &path, const char *format)
{
    return summary_with_setup(
      path, format, 0, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_NO_CACHE);
}

void
allow_md5_key_sigs(rnp_ffi_t ffi)
{
    ASSERT_EQ(RNP_SUCCESS,
              rnp_add_security_rule(ffi,
                                    RNP_FEATURE_HASH_ALG,
                                    "MD5",
                                    RNP_SECURITY_OVERRIDE | RNP_SECURITY_VERIFY_KEY,
                                    0,
                                    RNP_SECURITY_DEFAULT));
}

void
prohibit_sha256_key_sigs_from(rnp_ffi_t ffi, uint64_t from)
{
    ASSERT_EQ(RNP_SUCCESS,
              rnp_add_security_rule(ffi,
                                    RNP_FEATURE_HASH_ALG,
                                    "SHA256",
                                    RNP_SECURITY_OVERRIDE | RNP_SECURITY_VERIFY_KEY,
                                    from,
                                    RNP_SECURITY_PROHIBITED));
}

std::string
cache_path(const std::string &path)
{
    return path + ".cache";
}

void
remove_cache(const std::string &path)
{
    std::remove(cache_path(path).c_str());
}

bool
cache_exists(const std::string &path)
{
    return file_size(cache_path(path).c_str()) >= 0;
}

void
generate_eddsa_handle(rnp_ffi_t ffi, const char *uid, rnp_key_handle_t *key)
{
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "EDDSA"));
    assert_rnp_success(rnp_op_generate_set_userid(op, uid));
    assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "certify"));
    assert_rnp_success(rnp_op_generate_set_expiration(op, 0));
    assert_rnp_success(rnp_op_generate_execute(op));
    assert_rnp_success(rnp_op_generate_get_key(op, key));
    rnp_op_generate_destroy(op);
}

void
save_public_keys(rnp_ffi_t ffi, const std::string &path)
{
    rnp_output_t out = NULL;
    assert_rnp_success(rnp_output_to_file(&out, path.c_str(), RNP_OUTPUT_FILE_OVERWRITE));
    assert_rnp_success(rnp_save_keys(ffi, "GPG", out, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_output_destroy(out);
}

void
generate_expiring_keyring(const std::string &path,
                          uint64_t           creation_time,
                          uint32_t           expiration,
                          const char *       uid = "expiring@rnp")
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(ffi, creation_time));
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "EDDSA"));
    assert_rnp_success(rnp_op_generate_set_userid(op, uid));
    assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "certify"));
    assert_rnp_success(rnp_op_generate_set_expiration(op, expiration));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
    rnp_output_t out = NULL;
    assert_rnp_success(rnp_output_to_file(&out, path.c_str(), RNP_OUTPUT_FILE_OVERWRITE));
    assert_rnp_success(rnp_save_keys(ffi, "GPG", out, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_output_destroy(out);
    rnp_ffi_destroy(ffi);
}

static uint32_t
read_be32(const std::vector<uint8_t> &data, size_t pos)
{
    return ((uint32_t) data[pos] << 24) | ((uint32_t) data[pos + 1] << 16) |
           ((uint32_t) data[pos + 2] << 8) | (uint32_t) data[pos + 3];
}

static uint64_t
read_be64(const std::vector<uint8_t> &data, size_t pos)
{
    return ((uint64_t) read_be32(data, pos) << 32) | read_be32(data, pos + 4);
}

static std::vector<uint8_t>
sha256_bytes(const std::vector<uint8_t> &data)
{
    auto hash = rnp::Hash::create(PGP_HASH_SHA256);
    EXPECT_TRUE(hash != nullptr);
    hash->add(data.data(), data.size());
    std::vector<uint8_t> out(32);
    hash->finish(out.data());
    return out;
}

struct CachePayloadLayout {
    size_t   size_off = 0;
    size_t   hash_off = 0;
    size_t   payload_off = 0;
    uint64_t payload_size = 0;
};

bool
parse_cache_payload_layout(const std::vector<uint8_t> &data, CachePayloadLayout &layout)
{
    if (data.size() < 8 + 4 + 4) {
        return false;
    }
    size_t pos = 8;
    pos += 4; /* format version */
    pos += 4; /* features */
    for (int i = 0; i < 2; i++) {
        if (pos + 4 > data.size()) {
            return false;
        }
        uint32_t len = read_be32(data, pos);
        pos += 4;
        if (pos + len > data.size()) {
            return false;
        }
        pos += len;
    }
    if (pos + 2 + 32 + 8 + 8 + 32 > data.size()) {
        return false;
    }
    pos += 2 + 32; /* store format, flags, keyring hash */
    pos += 8;      /* keyring size */
    layout.size_off = pos;
    layout.payload_size = read_be64(data, pos);
    pos += 8;
    layout.hash_off = pos;
    pos += 32;
    layout.payload_off = pos;
    return layout.payload_size == data.size() - pos;
}

std::vector<uint8_t>
cache_payload(const std::string &cache_file, CachePayloadLayout &layout)
{
    auto data = file_to_vec(cache_file);
    EXPECT_TRUE(parse_cache_payload_layout(data, layout));
    std::vector<uint8_t> payload(data.begin() + layout.payload_off,
                                 data.begin() + layout.payload_off + layout.payload_size);
    return payload;
}

void
write_cache_with_payload(const std::string &         cache_file,
                         const std::vector<uint8_t> &original,
                         const CachePayloadLayout &  layout,
                         const std::vector<uint8_t> &payload)
{
    std::vector<uint8_t> out(original.begin(), original.begin() + layout.size_off);
    auto                 hash = sha256_bytes(payload);
    for (int i = 7; i >= 0; i--) {
        out.push_back((uint8_t)((uint64_t) payload.size() >> (8 * i)));
    }
    out.insert(out.end(), hash.begin(), hash.end());
    out.insert(out.end(), payload.begin(), payload.end());
    write_file_bytes(cache_file, out);
}

} // namespace

TEST_F(rnp_tests, test_keyring_cache_second_load_uses_cache)
{
    const std::string ring = "cache-pubring.gpg";
    copy_file("data/keyrings/1/pubring.gpg", ring);
    remove_cache(ring);

    const std::string expected = full_parse_summary(ring, "GPG");
    ASSERT_NE(std::string(), expected);

    rnp::KeyStoreCache::reset_stats();
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_int_equal(stats.writes, 1);
    assert_true(cache_exists(ring));
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    /* The second load must be served by the cache and return the same data. */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.writes, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_modified_keyring_fallback)
{
    const std::string ring = "cache-modified.gpg";
    copy_file("data/keyrings/1/pubring.gpg", ring);
    remove_cache(ring);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_true(cache_exists(ring));
    rnp_ffi_destroy(ffi);

    /* Replace the keyring with different content; the cache hash no longer matches. */
    copy_file("data/keyrings/2/pubring.gpg", ring);
    const std::string expected = full_parse_summary(ring, "GPG");
    assert_true(cache_exists(ring));

    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_int_equal(stats.writes, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());

    /* The cache was rebuilt for the new keyring and is usable now. */
    rnp_ffi_destroy(ffi);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_version_mismatch_fallback)
{
    const std::string ring = "cache-version.gpg";
    copy_file("data/keyrings/1/pubring.gpg", ring);
    remove_cache(ring);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_ffi_destroy(ffi);

    auto        cache = file_to_vec(cache_path(ring));
    std::string version = rnp_version_string_full();
    auto version_pos = std::search(cache.begin(), cache.end(), version.begin(), version.end());
    assert_true(version_pos != cache.end());
    size_t offset = static_cast<size_t>(version_pos - cache.begin());
    /* Corrupt only the version layout field (keep the payload and its checksum intact). */
    cache[offset + version.size() - 1] =
      (cache[offset + version.size() - 1] == 'X') ? 'Y' : 'X';
    write_file_bytes(cache_path(ring), cache);

    const std::string expected = full_parse_summary(ring, "GPG");
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_int_equal(stats.writes, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    /* The cache was rewritten with the current librnp version. */
    cache = file_to_vec(cache_path(ring));
    version_pos = std::search(cache.begin(), cache.end(), version.begin(), version.end());
    assert_true(version_pos != cache.end());
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_corrupt_fallback)
{
    const std::string ring = "cache-corrupt.gpg";
    copy_file("data/keyrings/1/pubring.gpg", ring);
    remove_cache(ring);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_ffi_destroy(ffi);
    const std::string expected = full_parse_summary(ring, "GPG");

    /* Flip a byte in the payload: the payload checksum must reject the cache. */
    auto cache = file_to_vec(cache_path(ring));
    assert_true(cache.size() > 16);
    cache[cache.size() - 1] ^= 0x40;
    write_file_bytes(cache_path(ring), cache);

    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_true(stats.rejected >= 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    /* Truncate the cache: the loader must fall back to a full parse as well. */
    cache = file_to_vec(cache_path(ring));
    cache.resize(cache.size() / 2);
    write_file_bytes(cache_path(ring), cache);

    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_true(stats.rejected >= 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    /* Structurally broken payload with a valid checksum is rejected by the reader. */
    rnp::KeyStoreCache::reset_stats();
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_no_secret_material)
{
    const std::string pub = "cache-pub.gpg";
    const std::string sec = "cache-sec.gpg";
    copy_file("data/keyrings/1/pubring.gpg", pub);
    copy_file("data/keyrings/1/secring.gpg", sec);
    remove_cache(pub);
    remove_cache(sec);

    /* Loading the public keyring creates a cache. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, pub, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_true(cache_exists(pub));
    rnp_ffi_destroy(ffi);

    /* Loading a keyring containing secret keys never writes a cache. */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, sec, "GPG", RNP_LOAD_SAVE_SECRET_KEYS));
    assert_false(cache_exists(sec));
    rnp_ffi_destroy(ffi);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, sec, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_false(cache_exists(sec));
    /* Keys loaded from the secret keyring as public keys have no secret part. */
    size_t sec_count = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &sec_count));
    assert_int_equal(sec_count, 0);
    rnp_ffi_destroy(ffi);

    /* Every byte of secret key material from the secret ring stays out of the cache. */
    rnp::SecurityContext ctx;
    rnp::KeyStore        secstore(sec, ctx, rnp::KeyFormat::GPG);
    assert_true(secstore.load(nullptr, false));
    std::vector<std::vector<uint8_t>> secrets;
    for (auto &key : secstore.keys) {
        if (!key.is_secret()) {
            continue;
        }
        const auto &pkt = key.pkt();
        if (!pkt.sec_data.empty()) {
            secrets.push_back(pkt.sec_data);
        }
        if (key.material() && key.material()->secret()) {
            pgp_packet_body_t body(PGP_PKT_RESERVED);
            key.material()->write_secret(body);
            if (body.size()) {
                secrets.emplace_back(body.data(), body.data() + body.size());
            }
        }
    }
    assert_false(secrets.empty());
    auto cache = file_to_vec(cache_path(pub));
    for (const auto &secret : secrets) {
        auto needle = std::search(cache.begin(), cache.end(), secret.begin(), secret.end());
        assert_true(needle == cache.end());
    }
    /* Keys served from the cache are public only. */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, pub, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    size_t pub_count = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &pub_count));
    assert_true(pub_count > 0);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &sec_count));
    assert_int_equal(sec_count, 0);
    rnp_ffi_destroy(ffi);
    remove_cache(pub);
    remove_cache(sec);
}

TEST_F(rnp_tests, test_keyring_cache_opt_out)
{
    const std::string ring = "cache-optout.gpg";
    copy_file("data/keyrings/1/pubring.gpg", ring);
    remove_cache(ring);
    const std::string expected = full_parse_summary(ring, "GPG");

    /* Environment variable disables the cache completely. */
    assert_int_equal(0, setenv("RNP_NO_KEYRING_CACHE", "1", 1));
    rnp::KeyStoreCache::reset_stats();
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_int_equal(stats.writes, 0);
    assert_false(cache_exists(ring));
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);
    assert_int_equal(0, unsetenv("RNP_NO_KEYRING_CACHE"));

    /* FFI flag disables reading and writing for that load. */
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_NO_CACHE));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_int_equal(stats.writes, 0);
    assert_false(cache_exists(ring));
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    /* With the opt-out absent the cache is created again; NO_CACHE must not consume it. */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_true(cache_exists(ring));
    rnp_ffi_destroy(ffi);

    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_NO_CACHE));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_int_equal(stats.writes, 0);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_permissions)
{
    const std::string ring = "cache-mode.gpg";
    copy_file("data/keyrings/1/pubring.gpg", ring);
    remove_cache(ring);

#ifndef _WIN32
    assert_int_equal(0, chmod(ring.c_str(), 0640));
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_ffi_destroy(ffi);
    struct stat st = {};
    assert_int_equal(0, stat(cache_path(ring).c_str(), &st));
    assert_int_equal(st.st_mode & 0777, 0640);

    /* Rebuilding follows a changed keyring mode as well. */
    assert_int_equal(0, chmod(ring.c_str(), 0600));
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(
      ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_REBUILD_CACHE));
    rnp_ffi_destroy(ffi);
    assert_int_equal(0, stat(cache_path(ring).c_str(), &st));
    assert_int_equal(st.st_mode & 0777, 0600);
#else
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_true(cache_exists(ring));
    rnp_ffi_destroy(ffi);
#endif
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_rebuild)
{
    const std::string ring = "cache-rebuild.gpg";
    copy_file("data/keyrings/1/pubring.gpg", ring);
    remove_cache(ring);
    const std::string expected = full_parse_summary(ring, "GPG");

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_true(cache_exists(ring));
    rnp_ffi_destroy(ffi);

    /* The rebuild flag ignores the existing cache, reparses and rewrites it. */
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(
      ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_REBUILD_CACHE));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_int_equal(stats.writes, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_kbx)
{
    const std::string ring = "cache-pubring.kbx";
    copy_file("data/keyrings/3/pubring.kbx", ring);
    remove_cache(ring);

    const std::string expected = full_parse_summary(ring, "KBX");
    assert_true(expected.find("locate-error") == std::string::npos);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "KBX", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "KBX", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_true(cache_exists(ring));
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "KBX", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "KBX", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_v6_armored)
{
#if defined(ENABLE_CRYPTO_REFRESH)
    const std::string ring = "cache-v6.asc";
    copy_file("data/RFC9580/A.3.transferable-pubkey-v6.asc", ring);
    remove_cache(ring);

    const std::string expected = full_parse_summary(ring, "GPG");
    assert_true(expected.find("locate-error") == std::string::npos);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_true(cache_exists(ring));
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
#else
    GTEST_SKIP();
#endif
}

TEST_F(rnp_tests, test_keyring_cache_validation_reuse)
{
    const std::string ring = "cache-validation.gpg";
    copy_file("data/keyrings/1/pubring.gpg", ring);
    remove_cache(ring);
    const std::string expected = full_parse_summary(ring, "GPG");
    ASSERT_NE(std::string(), expected);

    /* First load parses and validates everything, then stores both the parse and the
     * validation results. */
    rnp::KeyStoreCache::reset_stats();
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.writes, 1);
    assert_int_equal(stats.validation_writes, 1);
    assert_int_equal(stats.validation_hits, 0);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    /* A second load restores both the parsed keys and the signature validation
     * results; the summary, including every signature error code, must match. */
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.validation_hits, 1);
    assert_int_equal(stats.validation_misses, 0);
    assert_int_equal(stats.validation_rejected, 0);
    assert_true(stats.validation_signatures > 0);
    assert_int_equal(stats.validation_writes, 0);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    /* Restoring directly into a KeyStore marks the cached signatures validated before
     * any key validation runs, while keys remain lazily validated. */
    rnp::KeyStoreCache::reset_stats();
    rnp::SecurityContext ctx;
    rnp::KeyStore        store(ring, ctx, rnp::KeyFormat::GPG);
    assert_true(rnp::KeyStoreCache::load(ring, store));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.validation_hits, 1);
    assert_true(stats.validation_signatures > 0);
    assert_true(store.defer_validation);
    size_t validated_sigs = 0;
    for (auto &key : store.keys) {
        assert_false(key.validated());
        for (size_t idx = 0; idx < key.sig_count(); idx++) {
            if (key.get_sig(idx).validity.validated()) {
                validated_sigs++;
            }
        }
    }
    assert_int_equal(validated_sigs, stats.validation_signatures);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_validation_profile_invalidation)
{
    const std::string ring = "cache-profile.gpg";
    copy_file("data/keyrings/4/pubring.pgp", ring);
    remove_cache(ring);

    const std::string expected_default = full_parse_summary(ring, "GPG");
    const std::string expected_md5 = summary_with_setup(
      ring, "GPG", 0, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_NO_CACHE, allow_md5_key_sigs);
    ASSERT_NE(expected_default, expected_md5);

    /* Build the cache under the default profile. */
    rnp::KeyStoreCache::reset_stats();
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_int_equal(rnp::KeyStoreCache::stats().validation_writes, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected_default.c_str());
    rnp_ffi_destroy(ffi);

    /* A different security profile makes the cached validation unusable even though
     * the parsed keyring is unchanged: the parse cache still hits, validation is
     * recomputed under the new rules and matches an uncached load. */
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    allow_md5_key_sigs(ffi);
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.validation_hits, 0);
    assert_true(stats.validation_misses >= 1);
    assert_int_equal(stats.validation_writes, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected_md5.c_str());
    rnp_ffi_destroy(ffi);

    /* The cache was rebuilt for the MD5 profile, so reloading it hits. */
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    allow_md5_key_sigs(ffi);
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.validation_hits, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected_md5.c_str());
    rnp_ffi_destroy(ffi);

    /* Loading with the default rules again must not reuse the MD5 result; the cache
     * is rebuilt for the default profile and then reused. */
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.validation_hits, 0);
    assert_int_equal(stats.validation_writes, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected_default.c_str());
    rnp_ffi_destroy(ffi);

    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.validation_hits, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected_default.c_str());
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_validation_time_invalidation)
{
    const std::string ring = "cache-expiry.gpg";
    const uint64_t    t0 = 1800000000;
    const uint32_t    expiry = 3600;
    generate_expiring_keyring(ring, t0, expiry);
    remove_cache(ring);

    const uint64_t    t1 = t0 + 100;
    const uint64_t    t2 = t0 + 200;
    const uint64_t    t_expired = t0 + expiry + 1;
    const uint32_t    pub_flags = RNP_LOAD_SAVE_PUBLIC_KEYS;
    const std::string expected_t0 =
      summary_with_setup(ring, "GPG", t0, pub_flags | RNP_LOAD_SAVE_NO_CACHE);
    const std::string expected_t1 =
      summary_with_setup(ring, "GPG", t1, pub_flags | RNP_LOAD_SAVE_NO_CACHE);
    const std::string expected_expired =
      summary_with_setup(ring, "GPG", t_expired, pub_flags | RNP_LOAD_SAVE_NO_CACHE);
    ASSERT_NE(std::string::npos, expected_t1.find(" valid=1 "));
    ASSERT_NE(std::string::npos, expected_expired.find(" valid=0 "));
    ASSERT_NE(std::string::npos, expected_expired.find(" expired=1 "));

    /* Cache validation at t1. */
    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t1, pub_flags).c_str(),
                        expected_t1.c_str());
    assert_int_equal(rnp::KeyStoreCache::stats().validation_writes, 1);

    /* Still inside the horizon: reused. */
    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t2, pub_flags).c_str(),
                        expected_t1.c_str());
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.validation_hits, 1);
    assert_int_equal(stats.validation_misses, 0);

    /* Moving the clock backwards invalidates the restored results. */
    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t0, pub_flags).c_str(),
                        expected_t0.c_str());
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.validation_hits, 0);
    assert_true(stats.validation_misses >= 1);

    /* At the key expiration boundary the cached validation is stale and recomputed. */
    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t_expired, pub_flags).c_str(),
                        expected_expired.c_str());
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.validation_hits, 0);
    assert_true(stats.validation_misses >= 1);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_validation_rule_time_window)
{
    const std::string ring = "cache-rule-time.gpg";
    const uint64_t    t0 = 1800000000;
    generate_expiring_keyring(ring, t0, 7200);
    remove_cache(ring);

    const uint64_t rule_from = t0 + 1000;
    const uint64_t t1 = t0 + 100;
    const uint64_t t2 = t0 + 500;
    const uint64_t t_after = t0 + 2000;
    const uint32_t pub_flags = RNP_LOAD_SAVE_PUBLIC_KEYS;
    auto setup = [](rnp_ffi_t ffi) { prohibit_sha256_key_sigs_from(ffi, rule_from); };
    const std::string expected_before =
      summary_with_setup(ring, "GPG", t1, pub_flags | RNP_LOAD_SAVE_NO_CACHE, setup);
    const std::string expected_after =
      summary_with_setup(ring, "GPG", t_after, pub_flags | RNP_LOAD_SAVE_NO_CACHE, setup);
    ASSERT_NE(expected_before, expected_after);
    ASSERT_NE(std::string::npos, expected_before.find(" valid=1 "));
    ASSERT_NE(std::string::npos, expected_after.find(" valid=0 "));

    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t1, pub_flags, setup).c_str(),
                        expected_before.c_str());
    assert_int_equal(rnp::KeyStoreCache::stats().validation_writes, 1);

    /* Only the policy rule window boundary separates these two times. */
    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t2, pub_flags, setup).c_str(),
                        expected_before.c_str());
    assert_int_equal(rnp::KeyStoreCache::stats().validation_hits, 1);

    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t_after, pub_flags, setup).c_str(),
                        expected_after.c_str());
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.validation_hits, 0);
    assert_true(stats.validation_misses >= 1);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_validation_content_invalidation)
{
    const std::string ring = "cache-content.gpg";
    const uint64_t    t0 = 1800000000;
    const uint32_t    pub_flags = RNP_LOAD_SAVE_PUBLIC_KEYS;
    remove_cache(ring);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_set_timestamp(ffi, t0));
    rnp_key_handle_t alice = NULL;
    rnp_key_handle_t basil = NULL;
    generate_eddsa_handle(ffi, "alice <alice@rnp>", &alice);
    generate_eddsa_handle(ffi, "basil <basil@rnp>", &basil);
    save_public_keys(ffi, ring);

    const std::string initial =
      summary_with_setup(ring, "GPG", t0, pub_flags | RNP_LOAD_SAVE_NO_CACHE);
    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t0, pub_flags).c_str(),
                        initial.c_str());
    assert_int_equal(rnp::KeyStoreCache::stats().validation_writes, 1);

    /* Add a cross-signature: Basil certifies Alice's user ID. The keyring content
     * changes, so both the parse and the validation cache must be invalidated. */
    rnp_uid_handle_t auid = NULL;
    assert_rnp_success(rnp_key_get_uid_handle_at(alice, 0, &auid));
    rnp_signature_handle_t cert = NULL;
    assert_rnp_success(rnp_key_certification_create(basil, auid, NULL, &cert));
    assert_rnp_success(rnp_key_signature_sign(cert));
    rnp_signature_handle_destroy(cert);
    rnp_uid_handle_destroy(auid);
    save_public_keys(ffi, ring);
    const std::string cross =
      summary_with_setup(ring, "GPG", t0, pub_flags | RNP_LOAD_SAVE_NO_CACHE);
    ASSERT_NE(initial, cross);

    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t0, pub_flags).c_str(), cross.c_str());
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_int_equal(stats.validation_hits, 0);
    assert_true(stats.validation_misses >= 1);

    /* Add a revocation: the cached validation must not keep Alice valid. */
    assert_rnp_success(rnp_key_revoke(alice, 0, "SHA256", "superseded", "cache test"));
    save_public_keys(ffi, ring);
    const std::string revoked =
      summary_with_setup(ring, "GPG", t0, pub_flags | RNP_LOAD_SAVE_NO_CACHE);
    ASSERT_NE(cross, revoked);
    ASSERT_NE(std::string::npos, revoked.find(" revoked=1 "));

    rnp::KeyStoreCache::reset_stats();
    assert_string_equal(summary_with_setup(ring, "GPG", t0, pub_flags).c_str(),
                        revoked.c_str());
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 0);
    assert_int_equal(stats.validation_hits, 0);

    rnp_key_handle_destroy(alice);
    rnp_key_handle_destroy(basil);
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_validation_external_signer)
{
    const std::string ring = "cache-external.gpg";
    copy_file("data/test_key_validity/case1/pubring.gpg", ring);
    remove_cache(ring);
    const std::string expected = full_parse_summary(ring, "GPG");
    ASSERT_NE(std::string::npos, expected.find("rv="));

    /* First load creates the cache. Basil's certification cannot be validated yet:
     * Basil's key is not in the keyring. */
    rnp::KeyStoreCache::reset_stats();
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_int_equal(rnp::KeyStoreCache::stats().validation_writes, 1);
    rnp_key_handle_t key = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi, "fingerprint", "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C", &key));
    rnp_uid_handle_t uid = NULL;
    assert_rnp_success(rnp_key_get_uid_handle_at(key, 0, &uid));
    rnp_signature_handle_t sig = NULL;
    assert_rnp_success(rnp_uid_get_signature_at(uid, 1, &sig));
    assert_int_equal(rnp_signature_is_valid(sig, 0), RNP_ERROR_KEY_NOT_FOUND);
    rnp_signature_handle_destroy(sig);
    rnp_uid_handle_destroy(uid);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);

    /* When the external signer is available, the cached load must not carry a stale
     * "signer not found" result for the certification. */
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi,
                                      "data/test_key_validity/basil-pub.asc",
                                      "GPG",
                                      RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_NO_CACHE));
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.validation_hits, 1);
    assert_rnp_success(
      rnp_locate_key(ffi, "fingerprint", "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C", &key));
    assert_rnp_success(rnp_key_get_uid_handle_at(key, 0, &uid));
    assert_rnp_success(rnp_uid_get_signature_at(uid, 1, &sig));
    assert_rnp_success(rnp_signature_is_valid(sig, 0));
    size_t errors = 1;
    assert_rnp_success(rnp_signature_error_count(sig, &errors));
    assert_int_equal(errors, 0);
    rnp_signature_handle_destroy(sig);
    rnp_uid_handle_destroy(uid);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
}

TEST_F(rnp_tests, test_keyring_cache_validation_corrupt_section)
{
    const std::string ring = "cache-badvalidation.gpg";
    copy_file("data/keyrings/1/pubring.gpg", ring);
    remove_cache(ring);
    const std::string expected = full_parse_summary(ring, "GPG");

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_ffi_destroy(ffi);
    ASSERT_TRUE(cache_exists(ring));

    /* Truncate the validation section and repair the cache checksum so that the parse
     * section still validates. The malformed validation section must be rejected
     * without applying partial results, and the keyring must still validate correctly. */
    CachePayloadLayout layout;
    auto               payload = cache_payload(cache_path(ring), layout);
    ASSERT_TRUE(payload.size() > 16);
    auto original = file_to_vec(cache_path(ring));
    payload.pop_back();
    write_cache_with_payload(cache_path(ring), original, layout, payload);

    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    auto stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.validation_hits, 0);
    assert_true(stats.validation_rejected >= 1);
    assert_true(stats.validation_misses >= 1);
    assert_int_equal(stats.validation_writes, 1);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);

    /* The rebuilt cache is valid and reused on the next load. */
    rnp::KeyStoreCache::reset_stats();
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(load_file_keys(ffi, ring, "GPG", RNP_LOAD_SAVE_PUBLIC_KEYS));
    stats = rnp::KeyStoreCache::stats();
    assert_int_equal(stats.hits, 1);
    assert_int_equal(stats.validation_hits, 1);
    assert_int_equal(stats.validation_writes, 0);
    assert_string_equal(keyring_summary(ffi).c_str(), expected.c_str());
    rnp_ffi_destroy(ffi);
    remove_cache(ring);
}
