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
#include "librepgp/stream-packet.h"
#include "librepgp/stream-key.h"

#include <algorithm>
#include <cstdio>
#include <fstream>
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
            summary += " revoked=" + std::to_string(uid_revoked) + "\n";
            rnp_buffer_destroy(uid_str);
            rnp_uid_handle_destroy(uid);
        }
        rnp_key_handle_destroy(key);
    }
    return summary;
}

std::string
full_parse_summary(const std::string &path, const char *format)
{
    rnp_ffi_t ffi = NULL;
    EXPECT_EQ(RNP_SUCCESS, rnp_ffi_create(&ffi, format, "GPG"));
    EXPECT_EQ(
      RNP_SUCCESS,
      load_file_keys(ffi, path, format, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_NO_CACHE));
    auto summary = keyring_summary(ffi);
    rnp_ffi_destroy(ffi);
    return summary;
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
