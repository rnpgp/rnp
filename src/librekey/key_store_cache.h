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

#ifndef RNP_KEY_STORE_CACHE_H_
#define RNP_KEY_STORE_CACHE_H_

#include <cstdint>
#include <string>

namespace rnp {

class KeyStore;

/**
 * Parsed-keyring cache (issue #2838).
 *
 * The cache stores two things for a keyring file:
 *
 *  - the parsed public keys together with their packets, user IDs and signature
 *    packets, so that a subsequent load can skip packet parsing and indexing;
 *  - the result of validating each key signature (errors and security findings),
 *    which is restored only when it is still valid for the current keyring,
 *    librnp build, security profile and evaluation time.
 *
 * The cache is keyed by the SHA-256 hash of the keyring file, the librnp
 * version/backend/build features, the security profile digest and the
 * evaluation time. Signature validation results are applied only while the
 * current time is within the validity horizon computed from every signature,
 * key and policy rule in the keyring, and only for signatures whose signer key
 * is part of the keyring; results that depend on an external signer are never
 * cached. Key validity and trust projections are not stored, but recomputed
 * from the restored signature results by the normal validation code, so they
 * cannot outlive the signature results they derive from. Secret key material
 * is never written to the cache.
 */
class KeyStoreCache {
  public:
    /** Digest of the keyring bytes read from an already-open file descriptor.
     * When supplied to load()/save() it is used instead of re-opening and hashing
     * the keyring path, avoiding a time-of-check/time-of-use window between the
     * parsed file and the cache key. */
    struct KeyringDigest {
        uint8_t  hash[32]{};
        uint64_t size{0};
        bool     valid{false};
    };

    struct Stats {
        uint64_t hits{0};
        uint64_t misses{0};
        uint64_t writes{0};
        uint64_t rejected{0};
        /* Validation cache counters. */
        uint64_t validation_hits{0};
        uint64_t validation_misses{0};
        uint64_t validation_writes{0};
        uint64_t validation_rejected{0};
        uint64_t validation_signatures{0}; /* signature results restored on load */
    };

    /** Path of the cache file belonging to a keyring file. */
    static std::string cache_path(const std::string &keyring_path);

    /** Whether the cache is disabled by the environment (RNP_NO_KEYRING_CACHE). */
    static bool disabled_by_env();

    /**
     * @brief Try to populate an empty store from the keyring cache.
     *
     * Returns false when the cache is missing, stale (keyring hash or librnp
     * version mismatch), malformed, belongs to another store format, or when the
     * keyring path or cache file is a symlink or non-regular file. On POSIX a
     * cache file that is group- or world-writable, or not owned by the same user
     * as the keyring file, is also rejected. The
     * store is left empty in that case, so the caller can fall back to a full
     * parse. On success the keys are inserted with deferred validation, i.e.
     * their status is computed when first requested, as on a normal load. When
     * the validation section is present and still valid for the store's
     * security context and current time its signature results are restored, so
     * the normal validation code does not need to verify those signatures
     * again; otherwise the validation section is ignored and results are
     * computed on demand as before.
     *
     * @param keyring_path path of the keyring file the cache belongs to.
     * @param store empty key store whose format selects the expected format.
     * @param validation_restored if non-null, set to true when the validation
     *        section was restored; false when validation still has to be
     *        computed (missing/stale/corrupt validation section).
     * @param digest if non-null and valid, digest of the keyring bytes that were
     *        actually opened and parsed, used instead of hashing keyring_path.
     */
    static bool load(const std::string &  keyring_path,
                     KeyStore &           store,
                     bool *               validation_restored = nullptr,
                     const KeyringDigest *digest = nullptr);

    /**
     * @brief Write the cache for a store loaded from a keyring file.
     *
     * Writes nothing and returns false when the store contains secret key
     * material, uses an unsupported format, the keyring path is a symlink or
     * non-regular file, or on any I/O error. The cache file is written atomically;
     * its mode is set on the temporary descriptor before the rename and receives
     * the permissions of the keyring file with group and world write bits
     * cleared.
     *
     * @param evaluation_time time at which validation of the store began; the
     *        validation validity horizon is computed relative to it. Zero uses
     *        the store's security context time.
     * @param digest if non-null and valid, digest of the keyring bytes that were
     *        actually opened and parsed, used instead of hashing keyring_path.
     */
    static bool save(const std::string &  keyring_path,
                     const KeyStore &     store,
                     uint64_t             evaluation_time = 0,
                     const KeyringDigest *digest = nullptr);

    static Stats stats();
    static void  reset_stats();
};

} // namespace rnp

#endif // RNP_KEY_STORE_CACHE_H_
