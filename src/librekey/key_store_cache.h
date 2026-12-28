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
 * The cache stores the public keys of a keyring file together with their parsed
 * packets, user IDs and signature packets, so that a subsequent load can skip
 * packet parsing and indexing. It is keyed by the SHA-256 hash of the keyring
 * file and by the librnp version. Secret key material is never written to the
 * cache, and signature and trust status are not stored: status is computed by
 * the normal validation code on demand after a cached load.
 */
class KeyStoreCache {
  public:
    struct Stats {
        uint64_t hits{0};
        uint64_t misses{0};
        uint64_t writes{0};
        uint64_t rejected{0};
    };

    /** Path of the cache file belonging to a keyring file. */
    static std::string cache_path(const std::string &keyring_path);

    /** Whether the cache is disabled by the environment (RNP_NO_KEYRING_CACHE). */
    static bool disabled_by_env();

    /**
     * @brief Try to populate an empty store from the keyring cache.
     *
     * Returns false when the cache is missing, stale (keyring hash or librnp
     * version mismatch), malformed, or belongs to another store format. The
     * store is left empty in that case, so the caller can fall back to a full
     * parse. On success the keys are inserted with deferred validation, i.e.
     * their status is computed when first requested, as on a normal load.
     *
     * @param keyring_path path of the keyring file the cache belongs to.
     * @param store empty key store whose format selects the expected format.
     */
    static bool load(const std::string &keyring_path, KeyStore &store);

    /**
     * @brief Write the cache for a store loaded from a keyring file.
     *
     * Writes nothing and returns false when the store contains secret key
     * material, uses an unsupported format, or on any I/O error. The cache file
     * is written atomically and receives the permissions of the keyring file.
     */
    static bool save(const std::string &keyring_path, const KeyStore &store);

    static Stats stats();
    static void  reset_stats();
};

} // namespace rnp

#endif // RNP_KEY_STORE_CACHE_H_
