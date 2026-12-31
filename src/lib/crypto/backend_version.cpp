/*-
 * Copyright (c) 2021 Ribose Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "backend_version.h"
#include "logging.h"
#if defined(CRYPTO_BACKEND_BOTAN)
#include <botan/ffi.h>
#include <cstdio>
#elif defined(CRYPTO_BACKEND_OPENSSL)
#include <openssl/opensslv.h>
#include <openssl/crypto.h>
#if defined(CRYPTO_BACKEND_OPENSSL3)
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#endif
#include <string.h>
#include "config.h"
#include "ossl_utils.hpp"
#ifndef RNP_USE_STD_REGEX
#include <regex.h>
#else
#include <regex>
#endif
#endif
#include <cassert>
#include <string>

namespace rnp {

const char *
backend_string()
{
#if defined(CRYPTO_BACKEND_BOTAN)
    return "Botan";
#elif defined(CRYPTO_BACKEND_OPENSSL)
#if defined(LIBRESSL_VERSION_NUMBER)
    return "LibreSSL";
#else
    return "OpenSSL";
#endif
#else
#error "Unknown backend"
#endif
}

const char *
backend_version()
{
#if defined(CRYPTO_BACKEND_BOTAN)
    /* Function-local static initialization is thread-safe since C++11 */
    static const std::string version = [] {
        try {
            char buf[32];
            snprintf(buf,
                     sizeof(buf),
                     "%u.%u.%u",
                     botan_version_major(),
                     botan_version_minor(),
                     botan_version_patch());
            return std::string(buf);
        } catch (...) {
            return std::string("unknown");
        }
    }();
    return version.c_str();
#elif defined(CRYPTO_BACKEND_OPENSSL)
    /* Use regexp to retrieve version (second word) from version string
     * like "OpenSSL 1.1.1l  24 Aug 2021" or "LibreSSL 4.3.2". */
    static const std::string version = []() -> std::string {
        try {
            const char *reg =
              "(OpenSSL|LibreSSL) (([0-9]+\\.[0-9]+\\.[0-9]+)[a-z]*(-[a-z0-9]+)*)";
            const char *ver = OpenSSL_version(OPENSSL_VERSION);
#ifndef RNP_USE_STD_REGEX
            regex_t     r;
            if (regcomp(&r, reg, REG_EXTENDED) != 0) {
                RNP_LOG("failed to compile regexp");
                return "unknown";
            }
            regmatch_t matches[5];
            int        res = regexec(&r, ver, 5, matches, 0);
            regfree(&r);
            if (res != 0) {
                RNP_LOG("regexec() failed on %s: %d", ver, res);
                return "unknown";
            }
            const size_t start = matches[2].rm_so;
            const size_t length = matches[2].rm_eo - start;
            return std::string(ver + start, length);
#else
            std::regex  re(reg, std::regex_constants::extended);
            std::smatch result;
            std::string v = ver;
            if (!std::regex_search(v, result, re)) {
                RNP_LOG("std::regex_search failed on \"%s\"", v.c_str());
                return "unknown";
            }
            return result[2].str();
#endif
        } catch (...) {
            return "unknown";
        }
    }();
    return version.c_str();
#else
#error "Unknown backend"
#endif
}

FipsProviderStatus
fips_provider_status()
{
    FipsProviderStatus status;
#if defined(CRYPTO_BACKEND_OPENSSL3)
    /* OSSL_PROVIDER_available() probes the provider store and may push errors
     * when no FIPS provider module is installed; keep them off the queue. */
    ERR_set_mark();
    status.available = OSSL_PROVIDER_available(nullptr, "fips") == 1;
    ERR_pop_to_mark();
    status.active = EVP_default_properties_is_fips_enabled(nullptr) == 1;
#endif
    return status;
}

#if defined(CRYPTO_BACKEND_OPENSSL3)

#if defined(ENABLE_IDEA) || defined(ENABLE_CAST5) || defined(ENABLE_BLOWFISH) || \
  (defined(ENABLE_RIPEMD160) && OPENSSL_VERSION_NUMBER < 0x30000070L)
#if !defined(CRYPTO_BACKEND_OPENSSL3_LEGACY)
#error "OpenSSL doesn't have legacy provider, however one of the features enables it's load."
#endif
#define OPENSSL_LOAD_LEGACY
#endif

typedef struct openssl3_state {
#if defined(OPENSSL_LOAD_LEGACY)
    OSSL_PROVIDER *legacy;
#endif
    OSSL_PROVIDER *def;
} openssl3_state;

bool
backend_init(void **param)
{
    if (!param) {
        return false;
    }

    *param = NULL;
    openssl3_state *state = (openssl3_state *) calloc(1, sizeof(openssl3_state));
    if (!state) {
        RNP_LOG("Allocation failure.");
        return false;
    }
    /* Load default crypto provider */
    state->def = OSSL_PROVIDER_load(NULL, "default");
    if (!state->def) {
        RNP_LOG("Failed to load default crypto provider: %s", rnp::ossl::latest_err());
        free(state);
        return false;
    }
    /* Load legacy crypto provider if needed */
#if defined(OPENSSL_LOAD_LEGACY)
    state->legacy = OSSL_PROVIDER_load(NULL, "legacy");
    if (!state->legacy) {
        RNP_LOG("Failed to load legacy crypto provider: %s", rnp::ossl::latest_err());
        OSSL_PROVIDER_unload(state->def);
        free(state);
        return false;
    }
#endif
    *param = state;
    return true;
}

void
backend_finish(void *param)
{
    if (!param) {
        return;
    }
    openssl3_state *state = (openssl3_state *) param;
    OSSL_PROVIDER_unload(state->def);
#if defined(OPENSSL_LOAD_LEGACY)
    OSSL_PROVIDER_unload(state->legacy);
#endif
    free(state);
}
#else
bool
backend_init(void **param)
{
    return true;
}

void
backend_finish(void *param)
{
    // Do nothing
}
#endif

} // namespace rnp
