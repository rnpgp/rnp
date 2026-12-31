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
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/** @file
 *  @brief Capability advertisements considered supported and current.
 *
 *  Shared by the key self-signature rewrite path (lib/key.cpp) and the
 *  `rnpsop update-key` detection logic so that both agree on which algorithm
 *  preferences, AEAD preferences and Features bits may be advertised in a
 *  Transferable Secret Key (draft-dkg-openpgp-stateless-cli-17, section 5.2.5).
 */

#ifndef RNP_KEY_CAPABILITY_POLICY_H_
#define RNP_KEY_CAPABILITY_POLICY_H_

#include "config.h"
#include <stdint.h>
#include "crypto/alg_registry.h"
#include "repgp/repgp_def.h"

namespace rnp {
namespace key_capability {

/** Features subpacket bits the implementation supports and does not consider
 *  deprecated. MDC is the RFC 4880 baseline; SEIPD v2 is supported when
 *  crypto-refresh is compiled in. AEAD (bit 1) and v5 keys (bit 2) are legacy
 *  LibrePGP/draft advertisements and are removed, as are unknown bits. */
inline uint8_t
supported_features_mask() noexcept
{
    uint8_t mask = PGP_KEY_FEATURE_MDC;
#if defined(ENABLE_CRYPTO_REFRESH)
    mask |= PGP_KEY_FEATURE_SEIPDV2;
#endif
    return mask;
}

/** Whether an algorithm identifier of the given type may be advertised in a
 *  preference subpacket: it must be known to the registry, available in this
 *  build, and not deprecated or insecure under the default policy. */
inline bool
algorithm_supported(registry::AlgType type, uint8_t id) noexcept
{
    const auto *info = registry::find_by_id(type, id);
    return info && (info->policy == registry::Policy::Default) &&
           registry::is_available(*info);
}

/** Whether an AEAD algorithm identifier may be advertised in an AEAD
 *  preference subpacket. Algorithm id 0 ("None") is not an AEAD choice. */
inline bool
aead_algorithm_supported(uint8_t id) noexcept
{
    const auto *info = registry::find_by_id(registry::AlgType::Aead, id);
    return info && (info->policy == registry::Policy::Default) &&
           registry::is_available(*info) && (info->capabilities & registry::CapAead);
}

/** Whether a compression algorithm identifier may be advertised. */
inline bool
compression_algorithm_supported(uint8_t id) noexcept
{
    switch (id) {
    case PGP_C_NONE:
    case PGP_C_ZIP:
    case PGP_C_ZLIB:
        return true;
#if defined(HAVE_BZLIB_H)
    case PGP_C_BZIP2:
        return true;
#endif
    default:
        return false;
    }
}

} // namespace key_capability
} // namespace rnp

#endif // RNP_KEY_CAPABILITY_POLICY_H_
