/*
 * Copyright (c) 2026 Ribose Inc.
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

#ifndef RNP_PASSPHRASE_SPLIT_HPP_
#define RNP_PASSPHRASE_SPLIT_HPP_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <rnp/rnp_def.h>
#include "crypto/secure_bytes.h"

namespace rnp {
namespace passphrase_split {

/* Format and parameter limits.  The share index is a GF(256) evaluation
 * point, so at most 255 shares are possible. */
static constexpr size_t MIN_SHARES = 2;
static constexpr size_t MAX_SHARES = 255;
static constexpr size_t MIN_THRESHOLD = 2;
static constexpr size_t MAX_THRESHOLD = 255;
static constexpr size_t MAX_SECRET_LEN = 255;
/* Each share carries a fixed-size payload: one length octet followed by the
 * secret and random padding, so the payload size does not reveal the secret
 * length. */
static constexpr size_t PAYLOAD_SIZE = 256;
static constexpr size_t IDENTIFIER_SIZE = 16;
static constexpr size_t CHECKSUM_SIZE = 32;
static constexpr size_t S2K_SALT_SIZE = 8;
static constexpr size_t IV_SIZE = 16;
static constexpr size_t SHARE_KEY_SIZE = 32;
static constexpr size_t MIN_KDF_ITERATIONS = 1024;
static constexpr size_t MAX_KDF_ITERATIONS = 10000000;
static constexpr size_t DEFAULT_KDF_ITERATIONS = 65536;

static constexpr const char *DOC_BEGIN = "-----BEGIN RNP PASSPHRASE SHARE-----";
static constexpr const char *DOC_END = "-----END RNP PASSPHRASE SHARE-----";
static constexpr const char *MAGIC = "RNP PASSPHRASE SHARE";

/**
 * @brief Split a passphrase into M-of-N Shamir shares.
 *
 * @param secret passphrase bytes, length 1..MAX_SECRET_LEN.
 * @param shares total number of shares (2..MAX_SHARES).
 * @param threshold number of shares needed (2..shares).
 * @param share_passwords empty for unprotected shares, or one entry per
 *        share.  An empty entry leaves that share unprotected.
 * @param out_shares receives one serialized share document per share.
 * @return RNP_SUCCESS or an error code.
 */
rnp_result_t split(const std::string &             secret,
                   size_t                          shares,
                   size_t                          threshold,
                   const std::vector<std::string> &share_passwords,
                   std::vector<std::string> &      out_shares);

/**
 * @brief Reconstruct a passphrase from M-of-N shares.
 *
 * @param shares serialized share documents.
 * @param share_passwords empty, or one entry per share (empty for shares that
 *        are not passphrase-protected).
 * @param out_secret receives the reconstructed passphrase bytes.
 * @return RNP_SUCCESS, RNP_ERROR_NOT_ENOUGH_DATA when fewer than the
 *         threshold number of shares were supplied, RNP_ERROR_BAD_PARAMETERS
 *         for duplicates, mixed sets or invalid parameters,
 *         RNP_ERROR_BAD_PASSWORD for a wrong share passphrase and
 *         RNP_ERROR_BAD_FORMAT for a malformed or corrupt share.
 */
rnp_result_t reconstruct(const std::vector<std::string> &shares,
                         const std::vector<std::string> &share_passwords,
                         SecureBytes &                   out_secret);

} // namespace passphrase_split
} // namespace rnp

#endif // RNP_PASSPHRASE_SPLIT_HPP_
