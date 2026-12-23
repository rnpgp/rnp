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
 * 2.  Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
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

#ifndef RNP_SMARTCARD_INTERNAL_HPP_
#define RNP_SMARTCARD_INTERNAL_HPP_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>
#include "repgp/repgp_def.h"

namespace rnp {
namespace smartcard {

/* Pure parsing and APDU helpers of the PC/SC OpenPGP card driver. They are
 * separated from the transport so that tests and fuzzers can exercise them
 * without a card. */

struct Tlv {
    uint16_t             tag{};
    std::vector<uint8_t> value;
};

struct KeyAttr {
    uint8_t              alg{};
    uint16_t             rsa_bits{};
    uint16_t             rsa_e_bits{};
    uint8_t              rsa_format{};
    std::vector<uint8_t> oid;
    /* Complete algorithm attribute template as returned by the card, so that
     * attributes for unknown algorithms are preserved for reporting. */
    std::vector<uint8_t> raw;
};

struct CardInfo {
    std::vector<uint8_t> aid;
    KeyAttr              attrs[3];
    bool                 has_fprs[3]{};
    std::vector<uint8_t> fprs[3];
    bool                 cmd_chaining{false};
    bool                 ext_lc_le{false};
};

struct ApduResult {
    std::vector<uint8_t> data;
    uint16_t             sw{};

    bool
    ok() const
    {
        return sw == 0x9000;
    }
};

/* Parse a sequence of BER-TLV objects (two-byte tags for tag numbers >= 31,
 * short and 0x81/0x82 length forms). Returns false on malformed input. */
bool parse_tlvs(const uint8_t *data, size_t len, std::vector<Tlv> &tlvs);

/* First TLV with the given tag, or nullptr. */
const Tlv *find_tlv(const std::vector<Tlv> &tlvs, uint16_t tag);

/* Parse a card algorithm attribute template (DO C1-C3). */
void parse_key_attr(const std::vector<uint8_t> &val, KeyAttr &attr);

/* Parse the card capabilities historical bytes (tag 5F52). */
void parse_historical(const std::vector<uint8_t> &hb, CardInfo &info);

/* Parse application data for GET DATA 6E: the 6E container, AID, historical
 * bytes, and the 73 discretionary data with algorithm attributes and
 * fingerprints. */
bool parse_card_info(const std::vector<uint8_t> &data, CardInfo &info);

/* Match the card AID against a GnuPG stub serial (raw AID, or the AID with
 * the application version bytes zeroed). */
bool serial_matches(const CardInfo &info, const std::vector<uint8_t> &serial);

/* Whether the algorithm attribute of a card slot can hold the given key. */
bool attr_supports_key(const KeyAttr &attr, pgp_pubkey_alg_t alg);

/* DigestInfo prefix for RSA PKCS#1 v1.5 signing with the given hash. */
std::vector<uint8_t> digest_info_prefix(pgp_hash_alg_t halg);

/* Encode a command APDU; uses extended length when the data or Le requires it. */
bool apdu_encode(uint8_t                     ins,
                 uint8_t                     p1,
                 uint8_t                     p2,
                 const std::vector<uint8_t> &data,
                 size_t                      le,
                 std::vector<uint8_t> &      cmd);

/* Command/response exchange: returns false on transport failure. */
typedef std::function<bool(const std::vector<uint8_t> &cmd, std::vector<uint8_t> &resp)>
  transceive_fn;

/* Send an APDU through the given transport: handles extended length encoding,
 * retries once with the Le indicated by a 6Cxx status, and collects response
 * data from GET RESPONSE (61xx) continuation statuses. */
bool apdu_transact(const transceive_fn &       io,
                   uint8_t                     ins,
                   uint8_t                     p1,
                   uint8_t                     p2,
                   const std::vector<uint8_t> &data,
                   size_t                      le,
                   ApduResult &                out);

} // namespace smartcard
} // namespace rnp

#endif
