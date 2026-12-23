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

#include <rnp/rnp.h>
#include "../lib/smartcard_internal.hpp"

#ifdef RNP_RUN_TESTS
int smartcard_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int
smartcard_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
#else
extern "C" RNP_API int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
#endif
{
    /* TLV parsing, including nested response blocks. */
    std::vector<rnp::smartcard::Tlv> tlvs;
    if (rnp::smartcard::parse_tlvs(data, size, tlvs)) {
        for (const auto &tlv : tlvs) {
            std::vector<rnp::smartcard::Tlv> inner;
            if (rnp::smartcard::parse_tlvs(tlv.value.data(), tlv.value.size(), inner)) {
                for (const auto &nested : inner) {
                    std::vector<rnp::smartcard::Tlv> innermost;
                    rnp::smartcard::parse_tlvs(
                      nested.value.data(), nested.value.size(), innermost);
                }
            }
            rnp::smartcard::KeyAttr attr;
            rnp::smartcard::parse_key_attr(tlv.value, attr);
        }
        rnp::smartcard::find_tlv(tlvs, 0x6E);
    }

    /* Application data parsing (GET DATA 6E). */
    std::vector<uint8_t>     card_data(data, data + size);
    rnp::smartcard::CardInfo info;
    rnp::smartcard::parse_card_info(card_data, info);
    rnp::smartcard::parse_historical(card_data, info);
    for (size_t i = 0; i < 3; i++) {
        rnp::smartcard::attr_supports_key(info.attrs[i], PGP_PKA_RSA);
        rnp::smartcard::attr_supports_key(info.attrs[i], PGP_PKA_ECDH);
    }
    rnp::smartcard::serial_matches(info, info.aid);

    /* APDU encoding and response handling with a scripted transport. */
    std::vector<uint8_t> cmd;
    if (size >= 4) {
        rnp::smartcard::apdu_encode(
          data[0], data[1], data[2], card_data, static_cast<size_t>(data[3]) * 2, cmd);
    }
    rnp::smartcard::ApduResult out;
    bool                       first = true;
    rnp::smartcard::apdu_transact(
      [&](const std::vector<uint8_t> &, std::vector<uint8_t> &resp) {
          if (!first) {
              return false;
          }
          first = false;
          resp = card_data;
          return true;
      },
      static_cast<uint8_t>(size ? data[0] : 0xCA),
      0x00,
      0x6E,
      {},
      256,
      out);
    return 0;
}
