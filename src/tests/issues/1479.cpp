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

#include "../rnp_tests.h"
#include "../support.h"
#include "librepgp/stream-common.h"
#include "librepgp/stream-sig.h"

TEST_F(rnp_tests, issue_1479_sig_with_bad_unhashed_subpackets)
{
    /* v4 signature packet with malformed unhashed subpackets area */
    std::vector<uint8_t> pkt = {
      0xc2, 0x18,                         /* signature packet header, 24-byte body */
      0x04,                               /* version 4 */
      0x00,                               /* type: signature of a binary document */
      0x01,                               /* pubkey alg: RSA */
      0x08,                               /* hash alg: SHA256 */
      0x00, 0x06,                         /* hashed subpackets length */
      0x05, 0x02, 0x5f, 0x4c, 0x1f, 0x6c, /* creation time subpacket */
      0x00, 0x05,                         /* unhashed subpackets length */
      0x63, 0xab, 0xcd, 0xef, 0x12,       /* subpacket claims 99 bytes, only 4 left */
      0xab, 0xcd,                         /* left 16 bits of the hash */
      0x00, 0x08, 0xab,                   /* RSA MPI s: 8 bits, 1 byte */
    };

    pgp_source_t src = {};
    assert_rnp_success(init_mem_src(&src, pkt.data(), pkt.size(), false));
    pgp::pkt::Signature sig;
    /* must not fail because of the errors in the unprotected subpackets area */
    assert_rnp_success(sig.parse(src));
    src.close();
    /* only the creation time subpacket from the hashed area must be parsed,
     * nothing from the malformed unhashed area */
    assert_int_equal(sig.subpkts.items.size(), 1);
    assert_int_not_equal(sig.find_subpkt(0x02, true), SIZE_MAX);
}
