/*
 * Copyright (c) 2026 [Ribose Inc].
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

#include "rnp_tests.h"
#include "support.h"
#include <librepgp/stream-key.h>
#include <librepgp/stream-packet.h>
#include <string>
#include <vector>

/* rnp 0.18.x used the public key algorithm identifiers 105 to 119 for the
 * post-quantum algorithms while their specification was still a draft. A key
 * with one of them cannot be read, so the identifiers are recognized and the
 * reason is reported instead of the unknown-algorithm message. */
TEST_F(rnp_tests, test_legacy_pqc_alg_description)
{
    /* identifiers that rnp 0.18.x could write */
    const int legacy[] = {105, 107, 109, 111, 112, 113, 114, 115, 116, 117, 118, 119};
    for (int alg : legacy) {
        assert_non_null(legacy_pqc_alg_description((pgp_pubkey_alg_t) alg));
    }

    /* 106 and 108 were reserved in the rnp 0.18.x sources but never enabled,
     * and 110 is a private/experimental identifier in this version as well */
    const int not_legacy[] = {100, 106, 108, 110, 120};
    for (int alg : not_legacy) {
        assert_null(legacy_pqc_alg_description((pgp_pubkey_alg_t) alg));
    }
    assert_null(legacy_pqc_alg_description(PGP_PKA_RSA));
    assert_null(legacy_pqc_alg_description(PGP_PKA_EDDSA));
    assert_null(legacy_pqc_alg_description(PGP_PKA_NOTHING));
}

/* The packet dump names the provisional identifier and its RFC 9980
 * replacement, so a user with an rnp 0.18.x key learns why it is skipped. */
TEST_F(rnp_tests, test_ffi_dump_legacy_pqc_alg)
{
    /* build a public key packet with the rnp 0.18.x ML-KEM-768 + X25519 identifier */
    pgp_packet_body_t body(PGP_PKT_PUBLIC_KEY);
    body.add_byte(4);            /* version */
    body.add_uint32(0x5f3f2e10); /* creation time */
    body.add_byte(105);          /* algorithm 105: ML-KEM-768 + X25519 in rnp 0.18.x */
    body.add(std::vector<uint8_t>(8, 0xab)); /* dummy key material */

    rnp::MemoryDest dst;
    body.write(dst.dst(), true);
    std::vector<uint8_t> key = dst.to_vector();

    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, key.data(), key.size(), false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_dump_packets_to_output(input, output, 0));
    rnp_input_destroy(input);

    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    std::string dstr(buf, buf + len);
    rnp_output_destroy(output);

    /* the packet header is still dumped, followed by the explanation */
    assert_true(dstr.find("packet header") != std::string::npos);
    assert_true(dstr.find("algorithm 105 is the provisional post-quantum identifier that rnp "
                          "0.18.x used for ML-KEM-768 + X25519") != std::string::npos);
    assert_true(dstr.find("identifier 35") != std::string::npos);
    assert_true(dstr.find("the key cannot be read and must be regenerated") !=
                std::string::npos);
}
