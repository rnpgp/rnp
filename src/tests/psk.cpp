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

/*
 *  @brief Persistent Symmetric Key Packet tests
 *  (draft-ietf-openpgp-persistent-symmetric-keys): packet framing, the
 *  v6-only and algorithm-0 rules, the AEAD-or-unprotected protection rule,
 *  secret material decoding, fingerprints and byte-exact round-trips.
 */

#include <gtest/gtest.h>
#include <vector>
#include "rnp_tests.h"
#include "support.h"
#include "librepgp/stream-key.h"
#include "librepgp/stream-packet.h"
#include "key_material.hpp"
#include "fingerprint.hpp"

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)

static std::vector<uint8_t>
filled(size_t n, uint8_t b)
{
    return std::vector<uint8_t>(n, b);
}

/* Frame a Persistent Symmetric Key Packet body:
 * version || creation time || algorithm || v6 public length ||
 * symmetric algorithm || 32-octet seed || S2K usage || key material. */
static std::vector<uint8_t>
build_psk_packet(uint8_t                    version,
                 uint8_t                    wire_alg,
                 uint8_t                    salg,
                 uint8_t                    usage,
                 const std::vector<uint8_t> &seed,
                 const std::vector<uint8_t> &key)
{
    pgp_packet_body_t body(PGP_PKT_PERSISTENT_SYMMETRIC_KEY);
    body.add_byte(version);
    body.add_uint32(1700000000);
    body.add_byte(wire_alg);
    body.add_uint32(1 + seed.size());
    body.add_byte(salg);
    body.add(seed);
    body.add_byte(usage);
    body.add(key);

    pgp_dest_t dst;
    rnp_tests_support::init_mem_dest(dst);
    body.write(dst);
    auto *mem = static_cast<uint8_t *>(mem_dest_get_memory(&dst));
    std::vector<uint8_t> out(mem, mem + dst.writeb);
    dst_close(&dst, true);
    return out;
}

static std::vector<uint8_t>
valid_psk_packet()
{
    return build_psk_packet(6, 0, PGP_SA_AES_256, 0, filled(32, 0x5A), filled(32, 0xA5));
}

TEST_F(rnp_tests, psk_packet_roundtrip)
{
    const auto bytes = valid_psk_packet();
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp_key_pkt_t pkt;
    assert_rnp_success(pkt.parse(src));
    src_close(&src);

    EXPECT_EQ(pkt.tag, PGP_PKT_PERSISTENT_SYMMETRIC_KEY);
    EXPECT_EQ(pkt.version, PGP_V6);
    EXPECT_EQ(pkt.alg, PGP_PKA_PERSISTENT_SYMMETRIC);
    auto *mat = dynamic_cast<pgp::PersistentSymmetricKeyMaterial *>(pkt.material.get());
    ASSERT_NE(mat, nullptr);
    EXPECT_EQ(mat->symm_alg(), PGP_SA_AES_256);
    EXPECT_EQ(mat->seed(), filled(32, 0x5A));
    EXPECT_FALSE(mat->secret());

    /* Unprotected v6 material: decoded without a password, no checksum. */
    assert_rnp_success(decrypt_secret_key(&pkt, nullptr));
    EXPECT_TRUE(mat->secret());
    EXPECT_EQ(mat->key(), filled(32, 0xA5));

    pgp_dest_t dst;
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    pkt.write(dst);
    auto *mem = static_cast<uint8_t *>(mem_dest_get_memory(&dst));
    std::vector<uint8_t> out(mem, mem + dst.writeb);
    dst_close(&dst, true);
    EXPECT_EQ(out, bytes);
}

TEST_F(rnp_tests, psk_fingerprint)
{
    const auto bytes = valid_psk_packet();
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp_key_pkt_t pkt;
    assert_rnp_success(pkt.parse(src));
    src_close(&src);

    const pgp::Fingerprint fp(pkt);
    EXPECT_EQ(fp.size(), PGP_FINGERPRINT_V6_SIZE);
    /* The fingerprint is over the wire key material, so it is stable for the
     * same seed and differs for another one. */
    pgp::Fingerprint fp2(pkt);
    EXPECT_EQ(fp, fp2);

    auto other = build_psk_packet(6, 0, PGP_SA_AES_256, 0, filled(32, 0x5B), filled(32, 0xA5));
    pgp_source_t src2;
    assert_rnp_success(init_mem_src(&src2, other.data(), other.size(), false));
    pgp_key_pkt_t pkt2;
    assert_rnp_success(pkt2.parse(src2));
    src_close(&src2);
    EXPECT_NE(fp, pgp::Fingerprint(pkt2));
}

TEST_F(rnp_tests, psk_rejects_wrong_version)
{
    /* Only version 6 is defined for the persistent symmetric key packet. */
    auto bytes = build_psk_packet(4, 0, PGP_SA_AES_256, 0, filled(32, 0x5A), filled(32, 0xA5));
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp_key_pkt_t pkt;
    assert_rnp_failure(pkt.parse(src));
    src_close(&src);
}

TEST_F(rnp_tests, psk_rejects_nonzero_algorithm)
{
    auto bytes = build_psk_packet(6, 1, PGP_SA_AES_256, 0, filled(32, 0x5A), filled(32, 0xA5));
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp_key_pkt_t pkt;
    assert_rnp_failure(pkt.parse(src));
    src_close(&src);
}

TEST_F(rnp_tests, psk_rejects_legacy_protection)
{
    /* Protected material MUST use AEAD (S2K usage 253); legacy CFB
     * protection (usage 1/2/254) is rejected. */
    for (uint8_t usage : {1, 2, 254}) {
        auto bytes = build_psk_packet(6, 0, PGP_SA_AES_256, usage, filled(32, 0x5A), {});
        pgp_source_t src;
        assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
        pgp_key_pkt_t pkt;
        assert_rnp_failure(pkt.parse(src));
        src_close(&src);
    }
}

TEST_F(rnp_tests, psk_single_packet_is_transferable_key)
{
    /* A single Persistent Symmetric Key Packet constitutes a valid
     * Transferable Secret Key: no user IDs, subkeys or signatures. */
    const auto bytes = valid_psk_packet();
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp_transferable_key_t tk;
    assert_rnp_success(tk.parse(src));
    src_close(&src);
    EXPECT_EQ(tk.key.tag, PGP_PKT_PERSISTENT_SYMMETRIC_KEY);
    EXPECT_TRUE(tk.userids.empty());
    EXPECT_TRUE(tk.subkeys.empty());
}

#endif
