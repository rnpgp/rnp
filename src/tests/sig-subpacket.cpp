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
 *  @brief Unit tests for the replacement-key signature subpacket
 *  (draft-ietf-openpgp-replacementkey): record framing, the forward
 *  single-record rule, unknown-version and malformed record handling,
 *  and byte-exact round-trips.
 */

#include <gtest/gtest.h>
#include <vector>
#include "sig_subpacket.hpp"
#include "rnp_tests.h"
#include "support.h"
#include "librepgp/stream-packet.h"
#include "librepgp/stream-sig.h"
#include "librepgp/stream-common.h"

namespace pgp::pkt::sigsub {

static ReplacementKey::Target
make_target(uint8_t version, uint8_t seed)
{
    ReplacementKey::Target target;
    target.version = version;
    target.fingerprint.assign(version == 6 ? ReplacementKey::V6_FINGERPRINT_LEN :
                                             ReplacementKey::V4_FINGERPRINT_LEN,
                              seed);
    target.imprint.assign(ReplacementKey::IMPRINT_LEN, seed);
    return target;
}

/* One on-the-wire record: length octet + version + fingerprint + imprint.
 * The declared length is authoritative and may differ from the body size. */
static void
push_record(std::vector<uint8_t> &      buf,
            uint8_t                     reclen,
            uint8_t                     version,
            const std::vector<uint8_t> &fingerprint,
            const std::vector<uint8_t> &imprint)
{
    buf.push_back(reclen);
    buf.push_back(version);
    buf.insert(buf.end(), fingerprint.begin(), fingerprint.end());
    buf.insert(buf.end(), imprint.begin(), imprint.end());
}

static std::vector<uint8_t>
filled(size_t len, uint8_t byte)
{
    return std::vector<uint8_t>(len, byte);
}

static void
expect_roundtrip(const std::vector<uint8_t> &bytes)
{
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    ASSERT_TRUE(parsed->parse(bytes.data(), bytes.size()));
    EXPECT_EQ(parsed->write(), bytes);
}

/* Build a v4 RSA/SHA256 signature packet with a good creation-time subpacket
 * and a malformed issuer fingerprint subpacket, putting the malformed one in
 * the unhashed or the hashed area. */
static std::vector<uint8_t>
build_sig_with_malformed_subpkt(bool malformed_hashed)
{
    pgp_packet_body_t body(PGP_PKT_SIGNATURE);
    body.add_byte(4);               /* version */
    body.add_byte(PGP_SIG_BINARY);  /* signature type */
    body.add_byte(PGP_PKA_RSA);     /* public key algorithm */
    body.add_byte(PGP_HASH_SHA256); /* hash algorithm */
    const std::vector<uint8_t> good = {5, 2, 0x70, 0x00, 0x00, 0x00};
    /* issuer fingerprint with version 4 but only three fingerprint octets */
    const std::vector<uint8_t> bad = {6, 33, 4, 1, 2, 3, 0};
    const auto &               hashed = malformed_hashed ? bad : good;
    const auto &               unhashed = malformed_hashed ? good : bad;
    body.add_uint16(hashed.size());
    body.add(hashed);
    body.add_uint16(unhashed.size());
    body.add(unhashed);
    body.add_uint16(0); /* left two octets of the hash */
    body.add_uint16(8); /* a one-octet MPI */
    body.add_byte(0x80);

    pgp_dest_t dst;
    (void) init_mem_dest(&dst, NULL, 0);
    body.write(dst);
    auto *               mem = static_cast<uint8_t *>(mem_dest_get_memory(&dst));
    std::vector<uint8_t> out(mem, mem + dst.writeb);
    dst_close(&dst, true);
    return out;
}

TEST_F(rnp_tests, sig_unhashed_malformed_subpacket_skipped)
{
    /* issue #1479: unhashed subpackets are not protected by the signature, so a
     * malformed one must not fail the whole signature parse */
    auto         bytes = build_sig_with_malformed_subpkt(false);
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp::pkt::Signature sig;
    assert_rnp_success(sig.parse(src));
    src.close();
    /* the same malformation in the hashed area still fails the parse */
    bytes = build_sig_with_malformed_subpkt(true);
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp::pkt::Signature sig2;
    assert_rnp_failure(sig2.parse(src));
    src.close();
}

TEST_F(rnp_tests, replacement_key_forward_single_target_roundtrip)
{
    ReplacementKey sub;
    EXPECT_FALSE(sub.backward_references());
    std::vector<ReplacementKey::Target> targets;
    targets.push_back(make_target(4, 0xAB));
    sub.set_targets(targets);
    const auto bytes = sub.write();
    expect_roundtrip(bytes);

    auto parsed = Raw::create(100, true, false);
    ASSERT_TRUE(parsed->parse(bytes.data(), bytes.size()));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    ASSERT_EQ(rk->targets().size(), 1);
    EXPECT_EQ(rk->targets()[0].version, 4);
    EXPECT_EQ(rk->targets()[0].fingerprint.size(), ReplacementKey::V4_FINGERPRINT_LEN);
    EXPECT_EQ(rk->targets()[0].imprint.size(), ReplacementKey::IMPRINT_LEN);
}

TEST_F(rnp_tests, replacement_key_backward_multiple_targets)
{
    ReplacementKey sub;
    sub.set_raw_class(ReplacementKey::FLAG_BACKWARD_REFERENCES);
    std::vector<ReplacementKey::Target> targets;
    targets.push_back(make_target(4, 0x11));
    targets.push_back(make_target(6, 0x22));
    sub.set_targets(targets);
    const auto bytes = sub.write();
    expect_roundtrip(bytes);

    auto parsed = Raw::create(100, true, false);
    ASSERT_TRUE(parsed->parse(bytes.data(), bytes.size()));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_TRUE(rk->backward_references());
    ASSERT_EQ(rk->targets().size(), 2);
    EXPECT_EQ(rk->targets()[1].version, 6);
    EXPECT_EQ(rk->targets()[1].fingerprint.size(), ReplacementKey::V6_FINGERPRINT_LEN);
}

TEST_F(rnp_tests, replacement_key_forward_rejects_multiple_records)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(0x00); /* forward reference */
    push_record(bytes,
                1 + ReplacementKey::V4_FINGERPRINT_LEN + ReplacementKey::IMPRINT_LEN,
                4,
                filled(ReplacementKey::V4_FINGERPRINT_LEN, 1),
                filled(ReplacementKey::IMPRINT_LEN, 1));
    push_record(bytes,
                1 + ReplacementKey::V4_FINGERPRINT_LEN + ReplacementKey::IMPRINT_LEN,
                4,
                filled(ReplacementKey::V4_FINGERPRINT_LEN, 2),
                filled(ReplacementKey::IMPRINT_LEN, 2));
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    /* Forward references MUST carry exactly one target record. */
    EXPECT_FALSE(parsed->parse(bytes.data(), bytes.size()));
}

TEST_F(rnp_tests, replacement_key_unknown_version_record_preserved)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(ReplacementKey::FLAG_BACKWARD_REFERENCES);
    /* Version 5 is not understood: the record length is authoritative and
     * the record must survive a round-trip byte-for-byte. */
    push_record(bytes, 1 + 20 + 32, 5, filled(20, 0x55), filled(32, 0x55));
    push_record(bytes,
                1 + ReplacementKey::V6_FINGERPRINT_LEN + ReplacementKey::IMPRINT_LEN,
                6,
                filled(ReplacementKey::V6_FINGERPRINT_LEN, 0x66),
                filled(ReplacementKey::IMPRINT_LEN, 0x66));
    expect_roundtrip(bytes);

    auto parsed = Raw::create(100, true, false);
    ASSERT_TRUE(parsed->parse(bytes.data(), bytes.size()));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    ASSERT_EQ(rk->targets().size(), 2);
    EXPECT_TRUE(rk->targets()[0].fingerprint.empty());
    EXPECT_EQ(rk->targets()[0].raw.size(), 1 + 20 + 32);
    EXPECT_EQ(rk->targets()[1].fingerprint.size(), ReplacementKey::V6_FINGERPRINT_LEN);
}

TEST_F(rnp_tests, replacement_key_short_record_is_skipped)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(ReplacementKey::FLAG_BACKWARD_REFERENCES);
    /* Declares a v4 record but is shorter than version + fingerprint + imprint:
     * malformed and ignored, the record length still advances the cursor. */
    push_record(bytes, 10, 4, filled(9, 0x99), {});
    push_record(bytes,
                1 + ReplacementKey::V4_FINGERPRINT_LEN + ReplacementKey::IMPRINT_LEN,
                4,
                filled(ReplacementKey::V4_FINGERPRINT_LEN, 0xAA),
                filled(ReplacementKey::IMPRINT_LEN, 0xAA));
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    ASSERT_TRUE(parsed->parse(bytes.data(), bytes.size()));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    ASSERT_EQ(rk->targets().size(), 2);
    EXPECT_FALSE(rk->targets()[0].raw.empty());
    EXPECT_EQ(rk->targets()[1].version, 4);
}

TEST_F(rnp_tests, replacement_key_trailing_octets_ignored)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(0x00); /* forward reference, single record */
    /* The record declares more octets than version + fingerprint + imprint:
     * accepted, the trailing octets are ignored. */
    push_record(bytes,
                1 + ReplacementKey::V4_FINGERPRINT_LEN + ReplacementKey::IMPRINT_LEN + 5,
                4,
                filled(ReplacementKey::V4_FINGERPRINT_LEN, 0x77),
                filled(ReplacementKey::IMPRINT_LEN + 5, 0x77));
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    ASSERT_TRUE(parsed->parse(bytes.data(), bytes.size()));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    ASSERT_EQ(rk->targets().size(), 1);
    EXPECT_EQ(rk->targets()[0].imprint.size(), ReplacementKey::IMPRINT_LEN);
}

TEST_F(rnp_tests, replacement_key_overrun_record_rejected)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(0x00);
    /* The record length claims more octets than the body holds. */
    push_record(bytes, 200, 4, filled(30, 1), {});
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    EXPECT_FALSE(parsed->parse(bytes.data(), bytes.size()));
}

TEST_F(rnp_tests, replacement_key_zero_records_rejected)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(0x00);
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    EXPECT_FALSE(parsed->parse(bytes.data(), bytes.size()));
}

TEST_F(rnp_tests, replacement_key_unknown_class_bits_preserved)
{
    ReplacementKey sub;
    /* Unknown class bits are ignored on interpretation but kept on write. */
    sub.set_raw_class(0xFE);
    std::vector<ReplacementKey::Target> targets;
    targets.push_back(make_target(4, 0x44));
    sub.set_targets(targets);
    const auto bytes = sub.write();
    expect_roundtrip(bytes);
    auto parsed = Raw::create(100, true, false);
    ASSERT_TRUE(parsed->parse(bytes.data(), bytes.size()));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_EQ(rk->raw_class(), 0xFE);
    EXPECT_FALSE(rk->backward_references());
}

TEST_F(rnp_tests, replacement_key_factory_maps_type_100)
{
    auto sub = Raw::create(100, true, false);
    ASSERT_NE(sub, nullptr);
    EXPECT_EQ(sub->type(), Type::Private_100);
    EXPECT_EQ(sub->raw_type(), 100);
    /* Clone carries the parsed state. */
    std::vector<ReplacementKey::Target> targets;
    targets.push_back(make_target(6, 0x88));
    auto *rk = dynamic_cast<ReplacementKey *>(sub.get());
    ASSERT_NE(rk, nullptr);
    rk->set_targets(targets);
    auto        copy = sub->clone();
    const auto *clone = dynamic_cast<const ReplacementKey *>(copy.get());
    ASSERT_NE(clone, nullptr);
    ASSERT_EQ(clone->targets().size(), 1);
    EXPECT_EQ(clone->targets()[0].imprint.size(), ReplacementKey::IMPRINT_LEN);
}

} // namespace pgp::pkt::sigsub
