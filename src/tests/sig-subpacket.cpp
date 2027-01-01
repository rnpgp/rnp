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
    const size_t fplen = version == 4 ? ReplacementKey::V4_FINGERPRINT_LEN :
                         version == 5 ? ReplacementKey::V5_FINGERPRINT_LEN :
                                        ReplacementKey::V6_FINGERPRINT_LEN;
    target.fingerprint.assign(fplen, seed);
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
    ASSERT_TRUE(parsed->parse(bytes));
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

TEST_F(rnp_tests, packet_body_read_bounds)
{
    const std::vector<uint8_t> data = {1, 2, 3, 4};
    pgp_packet_body_t          pkt(data);
    std::vector<uint8_t>       val;
    uint32_t                   num = 0;

    pkt.skip(1);
    /* a wrong length must not change the position, even if adding it wraps around */
    assert_false(pkt.get(val, 4));
    assert_false(pkt.get(val, SIZE_MAX));
    assert_false(pkt.get(num));
    assert_int_equal(pkt.left(), 3);
    assert_true(pkt.get(val, 3));
    assert_true(val == std::vector<uint8_t>({2, 3, 4}));
    assert_true(pkt.get(val, 0));
    assert_true(val.empty());

    pkt.skip_back(2);
    assert_int_equal(pkt.left(), 2);
    pkt.skip(3);
    assert_int_equal(pkt.left(), 0);
    assert_false(pkt.get(val, 1));
}

TEST_F(rnp_tests, sig_unhashed_malformed_subpacket_skipped)
{
    /* issue #1479: unhashed subpackets are not protected by the signature, so a
     * malformed one must not fail the whole signature parse */
    auto         bytes = build_sig_with_malformed_subpkt(false);
    auto         orig = bytes;
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp::pkt::Signature sig;
    assert_rnp_success(sig.parse(src));
    src.close();
    /* the skipped malformed subpacket is preserved in the raw packet bytes */
    assert_true(sig.has_raw());
    assert_true(sig.write() == orig);
    /* the same malformation in the hashed area still fails the parse */
    bytes = build_sig_with_malformed_subpkt(true);
    orig = bytes;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp::pkt::Signature sig2;
    assert_rnp_failure(sig2.parse(src));
    src.close();
    /* the unparsed signature keeps its raw bytes and can be written back */
    assert_true(sig2.has_raw());
    sig2.mark_unparsed();
    assert_true(sig2.unparsed());
    assert_true(sig2.write() == orig);
}

/* Build a v4 RSA/SHA256 signature packet carrying a creation-time subpacket
 * and a Replacement Key subpacket (type 100) with the specified body in the
 * hashed area. */
static std::vector<uint8_t>
build_sig_with_hashed_rksp(const std::vector<uint8_t> &rksp_body)
{
    pgp_packet_body_t body(PGP_PKT_SIGNATURE);
    body.add_byte(4);
    body.add_byte(PGP_SIG_BINARY);
    body.add_byte(PGP_PKA_RSA);
    body.add_byte(PGP_HASH_SHA256);
    std::vector<uint8_t> hashed = {5, 2, 0x70, 0x00, 0x00, 0x00};
    hashed.push_back(static_cast<uint8_t>(1 + rksp_body.size()));
    hashed.push_back(100); /* Replacement Key subpacket type */
    hashed.insert(hashed.end(), rksp_body.begin(), rksp_body.end());
    body.add_uint16(hashed.size());
    body.add(hashed);
    body.add_uint16(0); /* unhashed subpackets length */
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

TEST_F(rnp_tests, sig_hashed_malformed_replacement_key_subpacket_parsed)
{
    /* Type 100 is TEMPORARY in the private/experimental range: a malformed
     * Replacement Key subpacket must not fail parsing of the enclosing
     * signature, and the malformed subpacket is kept for inspection. */
    auto         bytes = build_sig_with_hashed_rksp({0x00}); /* zero records */
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp::pkt::Signature sig;
    assert_rnp_success(sig.parse(src));
    src.close();
    auto *sub = sig.get_subpkt(Type::Private_100, true);
    assert_non_null(sub);
    auto *rk = dynamic_cast<const ReplacementKey *>(sub);
    assert_non_null(rk);
    assert_true(rk->malformed());
    assert_true(rk->targets().empty());

    /* Record overrun in the hashed area parses as a malformed subpacket too. */
    bytes = build_sig_with_hashed_rksp({0x00, 200, 4, 1, 2, 3});
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp::pkt::Signature sig2;
    assert_rnp_success(sig2.parse(src));
    src.close();
    sub = sig2.get_subpkt(Type::Private_100, true);
    assert_non_null(sub);
    rk = dynamic_cast<const ReplacementKey *>(sub);
    assert_non_null(rk);
    assert_true(rk->malformed());
    assert_true(rk->targets().empty());

    /* A malformed target record inside an otherwise well-formed backward
     * subpacket is ignored while the valid record remains understood. */
    std::vector<uint8_t> body;
    body.push_back(ReplacementKey::FLAG_BACKWARD_REFERENCES);
    body.push_back(10); /* short v4 record: version + 9 octets */
    body.push_back(4);
    body.insert(body.end(), 9, 0x99);
    body.push_back(1 + ReplacementKey::V4_FINGERPRINT_LEN + ReplacementKey::IMPRINT_LEN);
    body.push_back(4);
    body.insert(body.end(), ReplacementKey::V4_FINGERPRINT_LEN, 0xAA);
    body.insert(body.end(), ReplacementKey::IMPRINT_LEN, 0xAA);
    bytes = build_sig_with_hashed_rksp(body);
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp::pkt::Signature sig3;
    assert_rnp_success(sig3.parse(src));
    src.close();
    sub = sig3.get_subpkt(Type::Private_100, true);
    assert_non_null(sub);
    rk = dynamic_cast<const ReplacementKey *>(sub);
    assert_non_null(rk);
    assert_false(rk->malformed());
    assert_int_equal(rk->targets().size(), 2);
    assert_false(rk->targets()[0].understood());
    assert_true(rk->targets()[1].understood());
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
    ASSERT_TRUE(parsed->parse(bytes));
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
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_TRUE(rk->backward_references());
    ASSERT_EQ(rk->targets().size(), 2);
    EXPECT_EQ(rk->targets()[1].version, 6);
    EXPECT_EQ(rk->targets()[1].fingerprint.size(), ReplacementKey::V6_FINGERPRINT_LEN);
}

TEST_F(rnp_tests, replacement_key_forward_multiple_records_malformed)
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
    expect_roundtrip(bytes);
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    /* Forward references MUST carry exactly one target record, so the
     * subpacket is malformed and its records are ignored, but it still
     * parses and round-trips. */
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_TRUE(rk->malformed());
    ASSERT_EQ(rk->targets().size(), 2);
    EXPECT_TRUE(rk->targets()[0].understood());
    EXPECT_TRUE(rk->targets()[1].understood());
}

TEST_F(rnp_tests, replacement_key_unknown_version_record_preserved)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(ReplacementKey::FLAG_BACKWARD_REFERENCES);
    /* Version 7 is not understood: the record length is authoritative and
     * the record must survive a round-trip byte-for-byte. */
    push_record(bytes, 1 + 20 + 32, 7, filled(20, 0x55), filled(32, 0x55));
    push_record(bytes,
                1 + ReplacementKey::V6_FINGERPRINT_LEN + ReplacementKey::IMPRINT_LEN,
                6,
                filled(ReplacementKey::V6_FINGERPRINT_LEN, 0x66),
                filled(ReplacementKey::IMPRINT_LEN, 0x66));
    expect_roundtrip(bytes);

    auto parsed = Raw::create(100, true, false);
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    ASSERT_EQ(rk->targets().size(), 2);
    EXPECT_FALSE(rk->targets()[0].understood());
    EXPECT_TRUE(rk->targets()[0].fingerprint.empty());
    EXPECT_EQ(rk->targets()[0].raw.size(), 1 + 20 + 32);
    EXPECT_TRUE(rk->targets()[1].understood());
    EXPECT_EQ(rk->targets()[1].fingerprint.size(), ReplacementKey::V6_FINGERPRINT_LEN);
}

TEST_F(rnp_tests, replacement_key_v5_target_record)
{
    ReplacementKey                      sub;
    std::vector<ReplacementKey::Target> targets;
    targets.push_back(make_target(5, 0x55));
    sub.set_targets(targets);
    const auto bytes = sub.write();
    expect_roundtrip(bytes);

    auto parsed = Raw::create(100, true, false);
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    ASSERT_EQ(rk->targets().size(), 1);
    EXPECT_FALSE(rk->malformed());
    EXPECT_TRUE(rk->targets()[0].understood());
    EXPECT_EQ(rk->targets()[0].version, 5);
    EXPECT_EQ(rk->targets()[0].fingerprint.size(), ReplacementKey::V5_FINGERPRINT_LEN);
    EXPECT_EQ(rk->targets()[0].imprint.size(), ReplacementKey::IMPRINT_LEN);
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
    expect_roundtrip(bytes);
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_FALSE(rk->malformed());
    ASSERT_EQ(rk->targets().size(), 2);
    EXPECT_FALSE(rk->targets()[0].understood());
    EXPECT_FALSE(rk->targets()[0].raw.empty());
    EXPECT_TRUE(rk->targets()[1].understood());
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
    expect_roundtrip(bytes);
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_FALSE(rk->malformed());
    ASSERT_EQ(rk->targets().size(), 1);
    EXPECT_TRUE(rk->targets()[0].understood());
    EXPECT_EQ(rk->targets()[0].imprint.size(), ReplacementKey::IMPRINT_LEN);
}

TEST_F(rnp_tests, replacement_key_overrun_record_malformed)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(0x00);
    /* The record length claims more octets than the body holds. */
    push_record(bytes, 200, 4, filled(30, 1), {});
    expect_roundtrip(bytes);
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_TRUE(rk->malformed());
    EXPECT_TRUE(rk->targets().empty());
}

TEST_F(rnp_tests, replacement_key_zero_records_malformed)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(0x00);
    expect_roundtrip(bytes);
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_TRUE(rk->malformed());
    EXPECT_TRUE(rk->targets().empty());
}

TEST_F(rnp_tests, replacement_key_empty_body_malformed)
{
    std::vector<uint8_t> bytes;
    auto                 parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_TRUE(rk->malformed());
    EXPECT_TRUE(rk->targets().empty());
    EXPECT_TRUE(parsed->write().empty());
}

TEST_F(rnp_tests, replacement_key_zero_length_record_ignored)
{
    std::vector<uint8_t> bytes;
    bytes.push_back(ReplacementKey::FLAG_BACKWARD_REFERENCES);
    bytes.push_back(0); /* zero-length record: malformed and ignored */
    push_record(bytes,
                1 + ReplacementKey::V4_FINGERPRINT_LEN + ReplacementKey::IMPRINT_LEN,
                4,
                filled(ReplacementKey::V4_FINGERPRINT_LEN, 0xAA),
                filled(ReplacementKey::IMPRINT_LEN, 0xAA));
    expect_roundtrip(bytes);
    auto parsed = Raw::create(100, true, false);
    ASSERT_NE(parsed, nullptr);
    ASSERT_TRUE(parsed->parse(bytes));
    const auto *rk = dynamic_cast<const ReplacementKey *>(parsed.get());
    ASSERT_NE(rk, nullptr);
    EXPECT_FALSE(rk->malformed());
    ASSERT_EQ(rk->targets().size(), 2);
    EXPECT_FALSE(rk->targets()[0].understood());
    EXPECT_TRUE(rk->targets()[1].understood());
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
    ASSERT_TRUE(parsed->parse(bytes));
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
