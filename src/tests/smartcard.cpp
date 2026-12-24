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
 *     this list of conditions and the following disclaimer in the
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

#include <cstdint>
#include <cstring>
#include <vector>
#include "rnp_tests.h"
#include "support.h"
#include "smartcard.hpp"
#include "smartcard_internal.hpp"
#include "crypto/rsa.h"
#include "enc_material.hpp"
#include "key.hpp"
#include "librepgp/stream-packet.h"

int smartcard_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

namespace {

void
tlv_append(std::vector<uint8_t> &out, uint16_t tag, const std::vector<uint8_t> &value)
{
    if (tag >= 0x100) {
        out.push_back(static_cast<uint8_t>(tag >> 8));
    }
    out.push_back(static_cast<uint8_t>(tag & 0xff));
    if (value.size() < 0x80) {
        out.push_back(static_cast<uint8_t>(value.size()));
    } else if (value.size() < 0x100) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(value.size()));
    } else {
        out.push_back(0x82);
        out.push_back(static_cast<uint8_t>(value.size() >> 8));
        out.push_back(static_cast<uint8_t>(value.size() & 0xff));
    }
    out.insert(out.end(), value.begin(), value.end());
}

std::vector<uint8_t>
make_tlv(uint16_t tag, const std::vector<uint8_t> &value)
{
    std::vector<uint8_t> out;
    tlv_append(out, tag, value);
    return out;
}

std::vector<uint8_t>
test_card_aid()
{
    /* version 06 00, manufacturer 00 06, serial 38 53 11 63, RFU 00 00 */
    return {0xD2,
            0x76,
            0x00,
            0x01,
            0x24,
            0x01,
            0x06,
            0x00,
            0x00,
            0x06,
            0x38,
            0x53,
            0x11,
            0x63,
            0x00,
            0x00};
}

std::vector<uint8_t>
test_card_application_data()
{
    std::vector<uint8_t> aid = test_card_aid();
    std::vector<uint8_t> historical = {
      0x00, 0x73, 0x03, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00};
    std::vector<uint8_t> disc;
    tlv_append(disc, 0xC1, {0x01, 0x08, 0x00, 0x00, 0x11, 0x00});
    tlv_append(disc, 0xC2, {0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07});
    tlv_append(disc, 0xC3, {0x12, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07});
    std::vector<uint8_t> fprs(60, 0);
    memset(fprs.data(), 0x11, 20);
    memset(fprs.data() + 40, 0x33, 20);
    tlv_append(disc, 0xC5, fprs);

    std::vector<uint8_t> top;
    tlv_append(top, 0x4F, aid);
    tlv_append(top, 0x5F52, historical);
    tlv_append(top, 0x73, disc);
    return make_tlv(0x6E, top);
}

} // namespace

TEST_F(rnp_tests, test_smartcard_tlv_parse)
{
    std::vector<rnp::smartcard::Tlv> tlvs;

    assert_true(rnp::smartcard::parse_tlvs(nullptr, 0, tlvs));
    assert_int_equal(tlvs.size(), 0);

    /* short length, single-byte tag */
    std::vector<uint8_t> buf = {0x4F, 0x03, 0x01, 0x02, 0x03};
    assert_true(rnp::smartcard::parse_tlvs(buf.data(), buf.size(), tlvs));
    assert_int_equal(tlvs.size(), 1);
    assert_int_equal(tlvs[0].tag, 0x4F);
    assert_true(tlvs[0].value == std::vector<uint8_t>({0x01, 0x02, 0x03}));

    /* two-byte tag, zero-length value */
    tlvs.clear();
    buf = {0x5F, 0x52, 0x00};
    assert_true(rnp::smartcard::parse_tlvs(buf.data(), buf.size(), tlvs));
    assert_int_equal(tlvs.size(), 1);
    assert_int_equal(tlvs[0].tag, 0x5F52);
    assert_true(tlvs[0].value.empty());

    /* 0x81 length form */
    tlvs.clear();
    std::vector<uint8_t> value(200);
    for (size_t i = 0; i < value.size(); i++) {
        value[i] = static_cast<uint8_t>(i);
    }
    buf.clear();
    tlv_append(buf, 0x73, value);
    assert_true(rnp::smartcard::parse_tlvs(buf.data(), buf.size(), tlvs));
    assert_int_equal(tlvs.size(), 1);
    assert_int_equal(tlvs[0].tag, 0x73);
    assert_true(tlvs[0].value == value);

    /* 0x82 length form */
    tlvs.clear();
    value.resize(300);
    buf.clear();
    tlv_append(buf, 0x73, value);
    assert_true(rnp::smartcard::parse_tlvs(buf.data(), buf.size(), tlvs));
    assert_int_equal(tlvs.size(), 1);
    assert_true(tlvs[0].value == value);

    /* nested: parse the inner block of a container */
    tlvs.clear();
    std::vector<uint8_t> inner = make_tlv(0xC1, {0x01, 0x08, 0x00, 0x00, 0x11, 0x00});
    buf = make_tlv(0x73, inner);
    assert_true(rnp::smartcard::parse_tlvs(buf.data(), buf.size(), tlvs));
    assert_int_equal(tlvs.size(), 1);
    std::vector<rnp::smartcard::Tlv> nested;
    assert_true(
      rnp::smartcard::parse_tlvs(tlvs[0].value.data(), tlvs[0].value.size(), nested));
    assert_int_equal(nested.size(), 1);
    assert_int_equal(nested[0].tag, 0xC1);

    /* malformed inputs */
    tlvs.clear();
    std::vector<std::vector<uint8_t>> bad = {
      {0x4F},                         /* tag without length */
      {0x4F, 0x02, 0x00},             /* value shorter than length */
      {0x1F},                         /* two-byte tag without second byte */
      {0x5F, 0x52},                   /* tag without length */
      {0x4F, 0x80},                   /* indefinite length */
      {0x4F, 0x83, 0x01, 0x02, 0x03}, /* more than two length octets */
      {0x4F, 0x81},                   /* truncated length */
      {0x4F, 0x82, 0x01},             /* truncated two-octet length */
      {0x4F, 0x04, 0x00, 0x00},       /* truncated value */
      {0x4F, 0x00, 0x99},             /* incomplete trailing TLV */
      {0x4F, 0x01, 0xAA, 0x4F, 0x01}, /* trailing truncated value */
      {0x4F, 0x82, 0xFF, 0xFF, 0x00}, /* length far past the end */
    };
    for (const auto &input : bad) {
        assert_false(rnp::smartcard::parse_tlvs(input.data(), input.size(), tlvs));
    }

    /* find_tlv */
    tlvs.clear();
    buf = {0x4F, 0x01, 0xAA, 0xC5, 0x02, 0xBB, 0xCC, 0x4F, 0x01, 0xDD};
    assert_true(rnp::smartcard::parse_tlvs(buf.data(), buf.size(), tlvs));
    assert_int_equal(tlvs.size(), 3);
    const auto *found = rnp::smartcard::find_tlv(tlvs, 0x4F);
    assert_non_null(found);
    assert_true(found->value == std::vector<uint8_t>({0xAA}));
    assert_non_null(rnp::smartcard::find_tlv(tlvs, 0xC5));
    assert_null(rnp::smartcard::find_tlv(tlvs, 0x5F52));
}

TEST_F(rnp_tests, test_smartcard_card_info_parse)
{
    rnp::smartcard::CardInfo info;
    std::vector<uint8_t>     data = test_card_application_data();
    assert_true(rnp::smartcard::parse_card_info(data, info));

    assert_true(info.aid == test_card_aid());

    /* RSA-2048, e = 17 bits, format 0 */
    assert_int_equal(info.attrs[0].alg, 1);
    assert_int_equal(info.attrs[0].rsa_bits, 2048);
    assert_int_equal(info.attrs[0].rsa_e_bits, 17);
    assert_int_equal(info.attrs[0].rsa_format, 0);
    assert_true(info.attrs[0].oid.empty());

    /* ECDSA / ECDH P-256 OID */
    std::vector<uint8_t> p256 = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
    assert_int_equal(info.attrs[1].alg, 19);
    assert_true(info.attrs[1].oid == p256);
    assert_int_equal(info.attrs[2].alg, 18);
    assert_true(info.attrs[2].oid == p256);

    /* fingerprint slots: 0 and 2 set, 1 empty */
    assert_true(info.has_fprs[0]);
    assert_false(info.has_fprs[1]);
    assert_true(info.has_fprs[2]);
    assert_int_equal(info.fprs[0].size(), 20);
    assert_true(info.fprs[0] == std::vector<uint8_t>(20, 0x11));
    assert_true(info.fprs[2] == std::vector<uint8_t>(20, 0x33));

    /* historical bytes: command chaining and extended Lc/Le supported */
    assert_true(info.cmd_chaining);
    assert_true(info.ext_lc_le);

    /* clean info */
    rnp::smartcard::CardInfo empty;
    assert_true(rnp::smartcard::parse_card_info(data, empty));
    assert_true(empty.has_fprs[0]);

    /* a C5 shorter than 60 bytes yields no fingerprints */
    rnp::smartcard::CardInfo shortfpr;
    std::vector<uint8_t>     top;
    std::vector<uint8_t>     disc;
    tlv_append(disc, 0xC5, std::vector<uint8_t>(20, 0x11));
    tlv_append(top, 0x4F, test_card_aid());
    tlv_append(top, 0x73, disc);
    assert_true(rnp::smartcard::parse_card_info(make_tlv(0x6E, top), shortfpr));
    assert_false(shortfpr.has_fprs[0]);

    /* historical bytes without the capability bits */
    rnp::smartcard::CardInfo nohist;
    std::vector<uint8_t> hist = {0x00, 0x73, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    top.clear();
    disc.clear();
    tlv_append(disc, 0xC1, {0x01, 0x08, 0x00, 0x00, 0x11, 0x00});
    tlv_append(top, 0x4F, test_card_aid());
    tlv_append(top, 0x5F52, hist);
    tlv_append(top, 0x73, disc);
    assert_true(rnp::smartcard::parse_card_info(make_tlv(0x6E, top), nohist));
    assert_false(nohist.cmd_chaining);
    assert_false(nohist.ext_lc_le);

    /* only command chaining */
    rnp::smartcard::CardInfo chaining_only;
    hist[4] = 0x80;
    top.clear();
    tlv_append(top, 0x4F, test_card_aid());
    tlv_append(top, 0x5F52, hist);
    tlv_append(top, 0x73, disc);
    assert_true(rnp::smartcard::parse_card_info(make_tlv(0x6E, top), chaining_only));
    assert_true(chaining_only.cmd_chaining);
    assert_false(chaining_only.ext_lc_le);

    /* malformed / incomplete application data */
    rnp::smartcard::CardInfo bad;
    assert_false(rnp::smartcard::parse_card_info({}, bad));
    assert_false(rnp::smartcard::parse_card_info(make_tlv(0x4F, test_card_aid()), bad));
    top.clear();
    tlv_append(top, 0x4F, test_card_aid());
    assert_false(rnp::smartcard::parse_card_info(make_tlv(0x6E, top), bad));
    top.clear();
    tlv_append(top, 0x4F, std::vector<uint8_t>(15, 0xAA));
    tlv_append(top, 0x73, disc);
    assert_false(rnp::smartcard::parse_card_info(make_tlv(0x6E, top), bad));
    top.clear();
    tlv_append(top, 0x4F, test_card_aid());
    tlv_append(top, 0x73, std::vector<uint8_t>{0xC1, 0x05, 0x01});
    assert_false(rnp::smartcard::parse_card_info(make_tlv(0x6E, top), bad));
}

TEST_F(rnp_tests, test_smartcard_serial_and_attributes)
{
    rnp::smartcard::CardInfo info;
    info.aid = test_card_aid();

    /* raw AID as serial */
    assert_true(rnp::smartcard::serial_matches(info, test_card_aid()));

    /* GnuPG form: version bytes 6 and 7 zeroed */
    std::vector<uint8_t> gpg_serial = test_card_aid();
    gpg_serial[6] = 0;
    gpg_serial[7] = 0;
    assert_true(rnp::smartcard::serial_matches(info, gpg_serial));

    gpg_serial[15] ^= 1;
    assert_false(rnp::smartcard::serial_matches(info, gpg_serial));
    assert_false(rnp::smartcard::serial_matches(info, std::vector<uint8_t>(15, 0)));

    /* algorithm attributes */
    rnp::smartcard::KeyAttr rsa;
    rnp::smartcard::parse_key_attr({0x01, 0x08, 0x00, 0x00, 0x11, 0x00}, rsa);
    assert_true(rsa.raw == std::vector<uint8_t>({0x01, 0x08, 0x00, 0x00, 0x11, 0x00}));
    assert_true(rnp::smartcard::attr_supports_key(rsa, PGP_PKA_RSA));
    assert_true(rnp::smartcard::attr_supports_key(rsa, PGP_PKA_RSA_ENCRYPT_ONLY));
    assert_true(rnp::smartcard::attr_supports_key(rsa, PGP_PKA_RSA_SIGN_ONLY));
    assert_false(rnp::smartcard::attr_supports_key(rsa, PGP_PKA_ECDSA));
    assert_false(rnp::smartcard::attr_supports_key(rsa, PGP_PKA_ECDH));
    assert_false(rnp::smartcard::attr_supports_key(rsa, PGP_PKA_ELGAMAL));

    rnp::smartcard::KeyAttr ecdh;
    rnp::smartcard::parse_key_attr({0x12, 0x2A, 0x86, 0x48}, ecdh);
    assert_int_equal(ecdh.alg, 18);
    assert_true(rnp::smartcard::attr_supports_key(ecdh, PGP_PKA_ECDH));
    assert_false(rnp::smartcard::attr_supports_key(ecdh, PGP_PKA_ECDSA));

    rnp::smartcard::KeyAttr ecdsa;
    rnp::smartcard::parse_key_attr({0x13, 0x2A, 0x86, 0x48}, ecdsa);
    assert_true(rnp::smartcard::attr_supports_key(ecdsa, PGP_PKA_ECDSA));
    assert_false(rnp::smartcard::attr_supports_key(ecdsa, PGP_PKA_ECDH));

    rnp::smartcard::KeyAttr eddsa;
    rnp::smartcard::parse_key_attr(
      {0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}, eddsa);
    assert_true(rnp::smartcard::attr_supports_key(eddsa, PGP_PKA_EDDSA));
#if defined(ENABLE_CRYPTO_REFRESH)
    assert_true(rnp::smartcard::attr_supports_key(eddsa, PGP_PKA_ED25519));
#endif
    assert_false(rnp::smartcard::attr_supports_key(eddsa, PGP_PKA_RSA));

    /* unknown algorithm attributes never claim support, but their template is
     * preserved for reporting */
    rnp::smartcard::KeyAttr unknown;
    rnp::smartcard::parse_key_attr({0x99, 0x01, 0x02}, unknown);
    assert_int_equal(unknown.alg, 0x99);
    assert_true(unknown.oid == std::vector<uint8_t>({0x01, 0x02}));
    assert_true(unknown.raw == std::vector<uint8_t>({0x99, 0x01, 0x02}));
    assert_false(rnp::smartcard::attr_supports_key(unknown, PGP_PKA_RSA));
    assert_false(rnp::smartcard::attr_supports_key(unknown, PGP_PKA_ECDSA));

    /* empty attribute: no algorithm */
    rnp::smartcard::KeyAttr none;
    rnp::smartcard::parse_key_attr({}, none);
    assert_int_equal(none.alg, 0);
    assert_true(none.raw.empty());

    /* DigestInfo prefixes */
    std::vector<uint8_t> sha256 = rnp::smartcard::digest_info_prefix(PGP_HASH_SHA256);
    assert_int_equal(sha256.size(), 19);
    assert_memory_equal(sha256.data(),
                        "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01"
                        "\x05\x00\x04\x20",
                        sha256.size());
    assert_int_equal(rnp::smartcard::digest_info_prefix(PGP_HASH_SHA1).size(), 15);
    assert_int_equal(rnp::smartcard::digest_info_prefix(PGP_HASH_SHA512).size(), 19);
    assert_true(rnp::smartcard::digest_info_prefix(PGP_HASH_UNKNOWN).empty());
    assert_true(rnp::smartcard::digest_info_prefix(PGP_HASH_SHA3_256).empty());
}

TEST_F(rnp_tests, test_smartcard_apdu_encode)
{
    std::vector<uint8_t> cmd;

    /* case 1: no data, no Le */
    assert_true(rnp::smartcard::apdu_encode(0xCA, 0x00, 0x6E, {}, 0, cmd));
    assert_true(cmd == std::vector<uint8_t>({0x00, 0xCA, 0x00, 0x6E}));

    /* le 256 is encoded as 0x00 in the short form */
    assert_true(rnp::smartcard::apdu_encode(0xCA, 0x00, 0x6E, {}, 256, cmd));
    assert_true(cmd == std::vector<uint8_t>({0x00, 0xCA, 0x00, 0x6E, 0x00}));

    /* case 3: data, no Le */
    assert_true(rnp::smartcard::apdu_encode(0x2A, 0x9E, 0x9A, {0xAA, 0xBB}, 0, cmd));
    assert_true(cmd == std::vector<uint8_t>({0x00, 0x2A, 0x9E, 0x9A, 0x02, 0xAA, 0xBB}));

    /* case 4: data and Le */
    assert_true(rnp::smartcard::apdu_encode(0x20, 0x00, 0x81, {0x31}, 4, cmd));
    assert_true(cmd == std::vector<uint8_t>({0x00, 0x20, 0x00, 0x81, 0x01, 0x31, 0x04}));

    /* extended length: data longer than 254 */
    std::vector<uint8_t> data(255, 0x55);
    assert_true(rnp::smartcard::apdu_encode(0x2A, 0x9E, 0x9A, data, 0, cmd));
    assert_int_equal(cmd.size(), 4 + 3 + 255 + 2);
    assert_int_equal(cmd[4], 0x00);
    assert_int_equal(cmd[5], 0x00);
    assert_int_equal(cmd[6], 0xFF);
    assert_int_equal(cmd.back(), 0x00);
    assert_int_equal(cmd[cmd.size() - 2], 0x00);

    /* extended length with Le */
    data.resize(300);
    assert_true(rnp::smartcard::apdu_encode(0x2A, 0x9E, 0x9A, data, 256, cmd));
    assert_int_equal(cmd[5], 0x01);
    assert_int_equal(cmd[6], 0x2C);
    assert_int_equal(cmd[cmd.size() - 2], 0x01);
    assert_int_equal(cmd.back(), 0x00);

    /* extended Le of exactly 65536 is encoded as 0x0000 */
    assert_true(rnp::smartcard::apdu_encode(0x2A, 0x9E, 0x9A, {0x01}, 65536, cmd));
    assert_int_equal(cmd[cmd.size() - 2], 0x00);
    assert_int_equal(cmd.back(), 0x00);

    /* extended length without data is rejected */
    assert_false(rnp::smartcard::apdu_encode(0xCA, 0x00, 0x6E, {}, 300, cmd));

    /* data exceeding the 16-bit length field is rejected */
    std::vector<uint8_t> huge(0x10000, 0x01);
    assert_false(rnp::smartcard::apdu_encode(0x2A, 0x9E, 0x9A, huge, 0, cmd));
}

TEST_F(rnp_tests, test_smartcard_apdu_transact)
{
    using rnp::smartcard::ApduResult;
    using cmd_list = std::vector<std::vector<uint8_t>>;

    /* simple successful response */
    {
        ApduResult out;
        cmd_list   cmds;
        bool       ok = rnp::smartcard::apdu_transact(
          [&](const std::vector<uint8_t> &cmd, std::vector<uint8_t> &resp) {
              cmds.push_back(cmd);
              resp = {0xAA, 0xBB, 0x90, 0x00};
              return true;
          },
          0xCA,
          0x00,
          0x6E,
          {},
          256,
          out);
        assert_true(ok);
        assert_int_equal(cmds.size(), 1);
        assert_true(cmds[0] == std::vector<uint8_t>({0x00, 0xCA, 0x00, 0x6E, 0x00}));
        assert_true(out.ok());
        assert_true(out.data == std::vector<uint8_t>({0xAA, 0xBB}));
    }

    /* GET RESPONSE continuation (61xx) */
    {
        ApduResult out;
        cmd_list   cmds;
        bool       ok = rnp::smartcard::apdu_transact(
          [&](const std::vector<uint8_t> &cmd, std::vector<uint8_t> &resp) {
              cmds.push_back(cmd);
              if (cmds.size() == 1) {
                  resp = {0xAA, 0xBB, 0x61, 0x02};
              } else {
                  resp = {0xCC, 0xDD, 0x90, 0x00};
              }
              return true;
          },
          0xCA,
          0x00,
          0x6E,
          {},
          256,
          out);
        assert_true(ok);
        assert_int_equal(cmds.size(), 2);
        assert_true(cmds[0] == std::vector<uint8_t>({0x00, 0xCA, 0x00, 0x6E, 0x00}));
        assert_true(cmds[1] == std::vector<uint8_t>({0x00, 0xC0, 0x00, 0x00, 0x02}));
        assert_true(out.ok());
        assert_true(out.data == std::vector<uint8_t>({0xAA, 0xBB, 0xCC, 0xDD}));
    }

    /* 6Cxx: retry once with the exact Le reported by the card */
    {
        ApduResult out;
        cmd_list   cmds;
        bool       ok = rnp::smartcard::apdu_transact(
          [&](const std::vector<uint8_t> &cmd, std::vector<uint8_t> &resp) {
              cmds.push_back(cmd);
              if (cmds.size() == 1) {
                  resp = {0x6C, 0x04};
              } else {
                  resp = {0x11, 0x22, 0x33, 0x44, 0x90, 0x00};
              }
              return true;
          },
          0xCA,
          0x00,
          0x6E,
          {},
          256,
          out);
        assert_true(ok);
        assert_int_equal(cmds.size(), 2);
        assert_true(cmds[0] == std::vector<uint8_t>({0x00, 0xCA, 0x00, 0x6E, 0x00}));
        assert_true(cmds[1] == std::vector<uint8_t>({0x00, 0xCA, 0x00, 0x6E, 0x04}));
        assert_true(out.ok());
        assert_true(out.data == std::vector<uint8_t>({0x11, 0x22, 0x33, 0x44}));
    }

    /* 6C00 means 256 and is retried only once */
    {
        ApduResult out;
        cmd_list   cmds;
        bool       ok = rnp::smartcard::apdu_transact(
          [&](const std::vector<uint8_t> &cmd, std::vector<uint8_t> &resp) {
              cmds.push_back(cmd);
              resp = {0x6C, 0x00};
              return true;
          },
          0xCA,
          0x00,
          0x6E,
          {},
          256,
          out);
        assert_true(ok);
        assert_int_equal(cmds.size(), 2);
        assert_true(cmds[0] == cmds[1]);
        assert_int_equal(out.sw, 0x6C00);
    }

    /* transport errors and short responses fail */
    {
        ApduResult out;
        assert_false(rnp::smartcard::apdu_transact(
          [](const std::vector<uint8_t> &, std::vector<uint8_t> &) { return false; },
          0xCA,
          0x00,
          0x6E,
          {},
          256,
          out));
        assert_false(rnp::smartcard::apdu_transact(
          [](const std::vector<uint8_t> &, std::vector<uint8_t> &resp) {
              resp = {0x90};
              return true;
          },
          0xCA,
          0x00,
          0x6E,
          {},
          256,
          out));
    }

    /* a card that keeps answering 61xx without data is bounded */
    {
        ApduResult out;
        int        calls = 0;
        bool       ok = rnp::smartcard::apdu_transact(
          [&](const std::vector<uint8_t> &cmd, std::vector<uint8_t> &resp) {
              calls++;
              resp = {0x61, 0x10};
              return true;
          },
          0xCA,
          0x00,
          0x6E,
          {},
          256,
          out);
        assert_false(ok);
        assert_int_equal(calls, 257);
    }

    /* non-success status is passed through */
    {
        ApduResult out;
        bool       ok = rnp::smartcard::apdu_transact(
          [](const std::vector<uint8_t> &, std::vector<uint8_t> &resp) {
              resp = {0x63, 0xC3};
              return true;
          },
          0x20,
          0x00,
          0x81,
          {0x31, 0x32},
          0,
          out);
        assert_true(ok);
        assert_int_equal(out.sw, 0x63C3);
        assert_false(out.ok());
        assert_true(out.data.empty());
    }
}

TEST_F(rnp_tests, test_smartcard_card_info_extensions)
{
    std::vector<uint8_t> aid = test_card_aid();
    aid[6] = 0x03;
    aid[7] = 0x04;
    std::vector<uint8_t> hist = {0x00, 0x73, 0x03, 0x00, 0xC0, 0x00, 0x05, 0x90, 0x00};

    std::vector<uint8_t> fprs(60, 0);
    memset(fprs.data(), 0x11, 20);
    memset(fprs.data() + 20, 0x22, 20);
    std::vector<uint8_t> disc;
    tlv_append(disc, 0xC0, {0x25}); /* key import, algo attr change, KDF */
    tlv_append(disc, 0xC4, {0x01, 0x06, 0x08, 0x88, 0x03, 0x02, 0x01});
    tlv_append(disc, 0xC5, fprs);
    tlv_append(disc, 0xC7, std::vector<uint8_t>(20, 0xAA));
    tlv_append(disc, 0xC9, std::vector<uint8_t>(20, 0xCC));

    std::vector<uint8_t> top;
    tlv_append(top, 0x4F, aid);
    tlv_append(top, 0x5F52, hist);
    tlv_append(top, 0x73, disc);

    rnp::smartcard::CardInfo info;
    assert_true(rnp::smartcard::parse_card_info(make_tlv(0x6E, top), info));
    assert_int_equal(info.version_major, 3);
    assert_int_equal(info.version_minor, 4);
    assert_int_equal(info.state, 5);

    assert_true(info.has_caps);
    assert_true(info.caps.key_import);
    assert_true(info.caps.algo_attr_change);
    assert_true(info.caps.kdf);
    assert_false(info.caps.sm);
    assert_false(info.caps.get_challenge);

    assert_true(info.has_pins);
    assert_false(info.pins.pw1_single_use);
    assert_int_equal(info.pins.max_pw1, 6);
    assert_int_equal(info.pins.max_rc, 8);
    assert_int_equal(info.pins.max_pw3, 8);
    assert_true(info.pins.pw3_pin_block2);
    assert_false(info.pins.pw1_pin_block2);
    assert_int_equal(info.pins.retry_pw1, 3);
    assert_int_equal(info.pins.retry_rc, 2);
    assert_int_equal(info.pins.retry_pw3, 1);

    /* C7/C9 override the combined C5 fingerprint DO */
    assert_true(info.has_fprs[0]);
    assert_true(info.has_fprs[1]);
    assert_true(info.has_fprs[2]);
    assert_true(info.fprs[0] == std::vector<uint8_t>(20, 0xAA));
    assert_true(info.fprs[1] == std::vector<uint8_t>(20, 0x22));
    assert_true(info.fprs[2] == std::vector<uint8_t>(20, 0xCC));

    /* raw algorithm attribute template is preserved */
    rnp::smartcard::KeyAttr attr;
    rnp::smartcard::parse_key_attr({0x01, 0x08, 0x00, 0x00, 0x11, 0x00}, attr);
    assert_true(attr.raw == std::vector<uint8_t>({0x01, 0x08, 0x00, 0x00, 0x11, 0x00}));
    rnp::smartcard::parse_key_attr({}, attr);
    assert_true(attr.raw.empty());

    /* a malformed C7 does not override C5 */
    rnp::smartcard::CardInfo other;
    std::vector<uint8_t>     top2;
    std::vector<uint8_t>     disc2;
    tlv_append(disc2, 0xC5, fprs);
    tlv_append(disc2, 0xC7, std::vector<uint8_t>(19, 0xAA));
    tlv_append(top2, 0x4F, aid);
    tlv_append(top2, 0x73, disc2);
    assert_true(rnp::smartcard::parse_card_info(make_tlv(0x6E, top2), other));
    assert_true(other.fprs[0] == std::vector<uint8_t>(20, 0x11));

    /* PW status parsing */
    rnp::smartcard::PinStatus pins;
    assert_false(rnp::smartcard::parse_pw_status({0x01, 0x06, 0x08, 0x08, 3, 3}, pins));
    assert_true(rnp::smartcard::parse_pw_status({0x00, 0x86, 0x08, 0x88, 0, 3, 2}, pins));
    assert_true(pins.pw1_single_use);
    assert_true(pins.pw1_pin_block2);
    assert_int_equal(pins.max_pw1, 6);
    assert_true(pins.pw3_pin_block2);
    assert_int_equal(pins.retry_pw1, 0);
    assert_int_equal(pins.retry_rc, 3);
    assert_int_equal(pins.retry_pw3, 2);

    /* extended capabilities parsing */
    rnp::smartcard::ExtCaps caps;
    assert_false(rnp::smartcard::parse_ext_caps({}, caps));
    assert_true(rnp::smartcard::parse_ext_caps({0xFF}, caps));
    assert_true(caps.sm && caps.get_challenge && caps.key_import &&
                caps.chv_status_changeable && caps.private_dos && caps.algo_attr_change &&
                caps.decrypt && caps.kdf);

    /* historical state indicator */
    assert_int_equal(rnp::smartcard::historical_state(hist), 5);
    assert_int_equal(rnp::smartcard::historical_state({0x00, 0x00, 0x00}), 0);
    assert_int_equal(rnp::smartcard::historical_state({0x01, 0x00, 0x00, 0x05, 0x90, 0x00}),
                     0);
}

TEST_F(rnp_tests, test_smartcard_kdf_data)
{
    const uint8_t  salt_user[8] = {0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37};
    const uint8_t  salt_rc[8] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
    const uint8_t  salt_admin[8] = {0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48};
    const uint32_t iterations = 100000; /* 0x000186A0 */

    std::vector<uint8_t> kdf;
    assert_true(
      rnp::smartcard::build_kdf_data(salt_user, salt_rc, salt_admin, iterations, kdf));
    assert_int_equal(kdf.size(), 110);
    assert_true(rnp::smartcard::kdf_enabled(kdf));

    /* header: KDF_ITERSALTED_S2K, SHA-256, iteration count */
    assert_memory_equal(kdf.data(), "\x81\x01\x03\x82\x01\x08\x83\x04", 8);
    assert_int_equal(kdf[8], 0x00);
    assert_int_equal(kdf[9], 0x01);
    assert_int_equal(kdf[10], 0x86);
    assert_int_equal(kdf[11], 0xA0);

    /* salts at the offsets defined by the KDF data object */
    assert_memory_equal(kdf.data() + 14, salt_user, 8);
    assert_memory_equal(kdf.data() + 24, salt_rc, 8);
    assert_memory_equal(kdf.data() + 34, salt_admin, 8);

    /* initial password hashes match the S2K derivation of the default PINs */
    std::vector<uint8_t> derived;
    assert_true(
      rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x81, "123456", derived));
    assert_true(derived == std::vector<uint8_t>(kdf.begin() + 44, kdf.begin() + 76));
    assert_true(
      rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x83, "12345678", derived));
    assert_true(derived == std::vector<uint8_t>(kdf.begin() + 78, kdf.begin() + 110));
    /* the reset code salt is applied for p2 0x80 */
    assert_true(
      rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x80, "123456", derived));
    assert_false(derived == std::vector<uint8_t>(kdf.begin() + 44, kdf.begin() + 76));

    /* disabling data and malformed objects */
    std::vector<uint8_t> off = rnp::smartcard::kdf_disabled_data();
    assert_true(off == std::vector<uint8_t>({0x81, 0x01, 0x00}));
    assert_false(rnp::smartcard::kdf_enabled(off));
    assert_false(rnp::smartcard::kdf_enabled({}));
    kdf[2] = 0x00;
    assert_false(rnp::smartcard::kdf_enabled(kdf));
    kdf[2] = 0x03;
    kdf.resize(89);
    assert_false(rnp::smartcard::kdf_enabled(kdf));

    assert_false(rnp::smartcard::build_kdf_data(salt_user, salt_rc, salt_admin, 0, kdf));
    assert_false(rnp::smartcard::build_kdf_data(nullptr, salt_rc, salt_admin, 1000, kdf));
}

TEST_F(rnp_tests, test_smartcard_key_templates)
{
    using rnp::smartcard::KeyAttr;
    using rnp::smartcard::Tlv;

    /* algorithm attributes with a trailing import-format byte */
    KeyAttr attr;
    rnp::smartcard::parse_key_attr(
      {0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0xFF}, attr);
    assert_int_equal(attr.alg, 19);
    assert_int_equal(attr.oid.size(), 8);
    assert_true(attr.ecc_has_format);
    assert_int_equal(attr.ecc_format, 0xFF);
    assert_int_equal(attr.raw.size(), 10);
    assert_true(rnp::smartcard::attr_pubkey_alg(attr) == PGP_PKA_ECDSA);

    rnp::smartcard::parse_key_attr(
      {0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01, 0x00}, attr);
    assert_int_equal(attr.alg, 22);
    assert_int_equal(attr.oid.size(), 9);
    assert_true(attr.ecc_has_format);
    assert_int_equal(attr.ecc_format, 0x00);
    assert_true(rnp::smartcard::attr_pubkey_alg(attr) == PGP_PKA_EDDSA);

    /* RSA standard template */
    std::vector<uint8_t> e = {0x01, 0x00, 0x01};
    std::vector<uint8_t> p(4, 0xAA);
    std::vector<uint8_t> q(4, 0xBB);
    std::vector<uint8_t> tpl;
    assert_true(rnp::smartcard::build_rsa_import_template(0, 0, e, p, q, {}, {}, {}, {}, tpl));
    std::vector<Tlv> outer;
    assert_true(rnp::smartcard::parse_tlvs(tpl.data(), tpl.size(), outer));
    assert_int_equal(outer.size(), 1);
    assert_int_equal(outer[0].tag, 0x4D);
    std::vector<Tlv> inner;
    assert_true(
      rnp::smartcard::parse_tlvs(outer[0].value.data(), outer[0].value.size(), inner));
    assert_int_equal(inner.size(), 3);
    assert_int_equal(inner[0].tag, 0xB6);
    assert_true(inner[0].value.empty());
    assert_int_equal(inner[1].tag, 0x7F48);
    assert_true(inner[1].value == std::vector<uint8_t>({0x91, 0x03, 0x92, 0x04, 0x93, 0x04}));
    assert_int_equal(inner[2].tag, 0x5F48);
    std::vector<uint8_t> expected = e;
    expected.insert(expected.end(), p.begin(), p.end());
    expected.insert(expected.end(), q.begin(), q.end());
    assert_true(inner[2].value == expected);

    /* RSA CRT template with iqmp, dmp1 and dmq1 */
    std::vector<uint8_t> iqmp = {0x01};
    std::vector<uint8_t> dmp1 = {0x02};
    std::vector<uint8_t> dmq1 = {0x03};
    assert_true(
      rnp::smartcard::build_rsa_import_template(1, 2, e, p, q, iqmp, dmp1, dmq1, {}, tpl));
    outer.clear();
    assert_true(rnp::smartcard::parse_tlvs(tpl.data(), tpl.size(), outer));
    inner.clear();
    assert_true(
      rnp::smartcard::parse_tlvs(outer[0].value.data(), outer[0].value.size(), inner));
    assert_int_equal(inner[0].tag, 0xB8);
    assert_true(inner[1].value ==
                std::vector<uint8_t>(
                  {0x91, 0x03, 0x92, 0x04, 0x93, 0x04, 0x94, 0x01, 0x95, 0x01, 0x96, 0x01}));
    assert_int_equal(inner[2].value.size(), 3 + 4 + 4 + 1 + 1 + 1);

    /* RSA CRT template with the modulus (format 3) */
    std::vector<uint8_t> n(8, 0xCC);
    assert_true(
      rnp::smartcard::build_rsa_import_template(2, 3, e, p, q, iqmp, dmp1, dmq1, n, tpl));
    outer.clear();
    assert_true(rnp::smartcard::parse_tlvs(tpl.data(), tpl.size(), outer));
    inner.clear();
    assert_true(
      rnp::smartcard::parse_tlvs(outer[0].value.data(), outer[0].value.size(), inner));
    assert_int_equal(inner[0].tag, 0xA4);
    assert_true(
      inner[1].value ==
      std::vector<uint8_t>(
        {0x91, 0x03, 0x92, 0x04, 0x93, 0x04, 0x94, 0x01, 0x95, 0x01, 0x96, 0x01, 0x97, 0x08}));
    assert_int_equal(inner[2].value.size(), 3 + 4 + 4 + 1 + 1 + 1 + 8);

    /* invalid RSA templates */
    assert_false(
      rnp::smartcard::build_rsa_import_template(0, 2, e, p, q, {}, dmp1, dmq1, {}, tpl));
    assert_false(
      rnp::smartcard::build_rsa_import_template(0, 1, e, p, q, {}, {}, {}, {}, tpl));
    assert_false(
      rnp::smartcard::build_rsa_import_template(3, 0, e, p, q, {}, {}, {}, {}, tpl));
    assert_false(
      rnp::smartcard::build_rsa_import_template(0, 4, e, p, q, {}, {}, {}, {}, tpl));
    assert_false(
      rnp::smartcard::build_rsa_import_template(0, 0, {}, p, q, {}, {}, {}, {}, tpl));

    /* ECC template with and without the public key */
    std::vector<uint8_t> d(32, 0x11);
    std::vector<uint8_t> pub(33, 0x22);
    assert_true(rnp::smartcard::build_ecc_import_template(2, d, pub, tpl));
    outer.clear();
    assert_true(rnp::smartcard::parse_tlvs(tpl.data(), tpl.size(), outer));
    inner.clear();
    assert_true(
      rnp::smartcard::parse_tlvs(outer[0].value.data(), outer[0].value.size(), inner));
    assert_int_equal(inner[0].tag, 0xA4);
    assert_true(inner[1].value == std::vector<uint8_t>({0x92, 0x20, 0x99, 0x21}));
    std::vector<uint8_t> expected2 = d;
    expected2.insert(expected2.end(), pub.begin(), pub.end());
    assert_true(inner[2].value == expected2);

    assert_true(rnp::smartcard::build_ecc_import_template(0, d, {}, tpl));
    outer.clear();
    assert_true(rnp::smartcard::parse_tlvs(tpl.data(), tpl.size(), outer));
    inner.clear();
    assert_true(
      rnp::smartcard::parse_tlvs(outer[0].value.data(), outer[0].value.size(), inner));
    assert_int_equal(inner[0].tag, 0xB6);
    assert_true(inner[1].value == std::vector<uint8_t>({0x92, 0x20}));
    assert_true(inner[2].value == d);

    assert_false(rnp::smartcard::build_ecc_import_template(-1, d, {}, tpl));
    assert_false(rnp::smartcard::build_ecc_import_template(0, {}, {}, tpl));
}

TEST_F(rnp_tests, test_smartcard_rsa_crt_params)
{
    pgp::rsa::Key key;
    auto          set_mpi = [](pgp::mpi &m, const char *hex) {
        auto v = rnp::hex_to_bin(hex);
        m.assign(v.data(), v.size());
    };
    /* p = 61, q = 53, e = 17, d = 2753 (17 * 2753 = 1 mod 3120) */
    set_mpi(key.p, "3D");
    set_mpi(key.q, "35");
    set_mpi(key.e, "11");
    set_mpi(key.d, "0AC1");
    set_mpi(key.n, "0CA1");
    pgp::mpi iqmp;
    pgp::mpi dmp1;
    pgp::mpi dmq1;
    assert_true(pgp::rsa::card_crt_params(key, iqmp, dmp1, dmq1));
    /* q^-1 mod p = 38; d mod (p-1) = 53; d mod (q-1) = 49 */
    assert_int_equal(iqmp.size(), 1);
    assert_int_equal(iqmp[0], 38);
    assert_int_equal(dmp1.size(), 1);
    assert_int_equal(dmp1[0], 53);
    assert_int_equal(dmq1.size(), 1);
    assert_int_equal(dmq1[0], 49);

    pgp::rsa::Key empty;
    assert_false(pgp::rsa::card_crt_params(empty, iqmp, dmp1, dmq1));
}

TEST_F(rnp_tests, test_smartcard_algorithm_handlers)
{
    using namespace rnp::smartcard;

    class TestHandler : public AlgorithmHandler {
      public:
        pgp_pubkey_alg_t     alg{PGP_PKA_EDDSA};
        std::vector<uint8_t> sig{0xAA, 0xBB, 0xCC};
        std::vector<uint8_t> packet{0x99, 0x01, 0x02};
        std::vector<uint8_t> fingerprint{20, 0xAB};
        bool                 sign_called{};
        bool                 decrypt_called{};
        bool                 generate_called{};
        bool                 import_called{};
        int                  last_slot{-1};

        bool
        matches(const KeyAttr &attr) const override
        {
            return (attr.alg == 0x77) && (attr.raw.size() >= 2) && (attr.raw[1] == 0x01);
        }

        pgp_pubkey_alg_t
        key_alg(const KeyAttr &attr) const override
        {
            return (attr.alg == 0x77) ? alg : PGP_PKA_NOTHING;
        }

        rnp_result_t
        sign(const CardSession &session,
             pgp_hash_alg_t,
             const std::vector<uint8_t> &,
             std::vector<uint8_t> &raw_sig) override
        {
            sign_called = true;
            last_slot = session.slot;
            raw_sig = sig;
            return RNP_SUCCESS;
        }

        rnp_result_t
        decrypt(const CardSession &,
                const pgp_pk_sesskey_t &,
                const pgp::EncMaterial &,
                rnp::secure_bytes &out) override
        {
            decrypt_called = true;
            out.assign(sig.begin(), sig.end());
            return RNP_SUCCESS;
        }

        rnp_result_t
        generate(const CardSession &session,
                 const TokenKeyGenParams &,
                 std::vector<uint8_t> &out_packet,
                 std::vector<uint8_t> &out_fingerprint) override
        {
            generate_called = true;
            last_slot = session.slot;
            out_packet = packet;
            out_fingerprint = fingerprint;
            return RNP_SUCCESS;
        }

        rnp_result_t
        import_key(const CardSession &session, rnp::Key &) override
        {
            import_called = true;
            last_slot = session.slot;
            return RNP_SUCCESS;
        }
    };

    struct RegistryGuard {
        ~RegistryGuard()
        {
            clear_algorithm_handlers();
        }
    } guard;

    KeyAttr attr;
    parse_key_attr({0x77, 0x01, 0x02, 0x03}, attr);
    assert_int_equal(attr.alg, 0x77);
    assert_false(attr_supports_key(attr, PGP_PKA_EDDSA));
    assert_false(attr_supports_key(attr, PGP_PKA_ECDSA));

    auto handler = std::make_shared<TestHandler>();
    register_algorithm_handler(handler);
    /* registering the same handler twice keeps a single entry */
    register_algorithm_handler(handler);

    assert_true(attr_supports_key(attr, PGP_PKA_EDDSA));
    assert_false(attr_supports_key(attr, PGP_PKA_ECDSA));
    assert_true(algorithm_handler(attr) == handler);

    /* built-in attributes keep working without a handler */
    KeyAttr rsa;
    parse_key_attr({0x01, 0x08, 0x00, 0x00, 0x11, 0x00}, rsa);
    assert_true(attr_supports_key(rsa, PGP_PKA_RSA));
    assert_true(algorithm_handler(rsa) == nullptr);

    CardSession session;
    session.slot = 1;
    session.info.attrs[1] = attr;
    bool io_called = false;
    session.io = [&io_called](const std::vector<uint8_t> &, std::vector<uint8_t> &) {
        io_called = true;
        return true;
    };

    std::vector<uint8_t> raw;
    assert_rnp_success(
      algorithm_handler_sign(session, PGP_PKA_EDDSA, PGP_HASH_SHA256, {1, 2, 3}, raw));
    assert_true(handler->sign_called);
    assert_int_equal(handler->last_slot, 1);
    assert_true(raw == handler->sig);
    assert_false(io_called);

    handler->sign_called = false;
    raw.clear();
    assert_int_equal(
      algorithm_handler_sign(session, PGP_PKA_ECDSA, PGP_HASH_SHA256, {1, 2, 3}, raw),
      RNP_ERROR_NOT_SUPPORTED);
    assert_false(handler->sign_called);

    CardSession bad = session;
    bad.slot = 3;
    assert_int_equal(
      algorithm_handler_sign(bad, PGP_PKA_EDDSA, PGP_HASH_SHA256, {1, 2, 3}, raw),
      RNP_ERROR_BAD_PARAMETERS);

    pgp_pk_sesskey_t     sesskey{};
    pgp::ECDHEncMaterial enc{};
    rnp::secure_bytes    out;
    assert_rnp_success(algorithm_handler_decrypt(session, PGP_PKA_EDDSA, sesskey, enc, out));
    assert_true(handler->decrypt_called);
    assert_int_equal(out.size(), 3);
    assert_int_equal(out[0], 0xAA);
    assert_int_equal(algorithm_handler_decrypt(session, PGP_PKA_ECDSA, sesskey, enc, out),
                     RNP_ERROR_NOT_SUPPORTED);

    TokenKeyGenParams gen_params;
    gen_params.slot = 1;
    std::vector<uint8_t> gen_packet;
    std::vector<uint8_t> gen_fpr;
    assert_rnp_success(algorithm_handler_generate(session, gen_params, gen_packet, gen_fpr));
    assert_true(handler->generate_called);
    assert_int_equal(handler->last_slot, 1);
    assert_true(gen_packet == handler->packet);
    assert_true(gen_fpr == handler->fingerprint);
    assert_int_equal(algorithm_handler_generate(bad, gen_params, gen_packet, gen_fpr),
                     RNP_ERROR_BAD_PARAMETERS);

    rnp::Key key;
    assert_rnp_success(algorithm_handler_import_key(session, PGP_PKA_EDDSA, key));
    assert_true(handler->import_called);
    assert_int_equal(handler->last_slot, 1);
    assert_int_equal(algorithm_handler_import_key(session, PGP_PKA_ECDSA, key),
                     RNP_ERROR_NOT_SUPPORTED);
    assert_int_equal(algorithm_handler_import_key(bad, PGP_PKA_EDDSA, key),
                     RNP_ERROR_BAD_PARAMETERS);

    /* the optional operations default to not supported */
    class MinimalHandler : public AlgorithmHandler {
      public:
        bool
        matches(const KeyAttr &) const override
        {
            return false;
        }
        pgp_pubkey_alg_t
        key_alg(const KeyAttr &) const override
        {
            return PGP_PKA_NOTHING;
        }
        rnp_result_t
        sign(const CardSession &,
             pgp_hash_alg_t,
             const std::vector<uint8_t> &,
             std::vector<uint8_t> &) override
        {
            return RNP_ERROR_NOT_SUPPORTED;
        }
        rnp_result_t
        decrypt(const CardSession &,
                const pgp_pk_sesskey_t &,
                const pgp::EncMaterial &,
                rnp::secure_bytes &) override
        {
            return RNP_ERROR_NOT_SUPPORTED;
        }
    };
    MinimalHandler minimal;
    assert_int_equal(minimal.generate(session, gen_params, gen_packet, gen_fpr),
                     RNP_ERROR_NOT_SUPPORTED);
    assert_int_equal(minimal.import_key(session, key), RNP_ERROR_NOT_SUPPORTED);

    clear_algorithm_handlers();
    assert_true(algorithm_handler(attr) == nullptr);
    assert_false(attr_supports_key(attr, PGP_PKA_EDDSA));
}

TEST_F(rnp_tests, test_fuzz_smartcard)
{
    auto data = test_card_application_data();
    assert_int_equal(smartcard_LLVMFuzzerTestOneInput(data.data(), data.size()), 0);

    std::vector<uint8_t> bad = {0x6E, 0x82, 0xFF, 0xFF, 0x61, 0x00, 0x6C, 0x00};
    assert_int_equal(smartcard_LLVMFuzzerTestOneInput(bad.data(), bad.size()), 0);

    std::vector<uint8_t> empty;
    assert_int_equal(smartcard_LLVMFuzzerTestOneInput(empty.data(), empty.size()), 0);
}
