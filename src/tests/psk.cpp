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
#include <nlohmann/json.hpp>
#include "crypto/hkdf.hpp"
#include "librepgp/stream-armor.h"
#include "rnp_tests.h"
#include "support.h"
#include "librepgp/stream-key.h"
#include "librepgp/stream-packet.h"
#include "librepgp/stream-common.h"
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
build_psk_packet(uint8_t                     version,
                 uint8_t                     wire_alg,
                 uint8_t                     salg,
                 uint8_t                     usage,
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
    (void) init_mem_dest(&dst, NULL, 0);
    body.write(dst);
    auto *               mem = static_cast<uint8_t *>(mem_dest_get_memory(&dst));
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
    const auto   bytes = valid_psk_packet();
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp_key_pkt_t pkt;
    assert_rnp_success(pkt.parse(src));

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
    auto *               mem = static_cast<uint8_t *>(mem_dest_get_memory(&dst));
    std::vector<uint8_t> out(mem, mem + dst.writeb);
    dst_close(&dst, true);
    EXPECT_EQ(out, bytes);
}

TEST_F(rnp_tests, psk_fingerprint)
{
    const auto   bytes = valid_psk_packet();
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp_key_pkt_t pkt;
    assert_rnp_success(pkt.parse(src));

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
}

TEST_F(rnp_tests, psk_rejects_nonzero_algorithm)
{
    auto bytes = build_psk_packet(6, 1, PGP_SA_AES_256, 0, filled(32, 0x5A), filled(32, 0xA5));
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp_key_pkt_t pkt;
    assert_rnp_failure(pkt.parse(src));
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
    }
}

TEST_F(rnp_tests, psk_pkesk_draft_vector)
{
    /* Appendix A.1: a Transferable Secret Key consisting of a v6 persistent
     * symmetric key packet (AES-128). */
    static const std::string armor =
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n";
    pgp_source_t asrc_mem;
    assert_rnp_success(init_mem_src(&asrc_mem, armor.data(), armor.size(), false));
    rnp::ArmoredSource asrc(asrc_mem, rnp::ArmoredSource::AllowBinary);
    pgp_key_pkt_t      pkt;
    assert_rnp_success(pkt.parse(asrc.src()));
    assert_rnp_success(decrypt_secret_key(&pkt, nullptr));
    auto *mat = dynamic_cast<pgp::PersistentSymmetricKeyMaterial *>(pkt.material.get());
    ASSERT_NE(mat, nullptr);
    EXPECT_EQ(mat->symm_alg(), PGP_SA_AES_128);
    EXPECT_EQ(mat->key(), rnp::hex_to_bin("4f8681aa678cde8465ba0b85256a40bd"));
    /* the fingerprint from Appendix A.1 */
    pgp::Fingerprint fp(pkt);
    EXPECT_EQ(
      fp.vec(),
      rnp::hex_to_bin("eeea1e834ed8aacf3d938a5ccc6a177fcb7775c290eb02c3c17e5fdaa559b2a5"));

    /* Appendix A.2: a v6 PKESK, AES-128 key in OCB mode */
    pgp::PSKEncMaterial enc;
    enc.version = PGP_PKSK_V6;
    enc.aead_alg = PGP_AEAD_OCB;
    enc.salt =
      rnp::hex_to_bin("5a3c5ceaec3a976daaaaa495c09071499d379d74188213dd764e4f40918743c2");
    enc.ct =
      rnp::hex_to_bin("25e5884dc13bcf40d5ab41b3bc23306ebb1907b4d586b2d678e21c496a8bf35a");

    /* Section 7.4 derivation vector: the key-encryption key and IV */
    std::vector<uint8_t> info = {(uint8_t)(PGP_PKT_PK_SESSION_KEY | 0xC0),
                                 6,
                                 (uint8_t) PGP_SA_AES_128,
                                 (uint8_t) PGP_AEAD_OCB};
    auto                 hkdf = rnp::Hkdf::create(PGP_HASH_SHA512);
    ASSERT_NE(hkdf, nullptr);
    std::vector<uint8_t> okm(
      pgp_key_size(PGP_SA_AES_128) + pgp_cipher_aead_nonce_len(PGP_AEAD_OCB), 0);
    hkdf->extract_expand(enc.salt.data(),
                         enc.salt.size(),
                         mat->key().data(),
                         mat->key().size(),
                         info.data(),
                         info.size(),
                         okm.data(),
                         okm.size());
    EXPECT_EQ(std::vector<uint8_t>(okm.begin(), okm.end()),
              rnp::hex_to_bin("a64e6ac3aa262e42da23d5a14470857b"
                              "2d9c726a1b01f60f3b05b89cb887f9"));

    /* NOTE: revision 05 of the draft prints a 32-octet "encrypted session
     * key" for this vector, which cannot hold the stated 32-octet AES-256
     * session key plus the 16-octet OCB tag. The derivation values above are
     * self-consistent (and asserted), so the AEAD layer is validated with a
     * round-trip instead of the draft's ciphertext. */

    /* Section 7.2: a fresh encryption decrypts back to the session key. */
    rnp::secure_bytes   sesskey(32, 0x42);
    pgp::PSKEncMaterial enc2;
    enc2.version = PGP_PKSK_V6;
    enc2.aead_alg = pgp_cipher_aead_default();
    assert_int_not_equal(enc2.aead_alg, PGP_AEAD_NONE);
    assert_rnp_success(mat->encrypt(global_ctx, enc2, sesskey));
    EXPECT_EQ(enc2.salt.size(), pgp::PSKEncMaterial::SALT_LEN);
    EXPECT_EQ(enc2.ct.size(), sesskey.size() + pgp_cipher_aead_tag_len(enc2.aead_alg));
    rnp::secure_bytes back;
    assert_rnp_success(mat->decrypt(global_ctx, back, enc2));
    EXPECT_EQ(back, sesskey);

    /* Tampering with the ciphertext must fail the authentication tag. */
    enc2.ct[0] ^= 1;
    rnp::secure_bytes tampered;
    assert_rnp_failure(mat->decrypt(global_ctx, tampered, enc2));
}

TEST_F(rnp_tests, psk_signature_roundtrip)
{
    /* Appendix A.1 key */
    static const std::string armor =
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n";
    pgp_source_t asrc_mem;
    assert_rnp_success(init_mem_src(&asrc_mem, armor.data(), armor.size(), false));
    rnp::ArmoredSource asrc(asrc_mem, rnp::ArmoredSource::AllowBinary);
    pgp_key_pkt_t      pkt;
    assert_rnp_success(pkt.parse(asrc.src()));
    assert_rnp_success(decrypt_secret_key(&pkt, nullptr));
    auto *mat = dynamic_cast<pgp::PersistentSymmetricKeyMaterial *>(pkt.material.get());
    ASSERT_NE(mat, nullptr);

    /* sign a digest; the material layout is AEAD alg || salt || tag */
    const rnp::secure_bytes digest(32, 0x77);
    pgp::PSKSigMaterial     sig(PGP_HASH_SHA256);
    assert_rnp_success(mat->sign(global_ctx, sig, digest));
    EXPECT_EQ(sig.salt.size(), pgp::PSKSigMaterial::SALT_LEN);
    EXPECT_EQ(sig.tag.size(), pgp_cipher_aead_tag_len(sig.aead_alg));
    assert_rnp_success(mat->verify(global_ctx, sig, digest));

    /* a different digest must not verify */
    const rnp::secure_bytes other(32, 0x78);
    assert_rnp_failure(mat->verify(global_ctx, sig, other));

    /* tampered tag must not verify */
    sig.tag[0] ^= 1;
    assert_rnp_failure(mat->verify(global_ctx, sig, digest));
}

TEST_F(rnp_tests, psk_signature_rejects_v4)
{
    /* the persistent symmetric algorithm may only appear in version 6
     * signatures */
    const std::vector<uint8_t> v4sig = {4,
                                        0x00, /* type */
                                        0x00, /* palg 0 */
                                        (uint8_t) PGP_HASH_SHA256,
                                        0,
                                        0,
                                        0,
                                        0};
    pgp_source_t               src;
    assert_rnp_success(init_mem_src(&src, v4sig.data(), v4sig.size(), false));
    pgp::pkt::Signature sig;
    assert_rnp_failure(sig.parse(src));
}

TEST_F(rnp_tests, psk_ffi_import_export)
{
    /* Import the Appendix A.1 transferable secret key through the FFI, export
     * it back, and check the section 6 rule that a public export skips it. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    static const std::string armor =
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n";
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) armor.data(), armor.size(), true));
    /* the draft does not require a self-signature for a PSK-only TSK */
    rnp_result_t imp = rnp_import_keys(ffi, input, RNP_LOAD_SAVE_SECRET_KEYS, NULL);
    rnp_input_destroy(input);
    assert_rnp_success(imp);
    size_t count = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    EXPECT_EQ(count, 1);

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi,
                                      "fingerprint",
                                      "eeea1e834ed8aacf3d938a5ccc6a177f"
                                      "cb7775c290eb02c3c17e5fdaa559b2a5",
                                      &key));
    ASSERT_NE(key, nullptr);

    /* a public export must not contain the persistent symmetric key */
    rnp_output_t pub = NULL;
    assert_rnp_success(rnp_output_to_memory(&pub, 0));
    assert_rnp_failure(rnp_key_export(key, pub, RNP_KEY_EXPORT_PUBLIC));
    rnp_output_destroy(pub);

    /* the secret export round-trips */
    rnp_output_t sec = NULL;
    assert_rnp_success(rnp_output_to_memory(&sec, 0));
    assert_rnp_success(rnp_key_export(key, sec, RNP_KEY_EXPORT_SECRET));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(sec, &buf, &len, false));
    ASSERT_GT(len, 0);

    rnp_ffi_t ffi2 = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi2, "GPG", "GPG"));
    rnp_input_t input2 = NULL;
    assert_rnp_success(rnp_input_from_memory(&input2, buf, len, false));
    assert_rnp_success(rnp_import_keys(ffi2, input2, RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_key_handle_t key2 = NULL;
    assert_rnp_success(rnp_locate_key(ffi2,
                                      "fingerprint",
                                      "eeea1e834ed8aacf3d938a5ccc6a177f"
                                      "cb7775c290eb02c3c17e5fdaa559b2a5",
                                      &key2));
    ASSERT_NE(key2, nullptr);

    rnp_input_destroy(input2);
    rnp_output_destroy(sec);
    rnp_key_handle_destroy(key);
    rnp_key_handle_destroy(key2);
    rnp_ffi_destroy(ffi);
    rnp_ffi_destroy(ffi2);
}

/* Neither of the two revocation entry points may issue a revocation signature
 * for a persistent symmetric key (section 6.1 of the draft):
 * rnp_key_revoke() and rnp_key_export_revocation() must agree (issue #2708). */
TEST_F(rnp_tests, psk_revocation_refused)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    static const std::string armor =
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n";
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) armor.data(), armor.size(), true));
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi,
                                      "fingerprint",
                                      "eeea1e834ed8aacf3d938a5ccc6a177f"
                                      "cb7775c290eb02c3c17e5fdaa559b2a5",
                                      &key));
    ASSERT_NE(key, nullptr);

    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_failure(rnp_key_revoke(key, 0, "SHA256", "retired", NULL));
    assert_rnp_failure(rnp_key_export_revocation(key, output, 0, "SHA256", "retired", NULL));
    rnp_output_destroy(output);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

/* Decrypt one of the draft's Appendix A messages with the Appendix A.1 key:
 * A.2 is a v6 PKESK + v2 SEIPD, A.3 is a v3 PKESK + v1 SEIPD. The armored
 * messages are the draft's own bytes, so a successful decrypt to "Hello
 * World" is the interop check for the whole PKESK path. */
static void
decrypt_draft_message(const std::string &armor)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    static const std::string keyarmor =
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n";
    rnp_input_t keyin = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&keyin, (const uint8_t *) keyarmor.data(), keyarmor.size(), true));
    assert_rnp_success(rnp_import_keys(ffi, keyin, RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(keyin);

    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) armor.data(), armor.size(), true));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_decrypt(ffi, input, output));

    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    EXPECT_EQ(std::string(buf, buf + len), "Hello World");

    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_decrypt_draft_a2_v6_pkesk)
{
    if (!ocb_mode_supported()) {
        GTEST_SKIP() << "draft vector requires OCB";
    }
    /* Appendix A.2: v6 PKESK (AES-128/OCB KEK) + v2 SEIPD (AES-256/GCM) */
    static const std::string msg =
      "-----BEGIN PGP MESSAGE-----\n"
      "wXUGIQbu6h6DTtiqzz2TilzMahd/y3d1wpDrAsPBfl/apVmypQACWjxc6uw6\n"
      "l22qqqSVwJBxSZ03nXQYghPddk5PQJGHQ8L2bADc0Me4GKcpz1SEfGaRxAqt\n"
      "fkmO2J4WRfPr3ciaacmwbL2EE4TWbUC3nKnyaeHSVwIJAwzL9pRdO5Sazs1T\n"
      "1f6fl9MfUD/3NqbADxVAiGMbw7e3QbKrMsX0ulYJRsi61DQVummllYExiVnt\n"
      "K7uBUriICKUzqo+8Q2V8HpMeyV+audJkp62Yuw==\n"
      "-----END PGP MESSAGE-----\n";
    decrypt_draft_message(msg);
}

TEST_F(rnp_tests, psk_decrypt_draft_a3_v3_pkesk)
{
    if (!ocb_mode_supported()) {
        GTEST_SKIP() << "draft vector requires OCB";
    }
    /* Appendix A.3: v3 PKESK (AES-128/OCB KEK) + v1 SEIPD */
    static const std::string msg =
      "-----BEGIN PGP MESSAGE-----\n"
      "wVwD7uoeg07Yqs8AAuvkkq5zcghyUHMUZa6aZS90Ro/C+7vJFoRjkKCUKRCa\n"
      "DcKFbmZ3oFj3lq28Ibe8hkTfqr8SLDTcl0P7TnkufzeHBvH6AwPYNCEhvPKS\n"
      "yyoL/tI8AThJZhgKkUZDFTKhU8CY4r7dCpbAUGz4wjVMseFDKZOAc+ywKt4s\n"
      "nrX5PNU9VtHTO1ceJmJJq2DKrH+Y\n"
      "=+t4C\n"
      "-----END PGP MESSAGE-----\n";
    decrypt_draft_message(msg);
}

TEST_F(rnp_tests, psk_usable_for_all_operations)
{
    /* section 6.1: implicitly allowed for all usages, and valid without a
     * self-signature (it cannot have one) */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    static const std::string keyarmor =
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n";
    rnp_input_t keyin = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&keyin, (const uint8_t *) keyarmor.data(), keyarmor.size(), true));
    assert_rnp_success(rnp_import_keys(ffi, keyin, RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(keyin);

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi,
                                      "fingerprint",
                                      "eeea1e834ed8aacf3d938a5ccc6a177f"
                                      "cb7775c290eb02c3c17e5fdaa559b2a5",
                                      &key));
    ASSERT_NE(key, nullptr);
    bool valid = false;
    assert_rnp_success(rnp_key_is_valid(key, &valid));
    EXPECT_TRUE(valid);
    /* it cannot be revoked (section 6.1) */
    bool revoked = true;
    assert_rnp_success(rnp_key_is_revoked(key, &revoked));
    EXPECT_FALSE(revoked);
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(key, &alg));
    ASSERT_NE(alg, nullptr);
    rnp_buffer_destroy(alg);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_v3_pkesk_predicates)
{
    /* section 7.2: no OpenPGP checksum, and the algorithm identifier is
     * encrypted with the session key */
    EXPECT_FALSE(have_pkesk_checksum(PGP_PKA_PERSISTENT_SYMMETRIC));
    EXPECT_TRUE(do_encrypt_pkesk_v3_alg_id(PGP_PKA_PERSISTENT_SYMMETRIC));
    /* unchanged for the pre-existing algorithms */
    EXPECT_TRUE(have_pkesk_checksum(PGP_PKA_RSA));
    EXPECT_TRUE(do_encrypt_pkesk_v3_alg_id(PGP_PKA_RSA));
}

TEST_F(rnp_tests, psk_grip_is_public)
{
    /* the grip depends on the public parameters only: same seed, same grip,
     * with or without the secret material */
    pgp_key_pkt_t pkt1;
    pkt1.tag = PGP_PKT_PERSISTENT_SYMMETRIC_KEY;
    pkt1.version = PGP_V6;
    pkt1.alg = PGP_PKA_PERSISTENT_SYMMETRIC;
    pkt1.material = pgp::KeyMaterial::create(PGP_PKA_PERSISTENT_SYMMETRIC);
    auto *mat1 = dynamic_cast<pgp::PersistentSymmetricKeyMaterial *>(pkt1.material.get());
    ASSERT_NE(mat1, nullptr);
    /* populate via parse: build a public-only body and a secret one */
    pgp_packet_body_t pub(PGP_PKT_RESERVED);
    pub.add_byte((uint8_t) PGP_SA_AES_128);
    pub.add(filled(32, 0x11));
    pgp_packet_body_t pubcpy(PGP_PKT_RESERVED);
    pubcpy.add(pub.data(), pub.size());
    ASSERT_TRUE(mat1->parse(pubcpy));
    const auto grip_pub = mat1->grip();

    pgp_packet_body_t sec(PGP_PKT_RESERVED);
    sec.add(filled(32, 0x22));
    pgp_packet_body_t seccpy(PGP_PKT_RESERVED);
    seccpy.add(sec.data(), sec.size());
    ASSERT_TRUE(mat1->parse_secret(seccpy));
    EXPECT_EQ(mat1->grip(), grip_pub);
}

/* Import the Appendix A.1 key into an FFI and return its handle. */
static void
ffi_with_draft_key(rnp_ffi_t *ffi, rnp_key_handle_t *key)
{
    assert_rnp_success(rnp_ffi_create(ffi, "GPG", "GPG"));
    static const std::string keyarmor =
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n";
    rnp_input_t keyin = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&keyin, (const uint8_t *) keyarmor.data(), keyarmor.size(), true));
    assert_rnp_success(rnp_import_keys(*ffi, keyin, RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(keyin);
    *key = NULL;
    assert_rnp_success(rnp_locate_key(*ffi,
                                      "fingerprint",
                                      "eeea1e834ed8aacf3d938a5ccc6a177f"
                                      "cb7775c290eb02c3c17e5fdaa559b2a5",
                                      key));
}

TEST_F(rnp_tests, psk_sentinel_does_not_shadow_legacy_algorithms)
{
    /* The internal representation of the persistent symmetric algorithm
     * (wire ID 0) must not shadow the algorithm identifiers rnp 0.18.x
     * used for its provisional post-quantum algorithms (105-119, see
     * issue #2370): those keys keep hitting the legacy diagnostics. */
    assert_null(pgp::KeyMaterial::create((pgp_pubkey_alg_t) 111));
    assert_null(pgp::KeyMaterial::create((pgp_pubkey_alg_t) 119));
    assert_non_null(pgp::KeyMaterial::create(PGP_PKA_PERSISTENT_SYMMETRIC));
}

TEST_F(rnp_tests, psk_encrypt_to_and_decrypt)
{
    /* end-to-end through the encrypt path: a v6 PKESK is written for the
     * persistent symmetric key recipient (fresh salt, HKDF-derived KEK), and
     * the message decrypts back with the same key */
    const std::string msg = "Hello World from rnp";
    rnp_key_handle_t  key = NULL;
    rnp_ffi_t         ffi = NULL;
    ffi_with_draft_key(&ffi, &key);
    ASSERT_NE(key, nullptr);
    assert_rnp_success(rnp_ffi_set_log_fd(ffi, 2));

    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), true));
    rnp_output_t encrypted = NULL;
    assert_rnp_success(rnp_output_to_memory(&encrypted, 0));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, encrypted));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);

    uint8_t *enc = NULL;
    size_t   enclen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(encrypted, &enc, &enclen, false));
    ASSERT_GT(enclen, 0);

    rnp_input_t encin = NULL;
    assert_rnp_success(rnp_input_from_memory(&encin, enc, enclen, false));
    rnp_output_t decrypted = NULL;
    assert_rnp_success(rnp_output_to_memory(&decrypted, 0));
    assert_rnp_success(rnp_decrypt(ffi, encin, decrypted));

    uint8_t *dec = NULL;
    size_t   declen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(decrypted, &dec, &declen, false));
    EXPECT_EQ(std::string(dec, dec + declen), msg);

    rnp_input_destroy(encin);
    rnp_output_destroy(encrypted);
    rnp_output_destroy(decrypted);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_sign_and_verify)
{
    /* end-to-end through the sign path: a v6 signature with the persistent
     * symmetric algorithm (AEAD tag over the empty string with the digest as
     * associated data), verified back with the same key */
    const std::string msg = "Hello World from rnp";
    rnp_key_handle_t  key = NULL;
    rnp_ffi_t         ffi = NULL;
    ffi_with_draft_key(&ffi, &key);
    ASSERT_NE(key, nullptr);

    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), true));
    rnp_output_t signedmsg = NULL;
    assert_rnp_success(rnp_output_to_memory(&signedmsg, 0));
    rnp_op_sign_t op = NULL;
    assert_rnp_success(rnp_op_sign_create(&op, ffi, input, signedmsg));
    assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
    assert_rnp_success(rnp_op_sign_execute(op));
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);

    uint8_t *sigbuf = NULL;
    size_t   siglen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(signedmsg, &sigbuf, &siglen, false));
    ASSERT_GT(siglen, msg.size());

    rnp_input_t sigin = NULL;
    assert_rnp_success(rnp_input_from_memory(&sigin, sigbuf, siglen, false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, sigin, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_op_verify_signature_t sig = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    ASSERT_NE(sig, nullptr);
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    /* the verify path reports the signer's algorithm via the key */
    rnp_key_handle_t signer = NULL;
    assert_rnp_success(rnp_op_verify_signature_get_key(sig, &signer));
    ASSERT_NE(signer, nullptr);
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(signer, &alg));
    ASSERT_NE(alg, nullptr);
    EXPECT_EQ(std::string(alg), "Persistent Symmetric");
    rnp_buffer_destroy(alg);
    rnp_key_handle_destroy(signer);
    rnp_op_verify_destroy(verify);

    rnp_input_destroy(sigin);
    rnp_output_destroy(signedmsg);
    rnp_output_destroy(output);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_mixed_key_sequence_import)
{
    /* section 6: persistent symmetric keys may be concatenated together with
     * other transferable secret keys in a single sequence */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    static const std::string seq =
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n"
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n";
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) seq.data(), seq.size(), true));
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);
    size_t count = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    /* the same key twice imports once */
    EXPECT_EQ(count, 1);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_after_padding_imports)
{
    /* a persistent symmetric key preceded by a padding packet must still
     * be parsed: the boundary skip stops at the type-40 packet instead of
     * consuming it as an unknown non-critical packet */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* the Appendix A.1 key packet, binary */
    static const uint8_t psk_bin[] = {
      0xe8, 0x3c, 0x06, 0x69, 0x7b, 0xb8, 0x35, 0x00, 0x00, 0x00, 0x00, 0x21, 0x07,
      0xbe, 0xfc, 0x1b, 0xaa, 0x25, 0xfb, 0x4c, 0xe0, 0x78, 0xf8, 0x67, 0x0a, 0x61,
      0x22, 0xe8, 0xf7, 0x4f, 0x66, 0x6f, 0xc1, 0x34, 0xd7, 0xbc, 0x6a, 0x8f, 0xfc,
      0x33, 0x1b, 0xc4, 0x38, 0xf9, 0xe8, 0x00, 0x4f, 0x86, 0x81, 0xaa, 0x67, 0x8c,
      0xde, 0x84, 0x65, 0xba, 0x0b, 0x85, 0x25, 0x6a, 0x40, 0xbd};
    /* a padding packet (tag 21, four zero octets) before the key */
    std::string seq;
    seq += (char) 0xd5;
    seq += (char) 0x04;
    seq += std::string("\x00\x00\x00\x00", 4);
    seq += std::string((const char *) psk_bin, sizeof(psk_bin));
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) seq.data(), seq.size(), true));
    rnp_result_t imp = rnp_import_keys(ffi, input, RNP_LOAD_SAVE_SECRET_KEYS, NULL);
    rnp_input_destroy(input);
    assert_rnp_success(imp);
    size_t count = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    EXPECT_EQ(count, 1);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_with_uid_is_rejected)
{
    /* section 6: a persistent symmetric key Transferable Secret Key is a
     * single packet; user IDs (and the rest) MUST NOT follow it, and such
     * a key is rejected -- skipped, per the non-critical packet type */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* the Appendix A.1 key packet, binary, followed by a raw user id
     * packet (tag 13) */
    static const uint8_t psk_bin[] = {
      0xe8, 0x3c, 0x06, 0x69, 0x7b, 0xb8, 0x35, 0x00, 0x00, 0x00, 0x00, 0x21, 0x07,
      0xbe, 0xfc, 0x1b, 0xaa, 0x25, 0xfb, 0x4c, 0xe0, 0x78, 0xf8, 0x67, 0x0a, 0x61,
      0x22, 0xe8, 0xf7, 0x4f, 0x66, 0x6f, 0xc1, 0x34, 0xd7, 0xbc, 0x6a, 0x8f, 0xfc,
      0x33, 0x1b, 0xc4, 0x38, 0xf9, 0xe8, 0x00, 0x4f, 0x86, 0x81, 0xaa, 0x67, 0x8c,
      0xde, 0x84, 0x65, 0xba, 0x0b, 0x85, 0x25, 0x6a, 0x40, 0xbd};
    std::string seq;
    seq += std::string((const char *) psk_bin, sizeof(psk_bin));
    seq += (char) 0xcd;
    seq += (char) 0x08;
    seq += "some@uid";
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) seq.data(), seq.size(), true));
    rnp_result_t imp = rnp_import_keys(ffi, input, RNP_LOAD_SAVE_SECRET_KEYS, NULL);
    rnp_input_destroy(input);
    assert_rnp_success(imp);
    size_t count = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    EXPECT_EQ(count, 0);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_public_load_ignores_psk)
{
    /* section 6: loading public keys from a sequence with a persistent
     * symmetric key ignores the key instead of failing the load */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    static const std::string armor =
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
      "6DwGaXu4NQAAAAAhB778G6ol+0zgePhnCmEi6PdPZm/BNNe8ao/8MxvEOPno\n"
      "AE+GgapnjN6EZboLhSVqQL0=\n"
      "-----END PGP PRIVATE KEY BLOCK-----\n";
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) armor.data(), armor.size(), true));
    rnp_result_t res = rnp_load_keys(ffi, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS);
    rnp_input_destroy(input);
    assert_rnp_success(res);
    size_t count = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    EXPECT_EQ(count, 0);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_single_packet_is_transferable_key)
{
    /* A single Persistent Symmetric Key Packet constitutes a valid
     * Transferable Secret Key: no user IDs, subkeys or signatures. */
    const auto   bytes = valid_psk_packet();
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, bytes.data(), bytes.size(), false));
    pgp_transferable_key_t tk;
    assert_rnp_success(process_pgp_key_auto(src, tk, false, false));
    EXPECT_EQ(tk.key.tag, PGP_PKT_PERSISTENT_SYMMETRIC_KEY);
    EXPECT_TRUE(tk.userids.empty());
    EXPECT_TRUE(tk.subkeys.empty());
}

TEST_F(rnp_tests, psk_generate_key_ffi)
{
    /* Generate a persistent symmetric key through the generic keygen FFI:
     * a single v6 packet in the secret keyring only, with the requested
     * symmetric key size. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    bool supported = false;
    assert_rnp_success(
      rnp_supports_feature(RNP_FEATURE_PK_ALG, RNP_ALGNAME_PERSISTENT_SYMMETRIC, &supported));
    EXPECT_TRUE(supported);
    char *features = NULL;
    assert_rnp_success(rnp_supported_features(RNP_FEATURE_PK_ALG, &features));
    ASSERT_NE(features, nullptr);
    EXPECT_NE(std::string(features).find(RNP_ALGNAME_PERSISTENT_SYMMETRIC), std::string::npos);
    rnp_buffer_destroy(features);

    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, RNP_ALGNAME_PERSISTENT_SYMMETRIC));
    assert_rnp_success(rnp_op_generate_set_bits(op, 192));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &key));
    rnp_op_generate_destroy(op);
    ASSERT_NE(key, nullptr);

    size_t count = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    EXPECT_EQ(count, 0);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    EXPECT_EQ(count, 1);

    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(key, &alg));
    ASSERT_NE(alg, nullptr);
    EXPECT_EQ(std::string(alg), RNP_ALGNAME_PERSISTENT_SYMMETRIC);
    rnp_buffer_destroy(alg);
    uint32_t bits = 0;
    assert_rnp_success(rnp_key_get_bits(key, &bits));
    EXPECT_EQ(bits, 192);
    uint32_t version = 0;
    assert_rnp_success(rnp_key_get_version(key, &version));
    EXPECT_EQ(version, (uint32_t) PGP_V6);

    /* a public export is refused */
    rnp_output_t pub = NULL;
    assert_rnp_success(rnp_output_to_memory(&pub, 0));
    assert_rnp_failure(rnp_key_export(key, pub, RNP_KEY_EXPORT_PUBLIC));
    rnp_output_destroy(pub);

    /* the exported secret key is a single v6 PSK packet with AES-192 material */
    rnp_output_t sec = NULL;
    assert_rnp_success(rnp_output_to_memory(&sec, 0));
    assert_rnp_success(rnp_key_export(key, sec, RNP_KEY_EXPORT_SECRET));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(sec, &buf, &len, false));
    ASSERT_GT(len, 0);

    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, buf, len, false));
    pgp_transferable_key_t tk;
    assert_rnp_success(process_pgp_key_auto(src, tk, false, false));
    EXPECT_EQ(tk.key.tag, PGP_PKT_PERSISTENT_SYMMETRIC_KEY);
    EXPECT_EQ(tk.key.version, PGP_V6);
    EXPECT_EQ(tk.key.alg, PGP_PKA_PERSISTENT_SYMMETRIC);
    auto *mat = dynamic_cast<pgp::PersistentSymmetricKeyMaterial *>(tk.key.material.get());
    ASSERT_NE(mat, nullptr);
    EXPECT_EQ(mat->symm_alg(), PGP_SA_AES_192);
    EXPECT_EQ(mat->seed().size(), pgp::PersistentSymmetricKeyMaterial::SEED_LEN);
    assert_rnp_success(decrypt_secret_key(&tk.key, nullptr));
    EXPECT_TRUE(mat->secret());
    EXPECT_EQ(mat->key().size(), 24);

    rnp_output_destroy(sec);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_generate_key_protected)
{
    /* A generated PSK protected with a password must use AEAD protection
     * (the draft forbids legacy CFB protection) and unlock again. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, RNP_ALGNAME_PERSISTENT_SYMMETRIC));
    assert_rnp_success(rnp_op_generate_set_bits(op, 256));
    assert_rnp_success(rnp_op_generate_set_protection_password(op, "password"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &key));
    rnp_op_generate_destroy(op);
    ASSERT_NE(key, nullptr);

    rnp_output_t sec = NULL;
    assert_rnp_success(rnp_output_to_memory(&sec, 0));
    assert_rnp_success(rnp_key_export(key, sec, RNP_KEY_EXPORT_SECRET));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(sec, &buf, &len, false));
    ASSERT_GT(len, 0);

    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, buf, len, false));
    pgp_transferable_key_t tk;
    assert_rnp_success(process_pgp_key_auto(src, tk, false, false));
    EXPECT_EQ(tk.key.sec_protection.s2k.usage, PGP_S2KU_AEAD);
    auto *mat = dynamic_cast<pgp::PersistentSymmetricKeyMaterial *>(tk.key.material.get());
    ASSERT_NE(mat, nullptr);
    assert_rnp_success(decrypt_secret_key(&tk.key, "password"));
    EXPECT_TRUE(mat->secret());
    EXPECT_EQ(mat->symm_alg(), PGP_SA_AES_256);
    EXPECT_EQ(mat->key().size(), 32);

    /* the FFI can unlock the generated protected key as well */
    assert_rnp_success(rnp_key_unlock(key, "password"));
    assert_rnp_success(rnp_key_lock(key));

    /* encrypting to and decrypting with the protected (locked) key asks the
     * pass provider for the password */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    const std::string msg = "protected psk";
    rnp_input_t       input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), true));
    rnp_output_t encrypted = NULL;
    assert_rnp_success(rnp_output_to_memory(&encrypted, 0));
    rnp_op_encrypt_t eop = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&eop, ffi, input, encrypted));
    assert_rnp_success(rnp_op_encrypt_add_recipient(eop, key));
    assert_rnp_success(rnp_op_encrypt_execute(eop));
    rnp_op_encrypt_destroy(eop);
    rnp_input_destroy(input);

    uint8_t *enc = NULL;
    size_t   enclen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(encrypted, &enc, &enclen, false));
    ASSERT_GT(enclen, 0);
    rnp_input_t encin = NULL;
    assert_rnp_success(rnp_input_from_memory(&encin, enc, enclen, false));
    rnp_output_t decrypted = NULL;
    assert_rnp_success(rnp_output_to_memory(&decrypted, 0));
    assert_rnp_success(rnp_decrypt(ffi, encin, decrypted));
    uint8_t *dec = NULL;
    size_t   declen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(decrypted, &dec, &declen, false));
    EXPECT_EQ(std::string(dec, dec + declen), msg);
    rnp_input_destroy(encin);
    rnp_output_destroy(decrypted);
    rnp_output_destroy(encrypted);

    /* signing and verifying with the protected (locked) key through the
     * pass provider works as well */
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), true));
    rnp_output_t signedmsg = NULL;
    assert_rnp_success(rnp_output_to_memory(&signedmsg, 0));
    rnp_op_sign_t sop = NULL;
    assert_rnp_success(rnp_op_sign_create(&sop, ffi, input, signedmsg));
    assert_rnp_success(rnp_op_sign_add_signature(sop, key, NULL));
    assert_rnp_success(rnp_op_sign_execute(sop));
    rnp_op_sign_destroy(sop);
    rnp_input_destroy(input);

    uint8_t *sigbuf = NULL;
    size_t   siglen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(signedmsg, &sigbuf, &siglen, false));
    ASSERT_GT(siglen, 0);
    rnp_input_t sigin = NULL;
    assert_rnp_success(rnp_input_from_memory(&sigin, sigbuf, siglen, false));
    rnp_output_t verout = NULL;
    assert_rnp_success(rnp_output_to_memory(&verout, 0));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, sigin, verout));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_op_verify_signature_t sig = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(sigin);
    rnp_output_destroy(verout);
    rnp_output_destroy(signedmsg);

    rnp_output_destroy(sec);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_generate_key_json)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    char *results = NULL;
    assert_rnp_success(rnp_generate_key_json(
      ffi, "{\"primary\":{\"type\":\"Persistent Symmetric\",\"length\":128}}", &results));
    ASSERT_NE(results, nullptr);
    auto jso = nlohmann::ordered_json::parse(results);
    rnp_buffer_destroy(results);
    ASSERT_TRUE(jso.contains("primary"));
    ASSERT_TRUE(jso["primary"].contains("grip"));
    std::string grip = jso["primary"]["grip"].get<std::string>();
    ASSERT_FALSE(grip.empty());

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "grip", grip.c_str(), &key));
    ASSERT_NE(key, nullptr);
    uint32_t bits = 0;
    assert_rnp_success(rnp_key_get_bits(key, &bits));
    EXPECT_EQ(bits, 128);
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(key, &alg));
    ASSERT_NE(alg, nullptr);
    EXPECT_EQ(std::string(alg), RNP_ALGNAME_PERSISTENT_SYMMETRIC);
    rnp_buffer_destroy(alg);

    size_t count = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    EXPECT_EQ(count, 0);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    EXPECT_EQ(count, 1);

    /* fields that have no place in a standalone PSK packet are rejected */
    char *extra = NULL;
    assert_rnp_failure(rnp_generate_key_json(
      ffi, "{\"primary\":{\"type\":\"Persistent Symmetric\",\"userid\":\"uid\"}}", &extra));
    assert_rnp_failure(rnp_generate_key_json(
      ffi,
      "{\"primary\":{\"type\":\"Persistent Symmetric\"},\"sub\":{\"type\":\"RSA\"}}",
      &extra));
    assert_rnp_failure(rnp_generate_key_json(
      ffi, "{\"primary\":{\"type\":\"Persistent Symmetric\",\"length\":64}}", &extra));

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_generate_key_negative)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* only AES-128/192/256 key sizes are defined */
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, RNP_ALGNAME_PERSISTENT_SYMMETRIC));
    assert_rnp_success(rnp_op_generate_set_bits(op, 64));
    assert_int_equal(rnp_op_generate_execute(op), RNP_ERROR_KEY_GENERATION);
    rnp_op_generate_destroy(op);

    size_t count = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    EXPECT_EQ(count, 0);
    rnp_ffi_destroy(ffi);

    /* a persistent symmetric key cannot have subkeys */
    rnp_ffi_t         ffi2 = NULL;
    rnp_key_handle_t  key = NULL;
    rnp_op_generate_t subop = NULL;
    ffi_with_draft_key(&ffi2, &key);
    assert_non_null(key);
    assert_int_equal(rnp_op_generate_subkey_create(&subop, ffi2, key, RNP_ALGNAME_RSA),
                     RNP_ERROR_BAD_PARAMETERS);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi2);
}

/* Sign and verify through the FFI in detached and cleartext modes. */
TEST_F(rnp_tests, psk_sign_detached_and_cleartext)
{
    const std::string msg = "Hello World from rnp";
    rnp_key_handle_t  key = NULL;
    rnp_ffi_t         ffi = NULL;
    ffi_with_draft_key(&ffi, &key);
    ASSERT_NE(key, nullptr);

    /* detached signature */
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), true));
    rnp_output_t sigout = NULL;
    assert_rnp_success(rnp_output_to_memory(&sigout, 0));
    rnp_op_sign_t op = NULL;
    assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, sigout));
    assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
    assert_rnp_success(rnp_op_sign_execute(op));
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);

    uint8_t *sigbuf = NULL;
    size_t   siglen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(sigout, &sigbuf, &siglen, false));
    ASSERT_GT(siglen, 0);

    rnp_input_t datain = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&datain, (const uint8_t *) msg.data(), msg.size(), true));
    rnp_input_t sigin = NULL;
    assert_rnp_success(rnp_input_from_memory(&sigin, sigbuf, siglen, false));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, datain, sigin));
    assert_rnp_success(rnp_op_verify_execute(verify));
    size_t                    sigcount = 0;
    rnp_op_verify_signature_t sig = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
    EXPECT_EQ(sigcount, 1);
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    rnp_key_handle_t signer = NULL;
    assert_rnp_success(rnp_op_verify_signature_get_key(sig, &signer));
    ASSERT_NE(signer, nullptr);
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(signer, &alg));
    ASSERT_NE(alg, nullptr);
    EXPECT_EQ(std::string(alg), RNP_ALGNAME_PERSISTENT_SYMMETRIC);
    rnp_buffer_destroy(alg);
    rnp_key_handle_destroy(signer);
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(datain);
    rnp_input_destroy(sigin);

    /* a different message does not verify */
    const std::string badmsg = "Hello World from rnp!";
    rnp_input_t       baddata = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&baddata, (const uint8_t *) badmsg.data(), badmsg.size(), true));
    rnp_input_t badsig = NULL;
    assert_rnp_success(rnp_input_from_memory(&badsig, sigbuf, siglen, false));
    rnp_op_verify_t badverify = NULL;
    assert_rnp_success(rnp_op_verify_detached_create(&badverify, ffi, baddata, badsig));
    assert_int_equal(rnp_op_verify_execute(badverify), RNP_ERROR_SIGNATURE_INVALID);
    rnp_op_verify_destroy(badverify);
    rnp_input_destroy(baddata);
    rnp_input_destroy(badsig);
    rnp_output_destroy(sigout);

    /* cleartext signature */
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), true));
    rnp_output_t clrout = NULL;
    assert_rnp_success(rnp_output_to_memory(&clrout, 0));
    assert_rnp_success(rnp_op_sign_cleartext_create(&op, ffi, input, clrout));
    assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
    assert_rnp_success(rnp_op_sign_execute(op));
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);

    uint8_t *clrbuf = NULL;
    size_t   clrlen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(clrout, &clrbuf, &clrlen, false));
    ASSERT_GT(clrlen, 0);
    ASSERT_GE(clrlen, 34);
    EXPECT_EQ(std::string((const char *) clrbuf, 34), "-----BEGIN PGP SIGNED MESSAGE-----");

    rnp_input_t clrin = NULL;
    assert_rnp_success(rnp_input_from_memory(&clrin, clrbuf, clrlen, false));
    rnp_output_t unused = NULL;
    assert_rnp_success(rnp_output_to_memory(&unused, 0));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, clrin, unused));
    assert_rnp_success(rnp_op_verify_execute(verify));
    assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
    EXPECT_EQ(sigcount, 1);
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(clrin);
    rnp_output_destroy(unused);
    rnp_output_destroy(clrout);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

/* Encrypt to a generated persistent symmetric key with both PKESK versions,
 * and check that another PSK cannot decrypt the message. */
TEST_F(rnp_tests, psk_encrypt_v6_pkesk_and_wrong_key)
{
    const std::string msg = "Hello v6 PKESK";
    rnp_ffi_t         ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, RNP_ALGNAME_PERSISTENT_SYMMETRIC));
    assert_rnp_success(rnp_op_generate_set_bits(gen, 256));
    assert_rnp_success(rnp_op_generate_execute(gen));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(gen, &key));
    rnp_op_generate_destroy(gen);
    ASSERT_NE(key, nullptr);

    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), true));
    rnp_output_t encrypted = NULL;
    assert_rnp_success(rnp_output_to_memory(&encrypted, 0));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, encrypted));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
#if defined(RNP_CRYPTO_REFRESH)
    assert_rnp_success(rnp_op_encrypt_enable_pkesk_v6(op));
#endif
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);

    uint8_t *enc = NULL;
    size_t   enclen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(encrypted, &enc, &enclen, false));
    ASSERT_GT(enclen, 0);

    /* decrypts with the same key */
    rnp_input_t encin = NULL;
    assert_rnp_success(rnp_input_from_memory(&encin, enc, enclen, false));
    rnp_output_t decrypted = NULL;
    assert_rnp_success(rnp_output_to_memory(&decrypted, 0));
    assert_rnp_success(rnp_decrypt(ffi, encin, decrypted));
    uint8_t *dec = NULL;
    size_t   declen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(decrypted, &dec, &declen, false));
    EXPECT_EQ(std::string(dec, dec + declen), msg);
    rnp_input_destroy(encin);

    /* another generated PSK cannot decrypt it */
    rnp_ffi_t ffi2 = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi2, "GPG", "GPG"));
    rnp_op_generate_t gen2 = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen2, ffi2, RNP_ALGNAME_PERSISTENT_SYMMETRIC));
    assert_rnp_success(rnp_op_generate_execute(gen2));
    rnp_op_generate_destroy(gen2);

    rnp_input_t encin2 = NULL;
    assert_rnp_success(rnp_input_from_memory(&encin2, enc, enclen, false));
    rnp_output_t wrongout = NULL;
    assert_rnp_success(rnp_output_to_memory(&wrongout, 0));
    assert_rnp_failure(rnp_decrypt(ffi2, encin2, wrongout));
    rnp_input_destroy(encin2);
    rnp_output_destroy(wrongout);
    rnp_output_destroy(decrypted);
    rnp_output_destroy(encrypted);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi2);
    rnp_ffi_destroy(ffi);
}

static void
psk_set_pass_provider(rnp_ffi_t ffi, const char *password)
{
    if (password) {
        assert_rnp_success(
          rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) password));
    } else {
        assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
    }
}

static void
psk_encrypt_attempt(rnp_ffi_t             ffi,
                    rnp_key_handle_t      key,
                    const std::string &   msg,
                    const char *          password,
                    rnp_result_t &        result,
                    std::vector<uint8_t> &encrypted)
{
    psk_set_pass_provider(ffi, password);
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    result = rnp_op_encrypt_execute(op);
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    encrypted.clear();
    if (result == RNP_SUCCESS) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        encrypted.assign(buf, buf + len);
    }
    rnp_output_destroy(output);
}

static void
psk_decrypt_attempt(rnp_ffi_t                   ffi,
                    const std::vector<uint8_t> &encrypted,
                    const char *                password,
                    rnp_result_t &              result,
                    std::string &               plain)
{
    psk_set_pass_provider(ffi, password);
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, encrypted.data(), encrypted.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    result = rnp_decrypt(ffi, input, output);
    rnp_input_destroy(input);
    plain.clear();
    if (result == RNP_SUCCESS) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        plain.assign((const char *) buf, len);
    }
    rnp_output_destroy(output);
}

static void
psk_sign_attempt(rnp_ffi_t             ffi,
                 rnp_key_handle_t      key,
                 const std::string &   msg,
                 const char *          password,
                 rnp_result_t &        result,
                 std::vector<uint8_t> &signedmsg)
{
    psk_set_pass_provider(ffi, password);
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t op = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
    result = rnp_op_sign_add_signature(op, key, NULL);
    if (result == RNP_SUCCESS) {
        result = rnp_op_sign_execute(op);
    }
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);
    signedmsg.clear();
    if (result == RNP_SUCCESS) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        signedmsg.assign(buf, buf + len);
    }
    rnp_output_destroy(output);
}

static void
psk_verify_attempt(rnp_ffi_t                   ffi,
                   const std::vector<uint8_t> &signedmsg,
                   const char *                password,
                   rnp_result_t &              result)
{
    psk_set_pass_provider(ffi, password);
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, signedmsg.data(), signedmsg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    result = rnp_op_verify_execute(verify);
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
}

static void
psk_cleartext_sign(rnp_ffi_t                            ffi,
                   const std::vector<rnp_key_handle_t> &keys,
                   const std::string &                  msg,
                   std::vector<uint8_t> &               signedmsg)
{
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t op = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_sign_cleartext_create(&op, ffi, input, output));
    for (auto key : keys) {
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
    }
    assert_rnp_success(rnp_op_sign_execute(op));
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    signedmsg.assign(buf, buf + len);
    rnp_output_destroy(output);
}

static void
psk_cleartext_verify(rnp_ffi_t                   ffi,
                     const std::vector<uint8_t> &signedmsg,
                     rnp_result_t &              result,
                     size_t &                    sigcount,
                     bool &                      all_valid)
{
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;
    sigcount = 0;
    all_valid = false;
    assert_rnp_success(
      rnp_input_from_memory(&input, signedmsg.data(), signedmsg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    result = rnp_op_verify_execute(verify);
    if (result == RNP_SUCCESS) {
        assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
        all_valid = true;
        for (size_t i = 0; i < sigcount; i++) {
            rnp_op_verify_signature_t sig = NULL;
            assert_rnp_success(rnp_op_verify_get_signature_at(verify, i, &sig));
            if (rnp_op_verify_signature_get_status(sig) != RNP_SUCCESS) {
                all_valid = false;
            }
        }
    }
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
}

TEST_F(rnp_tests, psk_generate_key_json_protected)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* The new protection password is supplied explicitly in the JSON; no password
     * provider is needed to generate the protected key. */
    char *results = NULL;
    assert_rnp_success(rnp_generate_key_json(
      ffi,
      "{\"primary\":{\"type\":\"Persistent Symmetric\",\"length\":256,"
      "\"protection\":{\"password\":\"password\",\"argon2_t\":1,\"argon2_p\":1,"
      "\"argon2_m_kib\":64}}}",
      &results));
    ASSERT_NE(results, nullptr);
    auto jso = nlohmann::ordered_json::parse(results);
    rnp_buffer_destroy(results);
    ASSERT_TRUE(jso.contains("primary"));
    ASSERT_TRUE(jso["primary"].contains("grip"));
    std::string grip = jso["primary"]["grip"].get<std::string>();
    ASSERT_FALSE(grip.empty());

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "grip", grip.c_str(), &key));
    ASSERT_NE(key, nullptr);
    bool protected_flag = false;
    assert_rnp_success(rnp_key_is_protected(key, &protected_flag));
    EXPECT_TRUE(protected_flag);
    assert_rnp_failure(rnp_key_unlock(key, "wrong"));
    /* unlocking an existing protected key uses the explicit password or the provider */
    assert_rnp_success(rnp_key_unlock(key, "password"));
    assert_rnp_success(rnp_key_lock(key));
    psk_set_pass_provider(ffi, "wrong");
    assert_rnp_failure(rnp_key_unlock(key, NULL));
    psk_set_pass_provider(ffi, "password");
    assert_rnp_success(rnp_key_unlock(key, NULL));
    assert_rnp_success(rnp_key_lock(key));

    rnp_output_t sec = NULL;
    assert_rnp_success(rnp_output_to_memory(&sec, 0));
    assert_rnp_success(rnp_key_export(key, sec, RNP_KEY_EXPORT_SECRET));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(sec, &buf, &len, false));
    ASSERT_GT(len, 0);
    pgp_source_t src;
    assert_rnp_success(init_mem_src(&src, buf, len, false));
    pgp_transferable_key_t tk;
    assert_rnp_success(process_pgp_key_auto(src, tk, false, false));
    EXPECT_EQ(tk.key.sec_protection.s2k.usage, PGP_S2KU_AEAD);
    auto *mat = dynamic_cast<pgp::PersistentSymmetricKeyMaterial *>(tk.key.material.get());
    ASSERT_NE(mat, nullptr);
    assert_rnp_success(decrypt_secret_key(&tk.key, "password"));
    EXPECT_TRUE(mat->secret());
    EXPECT_EQ(mat->symm_alg(), PGP_SA_AES_256);

    rnp_output_destroy(sec);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_generate_key_save_load_roundtrip)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, RNP_ALGNAME_PERSISTENT_SYMMETRIC));
    assert_rnp_success(rnp_op_generate_set_bits(op, 192));
    assert_rnp_success(rnp_op_generate_set_protection_password(op, "password"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &key));
    rnp_op_generate_destroy(op);
    ASSERT_NE(key, nullptr);
    char *fp = NULL;
    assert_rnp_success(rnp_key_get_fprint(key, &fp));
    ASSERT_NE(fp, nullptr);

    rnp_output_t out = NULL;
    assert_rnp_success(rnp_output_to_memory(&out, 0));
    assert_rnp_success(rnp_save_keys(ffi, "GPG", out, RNP_LOAD_SAVE_SECRET_KEYS));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(out, &buf, &len, false));
    ASSERT_GT(len, 0);

    rnp_ffi_t ffi2 = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi2, "GPG", "GPG"));
    psk_set_pass_provider(ffi2, "password");
    rnp_input_t in = NULL;
    assert_rnp_success(rnp_input_from_memory(&in, buf, len, false));
    assert_rnp_success(rnp_load_keys(ffi2, "GPG", in, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_input_destroy(in);
    rnp_output_destroy(out);

    size_t count = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi2, &count));
    EXPECT_EQ(count, 0);
    assert_rnp_success(rnp_get_secret_key_count(ffi2, &count));
    EXPECT_EQ(count, 1);

    rnp_key_handle_t loaded = NULL;
    assert_rnp_success(rnp_locate_key(ffi2, "fingerprint", fp, &loaded));
    rnp_buffer_destroy(fp);
    ASSERT_NE(loaded, nullptr);
    uint32_t bits = 0;
    assert_rnp_success(rnp_key_get_bits(loaded, &bits));
    EXPECT_EQ(bits, 192);
    bool protected_flag = false;
    assert_rnp_success(rnp_key_is_protected(loaded, &protected_flag));
    EXPECT_TRUE(protected_flag);
    assert_rnp_failure(rnp_key_unlock(loaded, "wrong"));
    assert_rnp_success(rnp_key_unlock(loaded, "password"));

    const std::string    msg = "PSK save/load roundtrip";
    std::vector<uint8_t> signedmsg;
    rnp_result_t         result = RNP_ERROR_GENERIC;
    psk_sign_attempt(ffi2, loaded, msg, "password", result, signedmsg);
    assert_rnp_success(result);
    ASSERT_FALSE(signedmsg.empty());
    psk_verify_attempt(ffi2, signedmsg, "password", result);
    assert_rnp_success(result);

    rnp_key_handle_destroy(loaded);
    rnp_ffi_destroy(ffi2);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_protected_key_wrong_passphrase)
{
    const std::string pass = "correct-password";
    rnp_ffi_t         ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, RNP_ALGNAME_PERSISTENT_SYMMETRIC));
    assert_rnp_success(rnp_op_generate_set_bits(op, 256));
    assert_rnp_success(rnp_op_generate_set_protection_password(op, pass.c_str()));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &key));
    rnp_op_generate_destroy(op);
    ASSERT_NE(key, nullptr);
    assert_rnp_success(rnp_key_unlock(key, pass.c_str()));
    assert_rnp_success(rnp_key_lock(key));

    const std::string    msg = "protected PSK passphrase checks";
    rnp_result_t         result = RNP_SUCCESS;
    std::vector<uint8_t> encrypted;
    std::string          plain;

    psk_encrypt_attempt(ffi, key, msg, "wrong", result, encrypted);
    EXPECT_NE(result, RNP_SUCCESS);
    EXPECT_TRUE(encrypted.empty());
    psk_encrypt_attempt(ffi, key, msg, NULL, result, encrypted);
    EXPECT_NE(result, RNP_SUCCESS);
    EXPECT_TRUE(encrypted.empty());
    psk_encrypt_attempt(ffi, key, msg, pass.c_str(), result, encrypted);
    assert_rnp_success(result);
    ASSERT_FALSE(encrypted.empty());

    assert_rnp_success(rnp_key_lock(key));
    psk_decrypt_attempt(ffi, encrypted, "wrong", result, plain);
    EXPECT_NE(result, RNP_SUCCESS);
    psk_decrypt_attempt(ffi, encrypted, NULL, result, plain);
    EXPECT_NE(result, RNP_SUCCESS);
    psk_decrypt_attempt(ffi, encrypted, pass.c_str(), result, plain);
    assert_rnp_success(result);
    EXPECT_EQ(plain, msg);

    std::vector<uint8_t> signedmsg;
    assert_rnp_success(rnp_key_lock(key));
    psk_sign_attempt(ffi, key, msg, pass.c_str(), result, signedmsg);
    assert_rnp_success(result);
    ASSERT_FALSE(signedmsg.empty());

    assert_rnp_success(rnp_key_lock(key));
    psk_verify_attempt(ffi, signedmsg, "wrong", result);
    EXPECT_NE(result, RNP_SUCCESS);
    psk_verify_attempt(ffi, signedmsg, NULL, result);
    EXPECT_NE(result, RNP_SUCCESS);
    psk_verify_attempt(ffi, signedmsg, pass.c_str(), result);
    assert_rnp_success(result);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_generate_key_rejects_parameters)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, RNP_ALGNAME_PERSISTENT_SYMMETRIC));
    assert_rnp_failure(rnp_op_generate_set_userid(op, "uid"));
    assert_rnp_failure(rnp_op_generate_add_usage(op, "sign"));
    assert_rnp_failure(rnp_op_generate_clear_usage(op));
    assert_rnp_failure(rnp_op_generate_set_expiration(op, 100));
    assert_rnp_failure(rnp_op_generate_set_hash(op, "SHA256"));
    assert_rnp_failure(rnp_op_generate_clear_pref_hashes(op));
    assert_rnp_failure(rnp_op_generate_add_pref_hash(op, "SHA256"));
    assert_rnp_failure(rnp_op_generate_clear_pref_compression(op));
    assert_rnp_failure(rnp_op_generate_add_pref_compression(op, "ZLIB"));
    assert_rnp_failure(rnp_op_generate_clear_pref_ciphers(op));
    assert_rnp_failure(rnp_op_generate_add_pref_cipher(op, "AES256"));
    assert_rnp_failure(rnp_op_generate_set_pref_keyserver(op, "hkps://example"));
    assert_rnp_failure(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_failure(rnp_op_generate_set_dsa_qbits(op, 256));
    assert_rnp_success(rnp_op_generate_set_bits(op, 128));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &key));
    rnp_op_generate_destroy(op);
    ASSERT_NE(key, nullptr);
    uint32_t bits = 0;
    assert_rnp_success(rnp_key_get_bits(key, &bits));
    EXPECT_EQ(bits, 128);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);

    /* the generic rnp_generate_key_ex path still works for a PSK */
    rnp_ffi_t        ffi2 = NULL;
    rnp_key_handle_t key2 = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi2, "GPG", "GPG"));
    assert_rnp_success(rnp_generate_key_ex(ffi2,
                                           RNP_ALGNAME_PERSISTENT_SYMMETRIC,
                                           NULL,
                                           128,
                                           0,
                                           NULL,
                                           NULL,
                                           "ignored-userid",
                                           "password",
                                           &key2));
    ASSERT_NE(key2, nullptr);
    assert_rnp_success(rnp_key_unlock(key2, "password"));
    assert_rnp_success(rnp_key_get_bits(key2, &bits));
    EXPECT_EQ(bits, 128);
    rnp_key_handle_destroy(key2);
    rnp_ffi_destroy(ffi2);
}

TEST_F(rnp_tests, psk_cleartext_edge_cases)
{
    rnp_key_handle_t key = NULL;
    rnp_ffi_t        ffi = NULL;
    ffi_with_draft_key(&ffi, &key);
    ASSERT_NE(key, nullptr);

    const std::vector<std::string> messages = {
      "",
      "line one\r\nline two\r\n",
      "trailing spaces   \nline with tab\t\n",
      "single line without newline",
    };
    for (const auto &msg : messages) {
        std::vector<uint8_t> signedmsg;
        psk_cleartext_sign(ffi, {key}, msg, signedmsg);
        ASSERT_FALSE(signedmsg.empty());
        rnp_result_t result = RNP_ERROR_GENERIC;
        size_t       sigcount = 0;
        bool         all_valid = false;
        psk_cleartext_verify(ffi, signedmsg, result, sigcount, all_valid);
        assert_rnp_success(result);
        EXPECT_EQ(sigcount, 1);
        EXPECT_TRUE(all_valid);
    }

    /* tampered text must fail verification */
    const std::string    msg = "original message for tampering";
    std::vector<uint8_t> signedmsg;
    psk_cleartext_sign(ffi, {key}, msg, signedmsg);
    std::string text(signedmsg.begin(), signedmsg.end());
    auto        pos = text.find("original");
    ASSERT_NE(pos, std::string::npos);
    text[pos] = 'X';
    signedmsg.assign(text.begin(), text.end());
    rnp_result_t result = RNP_SUCCESS;
    size_t       sigcount = 0;
    bool         all_valid = true;
    psk_cleartext_verify(ffi, signedmsg, result, sigcount, all_valid);
    assert_rnp_failure(result);

    /* trailing spaces/tabs are stripped from the signed canonical text */
    const std::string wsmsg = "line with spaces   \t\n";
    psk_cleartext_sign(ffi, {key}, wsmsg, signedmsg);
    text.assign(signedmsg.begin(), signedmsg.end());
    const std::string trailing = "line with spaces   \t";
    pos = text.find(trailing);
    ASSERT_NE(pos, std::string::npos);
    text.replace(pos, trailing.size(), "line with spaces \t");
    signedmsg.assign(text.begin(), text.end());
    psk_cleartext_verify(ffi, signedmsg, result, sigcount, all_valid);
    assert_rnp_success(result);
    EXPECT_EQ(sigcount, 1);
    EXPECT_TRUE(all_valid);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, psk_cleartext_mixed_v4_v6_signers)
{
    rnp_key_handle_t psk = NULL;
    rnp_ffi_t        ffi = NULL;
    ffi_with_draft_key(&ffi, &psk);
    ASSERT_NE(psk, nullptr);

    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "v4 signer <v4@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(gen));
    rnp_key_handle_t v4 = NULL;
    assert_rnp_success(rnp_op_generate_get_key(gen, &v4));
    rnp_op_generate_destroy(gen);
    ASSERT_NE(v4, nullptr);

    const std::string    msg = "signed by v6 PSK and v4 ECDSA";
    std::vector<uint8_t> signedmsg;
    psk_cleartext_sign(ffi, {psk, v4}, msg, signedmsg);
    rnp_result_t result = RNP_ERROR_GENERIC;
    size_t       sigcount = 0;
    bool         all_valid = false;
    psk_cleartext_verify(ffi, signedmsg, result, sigcount, all_valid);
    assert_rnp_success(result);
    EXPECT_EQ(sigcount, 2);
    EXPECT_TRUE(all_valid);

    std::string text(signedmsg.begin(), signedmsg.end());
    auto        pos = text.find("signed by");
    ASSERT_NE(pos, std::string::npos);
    text[pos] = 'X';
    signedmsg.assign(text.begin(), text.end());
    psk_cleartext_verify(ffi, signedmsg, result, sigcount, all_valid);
    assert_rnp_failure(result);

    rnp_key_handle_destroy(v4);
    rnp_key_handle_destroy(psk);
    rnp_ffi_destroy(ffi);
}

#endif
