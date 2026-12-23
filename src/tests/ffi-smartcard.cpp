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

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <rnp/rnp.h>
#include "rnp_tests.h"
#include "support.h"
#include "smartcard.hpp"
#include "crypto/mem.h"

static void
output_buffer(rnp_output_t output, std::vector<uint8_t> &res)
{
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    res.assign(buf, buf + len);
}

TEST_F(rnp_tests, test_ffi_smartcard_token_without_card)
{
    /* A stub key whose serial does not match any connected card keeps returning the
     * token error; a matching card is the only way operations succeed. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      import_all_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-2-card-no-sign-sub.pgp"));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    rnp_key_handle_t defkey = NULL;
    assert_int_equal(rnp_key_get_default_key(primary, "sign", 0, &defkey),
                     RNP_ERROR_KEY_ON_TOKEN);
    assert_null(defkey);
    assert_rnp_success(rnp_key_get_default_key(primary, "encrypt", 0, &defkey));
    assert_non_null(defkey);
    rnp_key_handle_destroy(defkey);
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_smartcard_pin_kdf)
{
    /* KDF data object as used by the OpenPGP card: 90 bytes, hash SHA-256,
     * iteration count 1024, salt 0011223344556677 at offset 14. The expected
     * hash was computed independently from RFC 4880 iterated+salted S2K. */
    std::vector<uint8_t> kdf(90, 0);
    kdf[2] = 0x03;
    kdf[8] = 0x00;
    kdf[9] = 0x00;
    kdf[10] = 0x04;
    kdf[11] = 0x00;
    const uint8_t salt[8] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    memcpy(kdf.data() + 14, salt, sizeof(salt));

    std::vector<uint8_t> out;
    assert_true(rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x81, "123456", out));
    assert_int_equal(out.size(), 32);
    std::string expected = "6DA6D7EF1993A3305576B0C9C9F927E10B6393895E2380F2E4EAB265CF802F24";
    std::string got = rnp::bin_to_hex(out);
    assert_string_equal(got.c_str(), expected.c_str());

    /* malformed KDF data is rejected */
    assert_false(rnp::smartcard::derive_pin_hash(kdf.data(), 89, 0x81, "123456", out));
    kdf[2] = 0x02;
    assert_false(rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x81, "123456", out));
    kdf[2] = 0x03;
    kdf[8] = kdf[9] = kdf[10] = kdf[11] = 0;
    assert_false(rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x81, "123456", out));
}

TEST_F(rnp_tests, test_ffi_smartcard_live)
{
    /* Opt-in live test against a card provisioned with GnuPG. Copy an exported
     * secret stub key to ./smartcard-stub.pgp in the test working directory (or
     * point RNP_TEST_SMARTCARD_STUB to it) and set
     *   RNP_TEST_SMARTCARD_FPR - fingerprint of its primary key
     *   RNP_TEST_SMARTCARD_PIN - user PIN (default: 123456) */
    const char *stub = getenv("RNP_TEST_SMARTCARD_STUB");
    if (!stub || !*stub) {
        stub = "smartcard-stub.pgp";
    }
    const char *fpr = getenv("RNP_TEST_SMARTCARD_FPR");
    if (!fpr) {
        GTEST_SKIP() << "RNP_TEST_SMARTCARD_FPR not set";
    }
    /* The stub path comes from the operator running this opt-in test, not from
     * untrusted input. */
    // codeql[cpp/path-injection]
    FILE *stubfile = fopen(stub, "rb");
    if (!stubfile) {
        GTEST_SKIP() << stub << " not found in the test working directory";
    }
    fclose(stubfile);
    const char *pin = getenv("RNP_TEST_SMARTCARD_PIN");
    if (!pin) {
        pin = "123456";
    }

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_path(&input, stub));
    assert_rnp_success(rnp_import_keys(
      ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);
    /* the default profile marks RSA encryption as insecure; allow it for this test */
    assert_true(allow_legacy_encryption(ffi));

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "fingerprint", fpr, &key));
    assert_non_null(key);
    bool on_token = false;
    assert_rnp_success(rnp_key_is_on_token(key, &on_token));
    assert_true(on_token);

    const std::string msg = "hello from rnp smartcard";
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) pin));

    /* detached signature by the card */
    rnp_input_t min = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&min, (const uint8_t *) msg.data(), msg.size(), false));
    rnp_output_t sigout = NULL;
    assert_rnp_success(rnp_output_to_memory(&sigout, 0));
    rnp_op_sign_t op = NULL;
    assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, min, sigout));
    assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
    assert_rnp_success(rnp_op_sign_execute(op));
    rnp_op_sign_destroy(op);
    rnp_input_destroy(min);
    std::vector<uint8_t> sig;
    output_buffer(sigout, sig);
    rnp_output_destroy(sigout);
    assert_false(sig.empty());

    /* verify the card signature */
    min = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&min, (const uint8_t *) msg.data(), msg.size(), false));
    rnp_input_t sigin = NULL;
    assert_rnp_success(rnp_input_from_memory(&sigin, sig.data(), sig.size(), false));
    rnp_op_verify_t vop = NULL;
    assert_rnp_success(rnp_op_verify_detached_create(&vop, ffi, min, sigin));
    assert_rnp_success(rnp_op_verify_execute(vop));
    size_t sigcount = 0;
    assert_rnp_success(rnp_op_verify_get_signature_count(vop, &sigcount));
    assert_int_equal(sigcount, 1);
    rnp_op_verify_signature_t vsig = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_at(vop, 0, &vsig));
    assert_rnp_success(rnp_op_verify_signature_get_status(vsig));
    rnp_op_verify_destroy(vop);
    rnp_input_destroy(sigin);
    rnp_input_destroy(min);

    /* encrypt to the card key and decrypt with the card */
    min = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&min, (const uint8_t *) msg.data(), msg.size(), false));
    rnp_output_t encout = NULL;
    assert_rnp_success(rnp_output_to_memory(&encout, 0));
    rnp_op_encrypt_t eop = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&eop, ffi, min, encout));
    assert_rnp_success(rnp_op_encrypt_add_recipient(eop, key));
    assert_rnp_success(rnp_op_encrypt_execute(eop));
    rnp_op_encrypt_destroy(eop);
    rnp_input_destroy(min);
    std::vector<uint8_t> enc;
    output_buffer(encout, enc);
    rnp_output_destroy(encout);
    assert_false(enc.empty());

    rnp_input_t encin = NULL;
    assert_rnp_success(rnp_input_from_memory(&encin, enc.data(), enc.size(), false));
    rnp_output_t pout = NULL;
    assert_rnp_success(rnp_output_to_memory(&pout, 0));
    assert_rnp_success(rnp_decrypt(ffi, encin, pout));
    rnp_input_destroy(encin);
    std::vector<uint8_t> plain;
    output_buffer(pout, plain);
    rnp_output_destroy(pout);
    assert_true(std::string(plain.begin(), plain.end()) == msg);

    /* a cancelling PIN provider fails without consuming a PIN retry */
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
    min = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&min, (const uint8_t *) msg.data(), msg.size(), false));
    rnp_output_t sigout2 = NULL;
    assert_rnp_success(rnp_output_to_memory(&sigout2, 0));
    op = NULL;
    assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, min, sigout2));
    assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
    assert_int_equal(rnp_op_sign_execute(op), RNP_ERROR_BAD_PASSWORD);
    rnp_op_sign_destroy(op);
    rnp_input_destroy(min);
    rnp_output_destroy(sigout2);

    /* certify a new user ID with the card primary key */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) pin));
    assert_rnp_success(
      rnp_key_add_uid(key, "Card Live <card-live@rnp>", "SHA256", 0, 0, false));
    size_t uidcount = 0;
    assert_rnp_success(rnp_key_get_uid_count(key, &uidcount));
    assert_int_equal(uidcount, 2);

    /* change the key expiration by re-signing with the card */
    assert_rnp_success(rnp_key_set_expiration(key, 86400));
    uint32_t expiry = 0;
    assert_rnp_success(rnp_key_get_expiration(key, &expiry));
    assert_int_equal(expiry, 86400);

    /* revoke the card key: the revocation is signed by the card */
    assert_rnp_success(rnp_key_revoke(key, 0, "SHA256", NULL, NULL));
    bool revoked = false;
    assert_rnp_success(rnp_key_is_revoked(key, &revoked));
    assert_true(revoked);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}
