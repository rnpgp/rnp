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
#include <nlohmann/json.hpp>
#include <rnp/rnp.h>
#include "rnp_tests.h"
#include "support.h"
#include "ffi-priv-types.h"
#include "smartcard.hpp"
#include "crypto/mem.h"
#include "crypto/hash.hpp"
#include "crypto/signatures.h"
#include "key.hpp"
#include "librepgp/stream-common.h"
#include "librepgp/stream-key.h"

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
    const uint8_t        header[8] = {0x81, 0x01, 0x03, 0x82, 0x01, 0x08, 0x83, 0x04};
    memcpy(kdf.data(), header, sizeof(header));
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
    kdf[0] = 0x00;
    assert_false(rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x81, "123456", out));
    kdf[0] = 0x81;
    kdf[8] = kdf[9] = kdf[10] = kdf[11] = 0;
    assert_false(rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x81, "123456", out));
    /* an absurd card-supplied iteration count is rejected before S2K runs */
    kdf[8] = 0x01;
    kdf[9] = 0x00;
    kdf[10] = 0x00;
    kdf[11] = 0x01;
    assert_false(rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x81, "123456", out));
    kdf[8] = 0xFF;
    kdf[9] = kdf[10] = kdf[11] = 0xFF;
    assert_false(rnp::smartcard::derive_pin_hash(kdf.data(), kdf.size(), 0x81, "123456", out));
}

TEST_F(rnp_tests, test_ffi_token_policy_checks)
{
    rnp_ffi_t         ffi = NULL;
    rnp_op_generate_t op = NULL;
    rnp_key_handle_t  key = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* Generate a weak RSA key under the default profile. */
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(op, 1024));
    assert_rnp_success(rnp_op_generate_set_userid(op, "weak <weak@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    assert_rnp_success(rnp_op_generate_get_key(op, &key));
    rnp_op_generate_destroy(op);

    char *err = NULL;
#if !defined(RNP_FIPS_MODE)
    assert_rnp_success(rnp_ffi_apply_security_profile(
      ffi, "fips", RNP_SECURITY_ORIGIN_ADMIN_SET, "test-fips", &err));
    assert_null(err);
#endif

    /* The policy checks happen before any card operation, so a fake token
     * serial is sufficient to observe them. */
    rnp_token_t token = new rnp_token_st(ffi, std::vector<uint8_t>(16, 0));
    char *      result = NULL;
    assert_int_equal(
      rnp_token_generate_key(
        token, "{\"slot\":\"sign\",\"algorithm\":\"RSA\",\"bits\":1024}", "12345678", &result),
      RNP_ERROR_DEPRECATED_ALGORITHM);
    assert_null(result);
    assert_int_equal(rnp_token_import_key(token, "sign", "12345678", key),
                     RNP_ERROR_DEPRECATED_ALGORITHM);

    assert_rnp_success(rnp_token_destroy(token));
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_token_args)
{
    rnp_ffi_t   ffi = NULL;
    rnp_token_t token = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_int_equal(rnp_token_open(NULL, NULL, &token), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_token_open(ffi, NULL, NULL), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_token_open(ffi, "xyz", &token), RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_token_open(ffi, "00112233445566778899aabbccddee", &token),
                     RNP_ERROR_BAD_PARAMETERS);
    /* a well-formed serial that is not connected */
    rnp_result_t ret = rnp_token_open(ffi, "00112233445566778899aabbccddeeff", &token);
    assert_null(token);
    assert_true((ret == RNP_ERROR_NOT_FOUND) || (ret == RNP_ERROR_NOT_SUPPORTED));
    assert_rnp_success(rnp_token_destroy(NULL));
    assert_int_equal(rnp_token_get_info(NULL, NULL), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_token_change_pin(NULL, "user", "a", "b"), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_token_reset_pin(NULL, "a", "b"), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_token_set_kdf(NULL, "a", true), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_token_erase(NULL, true), RNP_ERROR_NULL_POINTER);
    rnp_ffi_destroy(ffi);
}

static void
token_info_json(rnp_token_t token, nlohmann::ordered_json &out)
{
    char *json = NULL;
    assert_rnp_success(rnp_token_get_info(token, &json));
    assert_non_null(json);
    out = nlohmann::ordered_json::parse(json);
    rnp_buffer_destroy(json);
}

TEST_F(rnp_tests, test_ffi_smartcard_live_management)
{
    /* Opt-in live test for the token management FFI. Set
     *   RNP_TEST_SMARTCARD_SERIAL    - card serial (hex, as in token info)
     *   RNP_TEST_SMARTCARD_PIN       - user PIN (default: 123456)
     *   RNP_TEST_SMARTCARD_ADMIN_PIN - admin PIN (default: 12345678)
     * The test changes the PINs to temporary values and back, resets the user
     * PIN with the admin PIN and enables and disables the PIN KDF. The KDF
     * part requires the PINs to be at their default values. */
    const char *serial = getenv("RNP_TEST_SMARTCARD_SERIAL");
    if (!serial) {
        GTEST_SKIP() << "RNP_TEST_SMARTCARD_SERIAL not set";
    }
    const char *pin = getenv("RNP_TEST_SMARTCARD_PIN");
    if (!pin) {
        pin = "123456";
    }
    const char *admin = getenv("RNP_TEST_SMARTCARD_ADMIN_PIN");
    if (!admin) {
        admin = "12345678";
    }

    rnp_ffi_t   ffi = NULL;
    rnp_token_t token = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_token_open(ffi, serial, &token));
    assert_non_null(token);

    nlohmann::ordered_json info;
    token_info_json(token, info);
    assert_string_equal(info["serial"].get<std::string>().c_str(), serial);
    assert_false(info["version"].get<std::string>().empty());
    assert_int_equal(info["pin retries"]["user"].get<int>(), 3);
    assert_int_equal(info["pin retries"]["admin"].get<int>(), 3);
    assert_false(info["pin kdf"].get<bool>());
    assert_true(info["key import"].get<bool>());
    assert_true(info["lifecycle"].get<bool>());
    assert_true(info["algorithm attributes"]["sign"].get<std::string>().size() >= 2);
    assert_true(info["algorithm attributes"]["decrypt"].get<std::string>().size() >= 2);
    assert_true(info["algorithm attributes"]["auth"].get<std::string>().size() >= 2);
    assert_true(info.contains("fingerprints"));

    /* invalid arguments never touch the card state */
    assert_int_equal(rnp_token_change_pin(token, "bogus", pin, "654321"),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_token_change_pin(token, "user", pin, "123"),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_token_change_pin(token, "admin", admin, "1234567"),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_token_erase(token, false), RNP_ERROR_BAD_PARAMETERS);
    /* a wrong old PIN consumes one retry, which the reset below restores */
    assert_int_equal(rnp_token_change_pin(token, "user", "000000", pin),
                     RNP_ERROR_BAD_PASSWORD);
    assert_rnp_success(rnp_token_reset_pin(token, admin, pin));

    /* change the PINs to temporary values and back */
    rnp_result_t r1 = rnp_token_change_pin(token, "user", pin, "654321");
    rnp_result_t r2 = rnp_token_change_pin(token, "user", "654321", pin);
    assert_rnp_success(r1);
    assert_rnp_success(r2);
    r1 = rnp_token_change_pin(token, "admin", admin, "87654321");
    r2 = rnp_token_change_pin(token, "admin", "87654321", admin);
    assert_rnp_success(r1);
    assert_rnp_success(r2);
    assert_rnp_success(rnp_token_reset_pin(token, admin, pin));
    token_info_json(token, info);
    assert_int_equal(info["pin retries"]["user"].get<int>(), 3);

    /* Enable the KDF, change the PIN through the hashed path, reset and disable.
     * Cards such as the YubiKey only allow KDF setup on a factory-fresh card;
     * on a provisioned card the refusal must leave the KDF off. */
    rnp_result_t kdfret = rnp_token_set_kdf(token, admin, true);
    if (kdfret == RNP_ERROR_BAD_STATE) {
        token_info_json(token, info);
        assert_false(info["pin kdf"].get<bool>());
    } else {
        assert_rnp_success(kdfret);
        token_info_json(token, info);
        assert_true(info["pin kdf"].get<bool>());
        r1 = rnp_token_change_pin(token, "user", pin, "654321");
        r2 = rnp_token_change_pin(token, "user", "654321", pin);
        assert_rnp_success(r1);
        assert_rnp_success(r2);
        assert_rnp_success(rnp_token_reset_pin(token, admin, pin));
        assert_rnp_success(rnp_token_set_kdf(token, admin, false));
        token_info_json(token, info);
        assert_false(info["pin kdf"].get<bool>());
    }
    /* disabling the KDF resets the PINs to their default values */
    assert_rnp_success(rnp_token_reset_pin(token, admin, pin));

    assert_rnp_success(rnp_token_destroy(token));
    rnp_ffi_destroy(ffi);
}

static void
detached_sign_verify(rnp_ffi_t ffi, rnp_key_handle_t key, const std::string &msg)
{
    rnp_input_t min = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&min, (const uint8_t *) msg.data(), msg.size(), false));
    rnp_output_t sigout = NULL;
    assert_rnp_success(rnp_output_to_memory(&sigout, 0));
    rnp_op_sign_t sop = NULL;
    assert_rnp_success(rnp_op_sign_detached_create(&sop, ffi, min, sigout));
    assert_rnp_success(rnp_op_sign_add_signature(sop, key, NULL));
    assert_rnp_success(rnp_op_sign_execute(sop));
    rnp_op_sign_destroy(sop);
    rnp_input_destroy(min);
    std::vector<uint8_t> sig;
    output_buffer(sigout, sig);
    rnp_output_destroy(sigout);
    assert_false(sig.empty());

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
}

static void
encrypt_decrypt_roundtrip(rnp_ffi_t ffi, rnp_key_handle_t recipient, const std::string &msg)
{
    rnp_input_t min = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&min, (const uint8_t *) msg.data(), msg.size(), false));
    rnp_output_t encout = NULL;
    assert_rnp_success(rnp_output_to_memory(&encout, 0));
    rnp_op_encrypt_t eop = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&eop, ffi, min, encout));
    assert_rnp_success(rnp_op_encrypt_add_recipient(eop, recipient));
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
}

TEST_F(rnp_tests, test_ffi_smartcard_live_erase)
{
    /* Destructive opt-in live test: factory-resets the card and then checks
     * the PIN KDF on the now factory-fresh card. Set
     *   RNP_TEST_SMARTCARD_SERIAL   - card serial (hex)
     *   RNP_TEST_SMARTCARD_ERASE=1  - acknowledge that the card is erased
     *   RNP_TEST_SMARTCARD_PIN / RNP_TEST_SMARTCARD_ADMIN_PIN - default PINs */
    const char *serial = getenv("RNP_TEST_SMARTCARD_SERIAL");
    const char *erase = getenv("RNP_TEST_SMARTCARD_ERASE");
    if (!serial || !erase || !*erase || !strcmp(erase, "0")) {
        GTEST_SKIP() << "RNP_TEST_SMARTCARD_SERIAL/RNP_TEST_SMARTCARD_ERASE not set";
    }
    const char *pin = getenv("RNP_TEST_SMARTCARD_PIN");
    if (!pin) {
        pin = "123456";
    }
    const char *admin = getenv("RNP_TEST_SMARTCARD_ADMIN_PIN");
    if (!admin) {
        admin = "12345678";
    }

    rnp_ffi_t   ffi = NULL;
    rnp_token_t token = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_token_open(ffi, serial, &token));

    assert_rnp_success(rnp_token_erase(token, true));

    nlohmann::ordered_json info;
    token_info_json(token, info);
    assert_false(info["pin kdf"].get<bool>());
    assert_int_equal(info["pin retries"]["user"].get<int>(), 3);
    assert_int_equal(info["pin retries"]["admin"].get<int>(), 3);
    assert_string_equal(info["fingerprints"]["sign"].get<std::string>().c_str(), "");
    assert_string_equal(info["fingerprints"]["decrypt"].get<std::string>().c_str(), "");
    assert_string_equal(info["fingerprints"]["auth"].get<std::string>().c_str(), "");

    /* the default PINs work after the reset */
    assert_rnp_success(rnp_token_reset_pin(token, admin, pin));

    /* KDF setup is accepted on a factory-fresh card; a fresh card also
     * accepts disabling it again */
    assert_rnp_success(rnp_token_set_kdf(token, admin, true));
    token_info_json(token, info);
    assert_true(info["pin kdf"].get<bool>());
    assert_rnp_success(rnp_token_set_kdf(token, admin, false));
    token_info_json(token, info);
    assert_false(info["pin kdf"].get<bool>());
    assert_rnp_success(rnp_token_set_kdf(token, admin, true));
    token_info_json(token, info);
    assert_true(info["pin kdf"].get<bool>());
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) pin));
    /* import keys and use them through the card while the KDF is enabled */
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "KDF Card <kdf-card@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));
    rnp_op_generate_destroy(op);
    rnp_op_generate_t subop = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, primary, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(subop, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_op_generate_destroy(subop);
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(primary, 0, &subkey));
    assert_rnp_success(rnp_token_import_key(token, "sign", admin, primary));
    assert_rnp_success(rnp_token_import_key(token, "decrypt", admin, subkey));
    detached_sign_verify(ffi, primary, "card kdf signing");
    encrypt_decrypt_roundtrip(ffi, subkey, "card kdf encryption");
    rnp_key_handle_destroy(subkey);
    rnp_key_handle_destroy(primary);
    rnp_result_t r1 = rnp_token_change_pin(token, "user", pin, "654321");
    rnp_result_t r2 = rnp_token_change_pin(token, "user", "654321", pin);
    assert_rnp_success(r1);
    assert_rnp_success(r2);
    r1 = rnp_token_change_pin(token, "admin", admin, "87654321");
    r2 = rnp_token_change_pin(token, "admin", "87654321", admin);
    assert_rnp_success(r1);
    assert_rnp_success(r2);
    assert_rnp_success(rnp_token_reset_pin(token, admin, pin));

    /* a card with keys does not accept KDF changes any more; a factory reset
     * turns the KDF off, clears the keys and restores the default PINs */
    assert_rnp_success(rnp_token_erase(token, true));
    token_info_json(token, info);
    assert_false(info["pin kdf"].get<bool>());
    assert_int_equal(info["pin retries"]["user"].get<int>(), 3);
    assert_int_equal(info["pin retries"]["admin"].get<int>(), 3);
    assert_string_equal(info["fingerprints"]["sign"].get<std::string>().c_str(), "");
    assert_rnp_success(rnp_token_reset_pin(token, admin, pin));

    assert_rnp_success(rnp_token_destroy(token));
    rnp_ffi_destroy(ffi);
}

struct CardSignerCtx {
    const rnp::Key *               key;
    const pgp_password_provider_t *provider;
};

static rnp_result_t
card_signer_cb(void *         app_ctx,
               const uint8_t *fingerprint,
               size_t         fingerprint_len,
               uint8_t        key_alg,
               uint8_t        hash_alg,
               const uint8_t *hash,
               size_t         hash_len,
               uint8_t **     sig_out,
               size_t *       sig_len_out)
{
    (void) fingerprint;
    (void) fingerprint_len;
    (void) key_alg;
    auto *               ctx = static_cast<CardSignerCtx *>(app_ctx);
    std::vector<uint8_t> digest(hash, hash + hash_len);
    std::vector<uint8_t> raw;
    rnp_result_t         ret = rnp::smartcard::sign(
      *ctx->key, static_cast<pgp_hash_alg_t>(hash_alg), digest, *ctx->provider, raw);
    if (ret) {
        return ret;
    }
    *sig_out = static_cast<uint8_t *>(malloc(raw.size()));
    if (!*sig_out) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    memcpy(*sig_out, raw.data(), raw.size());
    *sig_len_out = raw.size();
    return RNP_SUCCESS;
}

TEST_F(rnp_tests, test_ffi_smartcard_live_keys)
{
    /* Destructive opt-in live test: imports locally generated keys into the
     * card slots (overwriting the keys in those slots) and generates new keys
     * on the card. Set
     *   RNP_TEST_SMARTCARD_SERIAL    - card serial (hex)
     *   RNP_TEST_SMARTCARD_WRITE=1   - acknowledge that card keys are replaced
     *   RNP_TEST_SMARTCARD_PIN       - user PIN (default: 123456)
     *   RNP_TEST_SMARTCARD_ADMIN_PIN - admin PIN (default: 12345678) */
    const char *serial = getenv("RNP_TEST_SMARTCARD_SERIAL");
    const char *write = getenv("RNP_TEST_SMARTCARD_WRITE");
    if (!serial || !write || !*write || !strcmp(write, "0")) {
        GTEST_SKIP() << "RNP_TEST_SMARTCARD_SERIAL/RNP_TEST_SMARTCARD_WRITE not set";
    }
    const char *pin = getenv("RNP_TEST_SMARTCARD_PIN");
    if (!pin) {
        pin = "123456";
    }
    const char *admin = getenv("RNP_TEST_SMARTCARD_ADMIN_PIN");
    if (!admin) {
        admin = "12345678";
    }

    rnp_ffi_t   ffi = NULL;
    rnp_token_t token = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_token_open(ffi, serial, &token));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) pin));

    /* generate an ECDSA P-256 primary key and an ECDH P-256 subkey */
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "Card Import <card-import@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));
    rnp_op_generate_destroy(op);
    rnp_op_generate_t subop = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, primary, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(subop, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_op_generate_destroy(subop);
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(primary, 0, &subkey));

    /* import both keys onto the card */
    assert_rnp_success(rnp_token_import_key(token, "sign", admin, primary));
    assert_rnp_success(rnp_token_import_key(token, "decrypt", admin, subkey));
    bool on_token = false;
    assert_rnp_success(rnp_key_is_on_token(primary, &on_token));
    assert_true(on_token);
    assert_rnp_success(rnp_key_is_on_token(subkey, &on_token));
    assert_true(on_token);
    char *ptype = NULL;
    assert_rnp_success(rnp_key_get_protection_type(primary, &ptype));
    assert_string_equal(ptype, "GPG-Smartcard");
    rnp_buffer_destroy(ptype);

    nlohmann::ordered_json info;
    token_info_json(token, info);
    char *pfp = NULL;
    char *sfp = NULL;
    assert_rnp_success(rnp_key_get_fprint(primary, &pfp));
    assert_rnp_success(rnp_key_get_fprint(subkey, &sfp));
    assert_string_equal(info["fingerprints"]["sign"].get<std::string>().c_str(), pfp);
    assert_string_equal(info["fingerprints"]["decrypt"].get<std::string>().c_str(), sfp);
    auto sign_attr = info["algorithm attributes"]["sign"].get<std::string>();
    auto dec_attr = info["algorithm attributes"]["decrypt"].get<std::string>();
    assert_string_equal(sign_attr.substr(0, 2).c_str(), "13"); /* ECDSA */
    assert_string_equal(dec_attr.substr(0, 2).c_str(), "12");  /* ECDH */
    rnp_buffer_destroy(pfp);
    rnp_buffer_destroy(sfp);

    /* sign, verify, encrypt and decrypt through the card */
    detached_sign_verify(ffi, primary, "card imported key");
    encrypt_decrypt_roundtrip(ffi, subkey, "card imported ecdh key");

    /* import an EdDSA (Ed25519) primary key and an ECDH Curve25519 subkey */
    rnp_op_generate_t edop = NULL;
    assert_rnp_success(rnp_op_generate_create(&edop, ffi, "EdDSA"));
    assert_rnp_success(rnp_op_generate_set_userid(edop, "Card EdDSA <card-eddsa@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(edop));
    rnp_key_handle_t edkey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(edop, &edkey));
    rnp_op_generate_destroy(edop);
    rnp_op_generate_t edsubop = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&edsubop, ffi, edkey, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(edsubop, "Curve25519"));
    assert_rnp_success(rnp_op_generate_execute(edsubop));
    rnp_op_generate_destroy(edsubop);
    rnp_key_handle_t edsub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(edkey, 0, &edsub));
    assert_rnp_success(rnp_token_import_key(token, "sign", admin, edkey));
    assert_rnp_success(rnp_token_import_key(token, "decrypt", admin, edsub));
    detached_sign_verify(ffi, edkey, "card imported ed25519 key");
    encrypt_decrypt_roundtrip(ffi, edsub, "card imported curve25519 key");
    rnp_key_handle_destroy(edsub);
    rnp_key_handle_destroy(edkey);

    /* import an RSA-2048 key (the Cardholder private key template exceeds 254
     * bytes and uses extended length) into the signature slot */
    rnp_op_generate_t rop = NULL;
    assert_rnp_success(rnp_op_generate_create(&rop, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(rop, 2048));
    assert_rnp_success(rnp_op_generate_set_userid(rop, "Card RSA <card-rsa@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(rop));
    rnp_key_handle_t rsakey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(rop, &rsakey));
    rnp_op_generate_destroy(rop);
    assert_rnp_success(rnp_token_import_key(token, "sign", admin, rsakey));
    assert_rnp_success(rnp_key_is_on_token(rsakey, &on_token));
    assert_true(on_token);
    token_info_json(token, info);
    char *rfp = NULL;
    assert_rnp_success(rnp_key_get_fprint(rsakey, &rfp));
    assert_string_equal(info["fingerprints"]["sign"].get<std::string>().c_str(), rfp);
    auto rsa_attr = info["algorithm attributes"]["sign"].get<std::string>();
    assert_string_equal(rsa_attr.substr(0, 2).c_str(), "01"); /* RSA */
    rnp_buffer_destroy(rfp);
    detached_sign_verify(ffi, rsakey, "card imported rsa key");
    rnp_key_handle_destroy(rsakey);

    /* import keys with other supported curves: NIST P-384/P-521 and Brainpool */
    const char *ecdsa_curves[] = {
      "NIST P-384", "NIST P-521", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"};
    for (const char *curve : ecdsa_curves) {
        if (!pgp::ec::Curve::is_supported(pgp::ec::Curve::by_name(curve))) {
            continue;
        }
        rnp_op_generate_t cop = NULL;
        assert_rnp_success(rnp_op_generate_create(&cop, ffi, "ECDSA"));
        assert_rnp_success(rnp_op_generate_set_curve(cop, curve));
        assert_rnp_success(rnp_op_generate_set_userid(cop, "Card Curve <card-curve@rnp>"));
        assert_rnp_success(rnp_op_generate_execute(cop));
        rnp_key_handle_t ckey = NULL;
        assert_rnp_success(rnp_op_generate_get_key(cop, &ckey));
        rnp_op_generate_destroy(cop);
        assert_rnp_success(rnp_token_import_key(token, "sign", admin, ckey));
        token_info_json(token, info);
        char *cfp = NULL;
        assert_rnp_success(rnp_key_get_fprint(ckey, &cfp));
        assert_string_equal(info["fingerprints"]["sign"].get<std::string>().c_str(), cfp);
        rnp_buffer_destroy(cfp);
        detached_sign_verify(ffi, ckey, std::string("card curve ") + curve);
        rnp_key_handle_destroy(ckey);
    }
    const char *ecdh_curves[] = {"NIST P-384", "brainpoolP256r1"};
    for (const char *curve : ecdh_curves) {
        if (!pgp::ec::Curve::is_supported(pgp::ec::Curve::by_name(curve))) {
            continue;
        }
        rnp_op_generate_t cop = NULL;
        assert_rnp_success(rnp_op_generate_create(&cop, ffi, "ECDSA"));
        assert_rnp_success(rnp_op_generate_set_curve(cop, "NIST P-256"));
        assert_rnp_success(rnp_op_generate_set_userid(cop, "Card ECDH <card-ecdh@rnp>"));
        assert_rnp_success(rnp_op_generate_execute(cop));
        rnp_key_handle_t ckey = NULL;
        assert_rnp_success(rnp_op_generate_get_key(cop, &ckey));
        rnp_op_generate_destroy(cop);
        rnp_op_generate_t csubop = NULL;
        assert_rnp_success(rnp_op_generate_subkey_create(&csubop, ffi, ckey, "ECDH"));
        assert_rnp_success(rnp_op_generate_set_curve(csubop, curve));
        assert_rnp_success(rnp_op_generate_execute(csubop));
        rnp_op_generate_destroy(csubop);
        rnp_key_handle_t csub = NULL;
        assert_rnp_success(rnp_key_get_subkey_at(ckey, 0, &csub));
        assert_rnp_success(rnp_token_import_key(token, "decrypt", admin, csub));
        encrypt_decrypt_roundtrip(ffi, csub, std::string("card ecdh ") + curve);
        rnp_key_handle_destroy(csub);
        rnp_key_handle_destroy(ckey);
    }

    /* generate a new primary key on the card */
    const std::string gparams =
      "{\"slot\":\"sign\",\"algorithm\":\"ECDSA\",\"curve\":\"NIST P-256\"}";
    char *gres = NULL;
    assert_rnp_success(rnp_token_generate_key(token, gparams.c_str(), admin, &gres));
    nlohmann::ordered_json gj = nlohmann::ordered_json::parse(gres);
    rnp_buffer_destroy(gres);
    std::string          genfp = gj["fingerprint"].get<std::string>();
    std::vector<uint8_t> genpkt = rnp::hex_to_bin(gj["public key"].get<std::string>());
    assert_int_equal(genfp.size(), 40);
    assert_false(genpkt.empty());
    token_info_json(token, info);
    assert_string_equal(info["fingerprints"]["sign"].get<std::string>().c_str(),
                        genfp.c_str());

    pgp_source_t  src = {};
    pgp_key_pkt_t pubpkt;
    assert_rnp_success(init_mem_src(&src, genpkt.data(), genpkt.size(), false));
    assert_rnp_success(pubpkt.parse(src));
    src.close();
    assert_int_equal(pubpkt.tag, PGP_PKT_PUBLIC_KEY);
    assert_true(pubpkt.alg == PGP_PKA_ECDSA);
    rnp::Key pubkey(pubpkt);
    assert_string_equal(rnp::bin_to_hex(pubkey.fp().data(), pubkey.fp().size()).c_str(),
                        genfp.c_str());

    /* build a GnuPG stub secret key for the generated key and sign with it */
    std::vector<uint8_t> serial_bin = rnp::hex_to_bin(info["serial"].get<std::string>());
    assert_int_equal(serial_bin.size(), 16);
    pgp_key_pkt_t secpkt(pubpkt);
    secpkt.tag = PGP_PKT_SECRET_KEY;
    secpkt.sec_protection = pgp_key_protection_t{};
    secpkt.sec_protection.s2k.usage = PGP_S2KU_ENCRYPTED;
    secpkt.sec_protection.symm_alg = static_cast<pgp_symm_alg_t>(0);
    secpkt.sec_protection.s2k.specifier = PGP_S2KS_EXPERIMENTAL;
    secpkt.sec_protection.s2k.gpg_ext_num = PGP_S2K_GPG_SMARTCARD;
    secpkt.sec_protection.s2k.gpg_serial_len = 16;
    memcpy(secpkt.sec_protection.s2k.gpg_serial, serial_bin.data(), 16);
    rnp::Key seckey(secpkt);
    assert_true(seckey.is_on_token());

    pgp_password_provider_t prov(rnp_password_provider_string, (void *) pin);
    rnp::SecurityContext    ctx;
    pgp::pkt::Signature     sigpkt;
    pubkey.sign_init(ctx.rng, sigpkt, PGP_HASH_SHA256, ctx.time(), PGP_V4);
    sigpkt.set_type(PGP_SIG_BINARY);
    const std::string gmsg = "generated on card";
    auto              hash = rnp::Hash::create(PGP_HASH_SHA256);
    hash->add(gmsg.data(), gmsg.size());
    CardSignerCtx         sctx{&seckey, &prov};
    rnp_external_signer_t signer;
    signer.cb = card_signer_cb;
    signer.app_ctx = &sctx;
    signature_calculate_external(sigpkt, pubkey.fp(), *pubkey.material(), signer, *hash, ctx);
    auto hash2 = rnp::Hash::create(PGP_HASH_SHA256);
    hash2->add(gmsg.data(), gmsg.size());
    auto validity = signature_validate(sigpkt, *pubkey.material(), *hash2, ctx);
    assert_true(validity.errors().empty());

    /* generate an ECDH key on the card in the decryption slot */
    const std::string dparams =
      "{\"slot\":\"decrypt\",\"algorithm\":\"ECDH\",\"curve\":\"Curve25519\"}";
    char *dres = NULL;
    assert_rnp_success(rnp_token_generate_key(token, dparams.c_str(), admin, &dres));
    nlohmann::ordered_json dj = nlohmann::ordered_json::parse(dres);
    rnp_buffer_destroy(dres);
    std::vector<uint8_t> dpkt = rnp::hex_to_bin(dj["public key"].get<std::string>());
    assert_false(dpkt.empty());
    token_info_json(token, info);
    assert_string_equal(info["fingerprints"]["decrypt"].get<std::string>().c_str(),
                        dj["fingerprint"].get<std::string>().c_str());
    pgp_source_t  dsrc = {};
    pgp_key_pkt_t dpubpkt;
    assert_rnp_success(init_mem_src(&dsrc, dpkt.data(), dpkt.size(), false));
    assert_rnp_success(dpubpkt.parse(dsrc));
    dsrc.close();
    assert_int_equal(dpubpkt.tag, PGP_PKT_PUBLIC_SUBKEY);
    assert_true(dpubpkt.alg == PGP_PKA_ECDH);
    assert_int_equal(dpubpkt.material->curve(), PGP_CURVE_25519);

    rnp_key_handle_destroy(subkey);
    rnp_key_handle_destroy(primary);
    assert_rnp_success(rnp_token_destroy(token));
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_smartcard_live)
{
    /* Opt-in live test against a card provisioned with GnuPG. Copy an exported
     * secret stub key to ./smartcard-stub.pgp in the test working directory or to
     * src/tests/smartcard-stub.pgp in the source tree, and set
     *   RNP_TEST_SMARTCARD_FPR - fingerprint of its primary key
     *   RNP_TEST_SMARTCARD_PIN - user PIN (default: 123456) */
    const char *stub = "smartcard-stub.pgp";
    FILE *      stubfile = fopen(stub, "rb");
#ifdef RNP_SOURCE_DIR
    if (!stubfile) {
        stub = RNP_SOURCE_DIR "/src/tests/smartcard-stub.pgp";
        stubfile = fopen(stub, "rb");
    }
#endif
    if (!stubfile) {
        GTEST_SKIP() << "smartcard-stub.pgp not found";
    }
    fclose(stubfile);
    const char *fpr = getenv("RNP_TEST_SMARTCARD_FPR");
    if (!fpr) {
        GTEST_SKIP() << "RNP_TEST_SMARTCARD_FPR not set";
    }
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
