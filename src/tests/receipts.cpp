/*
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <gtest/gtest.h>
#include <cstring>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
#include <rnp/rnp.h>
#include "rnp_tests.h"
#include "support.h"
#include "crypto/hash.hpp"
#include "crypto/mem.h"

static std::string
sha256_hex(const std::string &data)
{
    auto   hash = rnp::Hash::create(PGP_HASH_SHA256);
    size_t size = hash->size();
    hash->add(data.data(), data.size());
    uint8_t digest[PGP_MAX_HASH_SIZE] = {};
    hash->finish(digest);
    return rnp::bin_to_hex(digest, size, rnp::HexFormat::Lowercase);
}

static std::string
get_sign_receipt(rnp_op_sign_t op)
{
    char *json = NULL;
    EXPECT_EQ(rnp_op_sign_get_receipt(op, &json), RNP_SUCCESS);
    EXPECT_NE(json, nullptr);
    std::string res(json ? json : "");
    rnp_buffer_destroy(json);
    return res;
}

static std::string
get_encrypt_receipt(rnp_op_encrypt_t op)
{
    char *json = NULL;
    EXPECT_EQ(rnp_op_encrypt_get_receipt(op, &json), RNP_SUCCESS);
    EXPECT_NE(json, nullptr);
    std::string res(json ? json : "");
    rnp_buffer_destroy(json);
    return res;
}

static std::string
get_verify_receipt(rnp_op_verify_t op)
{
    char *json = NULL;
    EXPECT_EQ(rnp_op_verify_get_receipt(op, &json), RNP_SUCCESS);
    EXPECT_NE(json, nullptr);
    std::string res(json ? json : "");
    rnp_buffer_destroy(json);
    return res;
}

static void
check_common_receipt_fields(const nlohmann::json &jso,
                            const std::string &   operation,
                            const std::string &   mode,
                            const std::string &   algorithm,
                            const std::string &   hash,
                            const std::string &   input,
                            const std::string &   output,
                            const std::string &   status = "success")
{
    EXPECT_EQ(jso["schema"], "rnp-operation-receipt");
    EXPECT_EQ(jso["schema_version"], 1);
    EXPECT_EQ(jso["rnp_version"], rnp_version_string());
    EXPECT_EQ(jso["operation"], operation);
    EXPECT_EQ(jso["mode"], mode);
    EXPECT_EQ(jso["status"], status);
    EXPECT_EQ(jso["algorithm"], algorithm);
    EXPECT_EQ(jso["hash"], hash);
    ASSERT_TRUE(jso.contains("key_fingerprints"));
    EXPECT_TRUE(jso["key_fingerprints"].is_array());
    ASSERT_TRUE(jso.contains("policy_profile"));
    EXPECT_TRUE(jso["policy_profile"].is_string());
    ASSERT_TRUE(jso.contains("timestamps"));
    EXPECT_TRUE(jso["timestamps"]["started"].is_number_unsigned() ||
                jso["timestamps"]["started"].is_number_integer());
    EXPECT_TRUE(jso["timestamps"]["finished"].is_number_unsigned() ||
                jso["timestamps"]["finished"].is_number_integer());
    EXPECT_GE(jso["timestamps"]["finished"].get<uint64_t>(),
              jso["timestamps"]["started"].get<uint64_t>());
    EXPECT_EQ(jso["input_sha256"], sha256_hex(input));
    EXPECT_EQ(jso["input_size"], input.size());
    EXPECT_EQ(jso["output_sha256"], sha256_hex(output));
    EXPECT_EQ(jso["output_size"], output.size());
    if (status == "failure") {
        EXPECT_TRUE(jso.contains("failure_reason"));
        EXPECT_FALSE(jso["failure_reason"].get<std::string>().empty());
    } else {
        EXPECT_FALSE(jso.contains("failure_reason"));
    }
}

static bool
has_fingerprint(const nlohmann::json &jso, const std::string &fp)
{
    for (const auto &item : jso["key_fingerprints"]) {
        if (item.is_string() && (item.get<std::string>() == fp)) {
            return true;
        }
    }
    return false;
}

TEST_F(rnp_tests, test_ffi_operation_receipts)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_true(allow_legacy_encryption(ffi));

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_non_null(key);
    const std::string primary_fp = "e95a3cbf583aa80a2ccc53aa7bc6709b15c23a4a";
    const std::string data = "receipt test payload\n";

    /* attached signing */
    {
        rnp_input_t  input = NULL;
        rnp_output_t output = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_receipt_enabled(op, true));
        assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
        assert_rnp_success(rnp_op_sign_execute(op));

        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        std::string signed_data((const char *) buf, len);
        auto        jso = nlohmann::json::parse(get_sign_receipt(op));
        check_common_receipt_fields(
          jso, "sign", "attached", "RSA", "SHA256", data, signed_data);
        EXPECT_EQ(jso["policy_profile"], "default");
        EXPECT_TRUE(has_fingerprint(jso, primary_fp));
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }

    /* detached signing */
    {
        rnp_input_t  input = NULL;
        rnp_output_t output = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_receipt_enabled(op, true));
        assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
        assert_rnp_success(rnp_op_sign_execute(op));

        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        std::string sig_data((const char *) buf, len);
        auto        jso = nlohmann::json::parse(get_sign_receipt(op));
        check_common_receipt_fields(jso, "sign", "detached", "RSA", "SHA256", data, sig_data);
        EXPECT_TRUE(has_fingerprint(jso, primary_fp));
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }

    /* cleartext signing */
    {
        const std::string text = "cleartext receipt payload\n";
        rnp_input_t       input = NULL;
        rnp_output_t      output = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) text.data(), text.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_op_sign_cleartext_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_receipt_enabled(op, true));
        assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
        assert_rnp_success(rnp_op_sign_execute(op));

        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        std::string signed_text((const char *) buf, len);
        auto        jso = nlohmann::json::parse(get_sign_receipt(op));
        check_common_receipt_fields(
          jso, "sign", "cleartext", "RSA", "SHA256", text, signed_text);
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }

    /* encrypt and sign, then decrypt */
    std::string ciphertext;
    {
        rnp_input_t  input = NULL;
        rnp_output_t output = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_encrypt_t op = NULL;
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_encrypt_set_receipt_enabled(op, true));
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
        assert_rnp_success(rnp_op_encrypt_set_hash(op, "SHA256"));
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
        assert_rnp_success(rnp_op_encrypt_add_signature(op, key, NULL));
        assert_rnp_success(rnp_op_encrypt_execute(op));

        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        ciphertext.assign((const char *) buf, len);
        auto jso = nlohmann::json::parse(get_encrypt_receipt(op));
        check_common_receipt_fields(
          jso, "encrypt", "binary", "AES256", "SHA256", data, ciphertext);
        EXPECT_TRUE(has_fingerprint(jso, primary_fp));
        assert_rnp_success(rnp_op_encrypt_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }
    {
        rnp_input_t  input = NULL;
        rnp_output_t output = NULL;
        assert_rnp_success(rnp_input_from_memory(
          &input, (const uint8_t *) ciphertext.data(), ciphertext.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_verify_t op = NULL;
        assert_rnp_success(rnp_op_verify_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_verify_set_receipt_enabled(op, true));
        assert_rnp_success(rnp_op_verify_set_flags(op, RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT));
        assert_rnp_success(rnp_op_verify_set_receipt_operation(op, "decrypt"));
        assert_rnp_success(rnp_op_verify_execute(op));

        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        std::string plaintext((const char *) buf, len);
        EXPECT_EQ(plaintext, data);
        auto jso = nlohmann::json::parse(get_verify_receipt(op));
        check_common_receipt_fields(
          jso, "decrypt", "inline", "AES256", "SHA256", ciphertext, data);
        EXPECT_TRUE(has_fingerprint(jso, primary_fp));
        assert_rnp_success(rnp_op_verify_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }

    /* successful detached verification */
    std::string sig_data;
    {
        rnp_input_t  input = NULL;
        rnp_output_t output = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
        assert_rnp_success(rnp_op_sign_execute(op));
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        sig_data.assign((const char *) buf, len);
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }
    {
        rnp_input_t     source = NULL;
        rnp_input_t     sig = NULL;
        rnp_op_verify_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&source, (const uint8_t *) data.data(), data.size(), false));
        assert_rnp_success(rnp_input_from_memory(
          &sig, (const uint8_t *) sig_data.data(), sig_data.size(), false));
        assert_rnp_success(rnp_op_verify_detached_create(&op, ffi, source, sig));
        assert_rnp_success(rnp_op_verify_set_receipt_enabled(op, true));
        assert_rnp_success(rnp_op_verify_execute(op));
        auto jso = nlohmann::json::parse(get_verify_receipt(op));
        check_common_receipt_fields(jso, "verify", "detached", "RSA", "SHA256", sig_data, "");
        EXPECT_TRUE(has_fingerprint(jso, primary_fp));
        EXPECT_EQ(jso["source_sha256"], sha256_hex(data));
        EXPECT_EQ(jso["source_size"], data.size());
        assert_rnp_success(rnp_op_verify_destroy(op));
        assert_rnp_success(rnp_input_destroy(source));
        assert_rnp_success(rnp_input_destroy(sig));
    }

    /* failed detached verification records the failure reason */
    {
        const std::string tampered = "tampered receipt test payload\n";
        rnp_input_t       source = NULL;
        rnp_input_t       sig = NULL;
        rnp_op_verify_t   op = NULL;
        assert_rnp_success(rnp_input_from_memory(
          &source, (const uint8_t *) tampered.data(), tampered.size(), false));
        assert_rnp_success(rnp_input_from_memory(
          &sig, (const uint8_t *) sig_data.data(), sig_data.size(), false));
        assert_rnp_success(rnp_op_verify_detached_create(&op, ffi, source, sig));
        assert_rnp_success(rnp_op_verify_set_receipt_enabled(op, true));
        assert_int_not_equal(rnp_op_verify_execute(op), RNP_SUCCESS);
        auto jso = nlohmann::json::parse(get_verify_receipt(op));
        check_common_receipt_fields(
          jso, "verify", "detached", "RSA", "SHA256", sig_data, "", "failure");
        EXPECT_TRUE(has_fingerprint(jso, primary_fp));
        EXPECT_EQ(jso["failure_reason"], "Invalid signature");
        EXPECT_EQ(jso["source_sha256"], sha256_hex(tampered));
        assert_rnp_success(rnp_op_verify_destroy(op));
        assert_rnp_success(rnp_input_destroy(source));
        assert_rnp_success(rnp_input_destroy(sig));
    }

    /* policy profile recorded from the active security preset */
    {
        assert_rnp_success(rnp_ffi_set_security_preset(ffi, RNP_SECURITY_PRESET_CLASSICAL));
        rnp_input_t  input = NULL;
        rnp_output_t output = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_receipt_enabled(op, true));
        assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
        assert_rnp_success(rnp_op_sign_execute(op));
        auto jso = nlohmann::json::parse(get_sign_receipt(op));
        EXPECT_EQ(jso["policy_profile"], "classical");
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
        assert_rnp_success(rnp_ffi_set_security_preset(ffi, RNP_SECURITY_PRESET_HYBRID));
    }

    /* receipt collection is opt-in */
    {
        rnp_input_t  input = NULL;
        rnp_output_t output = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
        assert_rnp_success(rnp_op_sign_execute(op));
        char *receipt = NULL;
        assert_int_equal(rnp_op_sign_get_receipt(op, &receipt), RNP_ERROR_BAD_STATE);
        assert_null(receipt);
        assert_int_equal(rnp_op_sign_set_receipt_enabled(op, true), RNP_ERROR_BAD_STATE);
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }
    {
        rnp_input_t  input = NULL;
        rnp_output_t output = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) data.data(), data.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_receipt_enabled(op, true));
        char *receipt = NULL;
        assert_int_equal(rnp_op_sign_get_receipt(op, &receipt), RNP_ERROR_BAD_STATE);
        assert_null(receipt);
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }

    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}
