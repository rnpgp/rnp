/*
 * Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <rnp/rnp.h>
#include <rnp/rnp_err.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static bool
password_provider(rnp_ffi_t, void *, rnp_key_handle_t, const char *, char *buf, size_t buf_len)
{
    const char *password = "password";
    size_t      len = std::strlen(password);
    if (len + 1 > buf_len) {
        return false;
    }
    std::memcpy(buf, password, len + 1);
    return true;
}

#define CHECK(expr)                                                                          \
    do {                                                                                     \
        rnp_result_t check_ret = (expr);                                                     \
        if (check_ret != RNP_SUCCESS) {                                                      \
            std::fprintf(stderr, "%s failed: %s\n", #expr, rnp_result_to_string(check_ret)); \
            return false;                                                                    \
        }                                                                                    \
    } while (0)

static bool
test_sign_and_verify(rnp_ffi_t ffi, rnp_key_handle_t key)
{
    const std::string msg = "installed librnp API test message";
    rnp_input_t       input = NULL;
    rnp_output_t      output = NULL;
    rnp_op_sign_t     sign = NULL;
    CHECK(rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    CHECK(rnp_output_to_memory(&output, 0));
    CHECK(rnp_op_sign_create(&sign, ffi, input, output));
    CHECK(rnp_op_sign_set_hash(sign, "SHA256"));
    CHECK(rnp_op_sign_add_signature(sign, key, NULL));
    CHECK(rnp_op_sign_execute(sign));
    CHECK(rnp_op_sign_destroy(sign));
    CHECK(rnp_input_destroy(input));

    uint8_t *signed_bytes = NULL;
    size_t   signed_len = 0;
    CHECK(rnp_output_memory_get_buf(output, &signed_bytes, &signed_len, true));
    CHECK(rnp_output_destroy(output));
    output = NULL;

    rnp_op_verify_t verify = NULL;
    CHECK(rnp_input_from_memory(&input, signed_bytes, signed_len, false));
    CHECK(rnp_output_to_memory(&output, 0));
    CHECK(rnp_op_verify_create(&verify, ffi, input, output));
    CHECK(rnp_op_verify_execute(verify));

    size_t                    sigcount = 0;
    rnp_op_verify_signature_t sig = NULL;
    CHECK(rnp_op_verify_get_signature_count(verify, &sigcount));
    if (sigcount != 1) {
        std::fprintf(stderr, "expected 1 signature, got %zu\n", sigcount);
        rnp_buffer_destroy(signed_bytes);
        rnp_op_verify_destroy(verify);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        return false;
    }
    CHECK(rnp_op_verify_get_signature_at(verify, 0, &sig));
    CHECK(rnp_op_verify_signature_get_status(sig));

    uint8_t *plain = NULL;
    size_t   plain_len = 0;
    CHECK(rnp_output_memory_get_buf(output, &plain, &plain_len, false));
    if ((plain_len != msg.size()) || std::memcmp(plain, msg.data(), msg.size()) != 0) {
        std::fprintf(stderr, "verified payload does not match the signed message\n");
        rnp_buffer_destroy(signed_bytes);
        rnp_op_verify_destroy(verify);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        return false;
    }
    rnp_buffer_destroy(signed_bytes);
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return true;
}

static bool
test_encrypt_and_decrypt(rnp_ffi_t ffi, rnp_key_handle_t key)
{
    const std::string msg = "installed librnp encryption test message";
    rnp_input_t       input = NULL;
    rnp_output_t      output = NULL;
    rnp_op_encrypt_t  encrypt = NULL;
    CHECK(rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    CHECK(rnp_output_to_memory(&output, 0));
    CHECK(rnp_op_encrypt_create(&encrypt, ffi, input, output));
    CHECK(rnp_op_encrypt_add_recipient(encrypt, key));
    CHECK(rnp_op_encrypt_execute(encrypt));
    CHECK(rnp_op_encrypt_destroy(encrypt));
    CHECK(rnp_input_destroy(input));

    uint8_t *enc_bytes = NULL;
    size_t   enc_len = 0;
    CHECK(rnp_output_memory_get_buf(output, &enc_bytes, &enc_len, true));
    CHECK(rnp_output_destroy(output));
    output = NULL;

    CHECK(rnp_input_from_memory(&input, enc_bytes, enc_len, false));
    CHECK(rnp_output_to_memory(&output, 0));
    CHECK(rnp_decrypt(ffi, input, output));
    uint8_t *plain = NULL;
    size_t   plain_len = 0;
    CHECK(rnp_output_memory_get_buf(output, &plain, &plain_len, false));
    bool ok = (plain_len == msg.size()) && (std::memcmp(plain, msg.data(), msg.size()) == 0);
    if (!ok) {
        std::fprintf(stderr, "decrypted payload does not match the input message\n");
    }
    rnp_buffer_destroy(enc_bytes);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return ok;
}

int
main()
{
    rnp_ffi_t        ffi = NULL;
    rnp_key_handle_t key = NULL;
    bool             ok = false;
    if (rnp_ffi_create(&ffi, "GPG", "GPG") != RNP_SUCCESS) {
        std::fprintf(stderr, "rnp_ffi_create failed\n");
        return 1;
    }
    if ((rnp_ffi_set_pass_provider(ffi, password_provider, NULL) == RNP_SUCCESS) &&
        (rnp_generate_key_25519(ffi, "installed-api-test@example.com", "password", &key) ==
         RNP_SUCCESS) &&
        test_sign_and_verify(ffi, key) && test_encrypt_and_decrypt(ffi, key)) {
        ok = true;
    }
    if (key) {
        rnp_key_handle_destroy(key);
    }
    rnp_ffi_destroy(ffi);
    if (ok) {
        std::printf("installed librnp API tests passed\n");
    }
    return ok ? 0 : 1;
}
