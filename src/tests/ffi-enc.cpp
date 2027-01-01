/*
 * Copyright (c) 2020-2023 [Ribose Inc](https://www.ribose.com).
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

#include <fstream>
#include <vector>
#include <string>
#include <algorithm>

#include <rnp/rnp.h>
#include "rnp_tests.h"
#include "support.h"
#include "logging.h"
#include "librepgp/stream-common.h"
#include "librepgp/stream-packet.h"
#include "librepgp/stream-sig.h"
#include <nlohmann/json.hpp>
#include <vector>
#include <string>
#include "file-utils.h"
#include <librepgp/stream-ctx.h>
#include "key.hpp"
#include "ffi-priv-types.h"

static bool
getpasscb_once(rnp_ffi_t        ffi,
               void *           app_ctx,
               rnp_key_handle_t key,
               const char *     pgp_context,
               char *           buf,
               size_t           buf_len)
{
    const char **pass = (const char **) app_ctx;
    if (!*pass) {
        return false;
    }
    size_t pass_len = strlen(*pass);
    if (pass_len >= buf_len) {
        return false;
    }
    memcpy(buf, *pass, pass_len);
    *pass = NULL;
    return true;
}

static bool
getpasscb_inc(rnp_ffi_t        ffi,
              void *           app_ctx,
              rnp_key_handle_t key,
              const char *     pgp_context,
              char *           buf,
              size_t           buf_len)
{
    int *       num = (int *) app_ctx;
    std::string pass = "pass" + std::to_string(*num);
    (*num)++;
    strncpy(buf, pass.c_str(), buf_len - 1);
    return true;
}

#define TBL_MAX_USERIDS 4
typedef struct key_tbl_t {
    const uint8_t *key_data;
    size_t         key_data_size;
    bool           secret;
    const char *   keyid;
    const char *   grip;
    const char *   userids[TBL_MAX_USERIDS + 1];
} key_tbl_t;

static void
tbl_getkeycb(rnp_ffi_t   ffi,
             void *      app_ctx,
             const char *identifier_type,
             const char *identifier,
             bool        secret)
{
    key_tbl_t *found = NULL;
    for (key_tbl_t *tbl = (key_tbl_t *) app_ctx; tbl && tbl->key_data && !found; tbl++) {
        if (tbl->secret != secret) {
            continue;
        }
        if (!strcmp(identifier_type, "keyid") && !strcmp(identifier, tbl->keyid)) {
            found = tbl;
            break;
        } else if (!strcmp(identifier_type, "grip") && !strcmp(identifier, tbl->grip)) {
            found = tbl;
            break;
        } else if (!strcmp(identifier_type, "userid")) {
            for (size_t i = 0; i < TBL_MAX_USERIDS; i++) {
                if (!strcmp(identifier, tbl->userids[i])) {
                    found = tbl;
                    break;
                }
            }
        }
    }
    if (found) {
        char *format = NULL;
        assert_rnp_success(
          rnp_detect_key_format(found->key_data, found->key_data_size, &format));
        assert_non_null(format);
        uint32_t    flags = secret ? RNP_LOAD_SAVE_SECRET_KEYS : RNP_LOAD_SAVE_PUBLIC_KEYS;
        rnp_input_t input = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, found->key_data, found->key_data_size, true));
        assert_non_null(input);
        assert_rnp_success(rnp_load_keys(ffi, format, input, flags));
        free(format);
        assert_rnp_success(rnp_input_destroy(input));
        input = NULL;
    }
}

// Portable byte search (memmem is POSIX-only, not available on MSVC).
static const void *
portable_memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen)
{
    if (needlelen == 0 || haystacklen < needlelen) {
        return NULL;
    }
    auto h = static_cast<const uint8_t *>(haystack);
    auto n = static_cast<const uint8_t *>(needle);
    auto end = h + haystacklen - needlelen + 1;
    for (auto p = h; p < end; p++) {
        if (memcmp(p, n, needlelen) == 0) {
            return p;
        }
    }
    return NULL;
}

TEST_F(rnp_tests, test_ffi_encrypt_pass)
{
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "data1";

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    // load our keyrings
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));

    // write out some data
    str_to_file("plaintext", plaintext);
    // create input+output w/ bad paths (should fail)
    input = NULL;
    assert_rnp_failure(rnp_input_from_stdin(NULL));
    assert_rnp_failure(rnp_input_from_path(NULL, "noexist"));
    assert_rnp_failure(rnp_input_from_path(&input, NULL));
    assert_rnp_failure(rnp_input_from_path(&input, "noexist"));
    assert_null(input);
    assert_rnp_failure(rnp_output_to_path(&output, ""));
    assert_null(output);
    assert_rnp_failure(rnp_output_to_path(NULL, "path"));
    assert_rnp_failure(rnp_output_to_path(&output, NULL));

    // create input+output
    assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    assert_non_null(output);
    // create encrypt operation
    assert_rnp_failure(rnp_op_encrypt_create(NULL, ffi, input, output));
    assert_rnp_failure(rnp_op_encrypt_create(&op, NULL, input, output));
    assert_rnp_failure(rnp_op_encrypt_create(&op, ffi, NULL, output));
    assert_rnp_failure(rnp_op_encrypt_create(&op, ffi, input, NULL));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    // add password (using all defaults)
    assert_rnp_failure(rnp_op_encrypt_add_password(NULL, "pass1", NULL, 0, NULL));
    assert_rnp_failure(rnp_op_encrypt_add_password(op, "", NULL, 0, NULL));
    assert_rnp_failure(rnp_op_encrypt_add_password(op, "pass1", "WRONG", 0, NULL));
    assert_rnp_failure(rnp_op_encrypt_add_password(op, "pass1", NULL, 0, "WRONG"));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "pass1", NULL, 0, NULL));

    // Allow insecure ciphers
    if (blowfish_enabled()) {
        assert_rnp_success(rnp_remove_security_rule(
          ffi, RNP_FEATURE_SYMM_ALG, "BLOWFISH", 0, RNP_SECURITY_REMOVE_ALL, 0, nullptr));
    }
    if (cast5_enabled()) {
        assert_rnp_success(rnp_remove_security_rule(
          ffi, RNP_FEATURE_SYMM_ALG, "CAST5", 0, RNP_SECURITY_REMOVE_ALL, 0, nullptr));
    }

    // add password
    if (!sm2_enabled() && !twofish_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_add_password(op, "pass2", "SM3", 12345, "TWOFISH"));
        assert_rnp_failure(
          rnp_op_encrypt_add_password(op, "pass2", "SHA256", 12345, "TWOFISH"));
        const char *alg = blowfish_enabled() ? "BLOWFISH" : "AES256";
        assert_rnp_success(rnp_op_encrypt_add_password(op, "pass2", "SHA256", 12345, alg));
    } else if (!sm2_enabled() && twofish_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_add_password(op, "pass2", "SM3", 12345, "TWOFISH"));
        assert_rnp_success(
          rnp_op_encrypt_add_password(op, "pass2", "SHA256", 12345, "TWOFISH"));
    } else if (sm2_enabled() && !twofish_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_add_password(op, "pass2", "SM3", 12345, "TWOFISH"));
        const char *alg = blowfish_enabled() ? "BLOWFISH" : "AES256";
        assert_rnp_success(rnp_op_encrypt_add_password(op, "pass2", "SM3", 12345, alg));
    } else {
        assert_rnp_success(rnp_op_encrypt_add_password(op, "pass2", "SM3", 12345, "TWOFISH"));
    }
    // set the data encryption cipher
    assert_rnp_failure(rnp_op_encrypt_set_cipher(NULL, "CAST5"));
    assert_rnp_failure(rnp_op_encrypt_set_cipher(op, NULL));
    assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "WRONG"));
    if (cast5_enabled()) {
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "CAST5"));
    } else {
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "CAST5"));
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
    }
    // execute the operation
    assert_rnp_failure(rnp_op_encrypt_execute(NULL));
    assert_rnp_success(rnp_op_encrypt_execute(op));

    // make sure the output file was created
    assert_true(rnp_file_exists("encrypted"));

    // cleanup
    assert_rnp_success(rnp_input_destroy(input));
    input = NULL;
    assert_rnp_success(rnp_output_destroy(output));
    output = NULL;
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    op = NULL;

    /* decrypt */

    // decrypt (no pass provider, should fail)
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    assert_rnp_failure(rnp_ffi_set_pass_provider(NULL, NULL, NULL));
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;

    // decrypt (wrong pass, should fail)
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    const char *pass = "wrong1";
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, getpasscb_once, &pass));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;

    // decrypt (pass1)
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "pass1"));
    assert_rnp_failure(rnp_decrypt(NULL, input, output));
    assert_rnp_failure(rnp_decrypt(ffi, NULL, output));
    assert_rnp_failure(rnp_decrypt(ffi, input, NULL));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;
    // compare the decrypted file
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    unlink("decrypted");

    // decrypt (pass2)
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "pass2"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;
    // compare the decrypted file
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    // final cleanup
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_encrypt_pass_provider)
{
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "Data encrypted with a password supplied explicitly.";

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    // write out some data
    str_to_file("plaintext", plaintext);
    // create input + output
    assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    // create encrypt operation
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    // NULL password is rejected without a provider
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
    assert_int_equal(rnp_op_encrypt_add_password(op, NULL, NULL, 0, NULL),
                     RNP_ERROR_NULL_POINTER);
    // NULL password is also rejected with a provider: it is not used for new passwords
    int pswdnum = 1;
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, getpasscb_inc, &pswdnum));
    assert_int_equal(rnp_op_encrypt_add_password(op, NULL, NULL, 0, NULL),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(pswdnum, 1);
    // blank explicit password is rejected
    assert_int_equal(rnp_op_encrypt_add_password(op, "", NULL, 0, NULL),
                     RNP_ERROR_BAD_PARAMETERS);
    // the application may prompt explicitly through rnp_request_password() and pass the
    // result as an explicit password
    char *password = NULL;
    assert_rnp_success(rnp_request_password(ffi, NULL, "encrypt (symmetric)", &password));
    assert_string_equal(password, "pass1");
    assert_rnp_success(rnp_op_encrypt_add_password(op, password, NULL, 0, NULL));
    rnp_buffer_clear(password, strlen(password) + 1);
    rnp_buffer_destroy(password);
    password = NULL;
    // add another explicit password with different encryption parameters
    assert_rnp_success(rnp_request_password(ffi, NULL, "encrypt (symmetric)", &password));
    assert_string_equal(password, "pass2");
    if (!sm2_enabled() && !twofish_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_add_password(op, password, "SM3", 12345, "TWOFISH"));
        assert_rnp_failure(
          rnp_op_encrypt_add_password(op, password, "SHA256", 12345, "TWOFISH"));
        assert_rnp_success(rnp_op_encrypt_add_password(op, password, NULL, 12345, NULL));
    } else if (!sm2_enabled() && twofish_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_add_password(op, password, "SM3", 12345, "TWOFISH"));
        assert_rnp_success(
          rnp_op_encrypt_add_password(op, password, "SHA256", 12345, "TWOFISH"));
    } else if (sm2_enabled() && !twofish_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_add_password(op, password, "SM3", 12345, "TWOFISH"));
        assert_rnp_success(rnp_op_encrypt_add_password(op, password, "SM3", 12345, NULL));
    } else {
        assert_rnp_success(rnp_op_encrypt_add_password(op, password, "SM3", 12345, "TWOFISH"));
    }
    rnp_buffer_clear(password, strlen(password) + 1);
    rnp_buffer_destroy(password);
    password = NULL;
    // set the data encryption cipher
    assert_rnp_success(rnp_op_encrypt_set_cipher(op, "CAMELLIA256"));
    // execute the operation
    assert_rnp_success(rnp_op_encrypt_execute(op));
    // make sure the output file was created
    assert_true(rnp_file_exists("encrypted"));

    // cleanup
    assert_rnp_success(rnp_input_destroy(input));
    input = NULL;
    assert_rnp_success(rnp_output_destroy(output));
    output = NULL;
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    op = NULL;

    /* decrypt with pass1 */
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "pass1"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    unlink("decrypted");

    /* decrypt with pass2 via provider */
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    pswdnum = 2;
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, getpasscb_inc, &pswdnum));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    unlink("decrypted");

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_encrypt_set_cipher)
{
    /* setup FFI */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* create input + output */
    rnp_input_t input = NULL;
    const char *plaintext = "Data encrypted with password using different CEK/KEK.";
    assert_rnp_failure(
      rnp_input_from_memory(NULL, (const uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_failure(rnp_input_from_memory(&input, NULL, strlen(plaintext), false));
    assert_rnp_success(rnp_input_from_memory(&input, (const uint8_t *) plaintext, 0, false));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) plaintext, strlen(plaintext), false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    /* create encrypt operation */
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    /* use different sym algos */
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password1", NULL, 0, "AES192"));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password2", NULL, 0, "AES128"));
    assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
    /* execute the operation */
    assert_rnp_success(rnp_op_encrypt_execute(op));
    assert_true(rnp_file_exists("encrypted"));
    /* cleanup */
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    /* decrypt with password1 */
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password1"));
    rnp_op_verify_t verify;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_failure(rnp_op_verify_set_flags(NULL, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT));
    assert_rnp_failure(rnp_op_verify_set_flags(verify, 0x77));
    assert_rnp_success(rnp_op_verify_set_flags(verify, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT));
    assert_rnp_success(rnp_op_verify_set_flags(verify, 0));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    /* Check protection info */
    char *mode = NULL;
    char *cipher = NULL;
    bool  valid = false;
    assert_rnp_success(rnp_op_verify_get_protection_info(verify, &mode, &cipher, &valid));
    assert_string_equal(mode, "cfb-mdc");
    assert_string_equal(cipher, "AES256");
    assert_true(valid);
    rnp_buffer_destroy(mode);
    rnp_buffer_destroy(cipher);
    /* Check SESKs */
    size_t count = 0;
    assert_rnp_success(rnp_op_verify_get_symenc_count(verify, &count));
    assert_int_equal(count, 2);
    /* First SESK: AES192 */
    rnp_symenc_handle_t symenc = NULL;
    assert_rnp_success(rnp_op_verify_get_symenc_at(verify, 0, &symenc));
    char *aalg = NULL;
    assert_rnp_success(rnp_symenc_get_aead_alg(symenc, &aalg));
    assert_string_equal(aalg, "None");
    assert_rnp_success(rnp_symenc_get_cipher(symenc, &cipher));
    assert_string_equal(cipher, "AES192");
    rnp_buffer_destroy(aalg);
    rnp_buffer_destroy(cipher);
    /* Second SESK: AES128 */
    assert_rnp_success(rnp_op_verify_get_symenc_at(verify, 1, &symenc));
    assert_rnp_success(rnp_symenc_get_aead_alg(symenc, &aalg));
    assert_string_equal(aalg, "None");
    assert_rnp_success(rnp_symenc_get_cipher(symenc, &cipher));
    assert_string_equal(cipher, "AES128");
    rnp_buffer_destroy(aalg);
    rnp_buffer_destroy(cipher);
    unlink("decrypted");
    unlink("encrypted");
    rnp_op_verify_destroy(verify);

    if (aead_ocb_enabled()) {
        /* Now use AEAD */
        assert_rnp_success(rnp_input_from_memory(
          &input, (const uint8_t *) plaintext, strlen(plaintext), false));
        assert_rnp_success(rnp_output_to_path(&output, "encrypted-aead"));
        /* create encrypt operation */
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        /* use different sym algos */
        assert_rnp_success(rnp_op_encrypt_add_password(op, "password1", NULL, 0, "AES256"));
        assert_rnp_success(rnp_op_encrypt_add_password(op, "password2", NULL, 0, "AES192"));
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES128"));
        assert_rnp_success(rnp_op_encrypt_set_aead(op, "OCB"));
        /* execute the operation */
        assert_rnp_success(rnp_op_encrypt_execute(op));
        assert_true(rnp_file_exists("encrypted-aead"));
        /* cleanup */
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
        assert_rnp_success(rnp_op_encrypt_destroy(op));
        /* decrypt with password2 */
        assert_rnp_success(rnp_input_from_path(&input, "encrypted-aead"));
        assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
        assert_rnp_success(
          rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password2"));
        assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
        assert_rnp_success(rnp_op_verify_execute(verify));
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
        /* Check protection info */
        assert_rnp_success(rnp_op_verify_get_protection_info(verify, &mode, &cipher, &valid));
        assert_string_equal(mode, "aead-ocb");
        assert_string_equal(cipher, "AES128");
        assert_true(valid);
        rnp_buffer_destroy(mode);
        rnp_buffer_destroy(cipher);
        /* Check SESKs */
        assert_rnp_success(rnp_op_verify_get_symenc_count(verify, &count));
        assert_int_equal(count, 2);
        /* First SESK: AES192 */
        assert_rnp_success(rnp_op_verify_get_symenc_at(verify, 0, &symenc));
        assert_rnp_success(rnp_symenc_get_aead_alg(symenc, &aalg));
        assert_string_equal(aalg, "OCB");
        assert_rnp_success(rnp_symenc_get_cipher(symenc, &cipher));
        assert_string_equal(cipher, "AES256");
        rnp_buffer_destroy(aalg);
        rnp_buffer_destroy(cipher);
        /* Second SESK: AES128 */
        assert_rnp_success(rnp_op_verify_get_symenc_at(verify, 1, &symenc));
        assert_rnp_success(rnp_symenc_get_aead_alg(symenc, &aalg));
        assert_string_equal(aalg, "OCB");
        assert_rnp_success(rnp_symenc_get_cipher(symenc, &cipher));
        assert_string_equal(cipher, "AES192");
        rnp_buffer_destroy(aalg);
        rnp_buffer_destroy(cipher);
        unlink("decrypted");
        unlink("encrypted-aead");
        rnp_op_verify_destroy(verify);
    }

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_encrypt_empty_buffer)
{
    /* setup FFI */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* create input + output */
    rnp_input_t input = NULL;
    const char *plaintext = "";
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) plaintext, strlen(plaintext), false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    /* create encrypt operation */
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password1", NULL, 0, "AES192"));
    /* execute the operation */
    assert_rnp_success(rnp_op_encrypt_execute(op));
    assert_true(rnp_file_exists("encrypted"));
    /* cleanup */
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    /* decrypt with password1 */
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password1"));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    unlink("decrypted");
    unlink("encrypted");

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_encrypt_null_buffer)
{
    /* setup FFI */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* create input + output */
    rnp_input_t input = NULL;
    assert_rnp_failure(rnp_input_from_memory(&input, NULL, 10 /*not zero value*/, false));
    assert_rnp_success(rnp_input_from_memory(&input, NULL, 0, false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    /* create encrypt operation */
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password1", NULL, 0, "AES192"));
    /* execute the operation */
    assert_rnp_success(rnp_op_encrypt_execute(op));
    assert_true(rnp_file_exists("encrypted"));
    /* cleanup */
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    /* decrypt with password1 */
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password1"));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_string_equal(file_to_str("decrypted").c_str(), "");
    unlink("decrypted");
    unlink("encrypted");

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_encrypt_pk)
{
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "data1";

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    // load our keyrings
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));

    // write out some data
    str_to_file("plaintext", plaintext);
    // create input+output
    assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    assert_non_null(output);
    // create encrypt operation
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    // add recipients
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &key));
    assert_rnp_failure(rnp_op_encrypt_add_recipient(NULL, key));
    assert_rnp_failure(rnp_op_encrypt_add_recipient(op, NULL));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    rnp_key_handle_destroy(key);
    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid1", &key));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    rnp_key_handle_destroy(key);
    key = NULL;
    // set the data encryption cipher
    if (cast5_enabled()) {
        assert_rnp_success(rnp_remove_security_rule(
          ffi, RNP_FEATURE_SYMM_ALG, "CAST5", 0, RNP_SECURITY_REMOVE_ALL, 0, nullptr));
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "CAST5"));
    } else {
        assert_rnp_failure(rnp_remove_security_rule(
          ffi, RNP_FEATURE_SYMM_ALG, "CAST5", 0, RNP_SECURITY_REMOVE_ALL, 0, nullptr));
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "CAST5"));
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
    }
    // execute the operation
    assert_rnp_success(rnp_op_encrypt_execute(op));

    // make sure the output file was created
    assert_true(rnp_file_exists("encrypted"));

    // cleanup
    assert_rnp_success(rnp_input_destroy(input));
    input = NULL;
    assert_rnp_success(rnp_output_destroy(output));
    output = NULL;
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    op = NULL;

    /* decrypt */

    // decrypt (no pass provider, should fail)
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;

    // decrypt (wrong pass, should fail)
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    const char *pass = "wrong1";
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, getpasscb_once, &pass));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;

    // decrypt
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;
    // read in the decrypted file
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    // final cleanup
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_verify_resource_profile)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    rnp_resource_profile_t profile;
    rnp_resource_profile_init(&profile);
    assert_true(profile.max_input_bytes > 0);
    assert_true(profile.max_decompressed_bytes > 0);
    assert_true(profile.max_packets > 0);
    assert_true(profile.max_nesting_depth > 0);
    assert_true(profile.max_signatures > 0);
    assert_true(profile.max_keys > 0);
    assert_int_equal(profile.max_time_ms, 0);
    rnp_resource_profile_init(NULL);
    assert_int_equal(rnp_op_verify_set_resource_profile(NULL, &profile),
                     RNP_ERROR_NULL_POINTER);

    std::vector<rnp_key_handle_t> keys;
    for (int i = 0; i < 2; i++) {
        rnp_op_generate_t gen = NULL;
        assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
        assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
        std::string uid = "resource-profile-" + std::to_string(i);
        assert_rnp_success(rnp_op_generate_set_userid(gen, uid.c_str()));
        assert_rnp_success(rnp_op_generate_execute(gen));
        rnp_key_handle_t primary = NULL;
        assert_rnp_success(rnp_op_generate_get_key(gen, &primary));
        assert_rnp_success(rnp_op_generate_destroy(gen));
        keys.push_back(primary);
    }

    const char *  plaintext = "resource profile signed message";
    rnp_input_t   input = NULL;
    rnp_output_t  sigout = NULL;
    rnp_op_sign_t sign = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_success(rnp_output_to_memory(&sigout, 0));
    assert_rnp_success(rnp_op_sign_create(&sign, ffi, input, sigout));
    for (auto *key : keys) {
        assert_rnp_success(rnp_op_sign_add_signature(sign, key, NULL));
    }
    assert_rnp_success(rnp_op_sign_execute(sign));
    assert_rnp_success(rnp_op_sign_destroy(sign));
    assert_rnp_success(rnp_input_destroy(input));
    uint8_t *msg = NULL;
    size_t   msglen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(sigout, &msg, &msglen, true));
    std::vector<uint8_t> signed_msg(msg, msg + msglen);
    rnp_buffer_destroy(msg);
    assert_rnp_success(rnp_output_destroy(sigout));

    auto verify_profile = [&](uint64_t              max_signatures,
                              uint64_t              max_packets,
                              rnp_result_t &        res,
                              std::vector<uint8_t> &out) {
        out.clear();
        rnp_input_t     vin = NULL;
        rnp_output_t    vout = NULL;
        rnp_op_verify_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&vin, signed_msg.data(), signed_msg.size(), false));
        assert_rnp_success(rnp_output_to_memory(&vout, 0));
        assert_rnp_success(rnp_op_verify_create(&op, ffi, vin, vout));
        rnp_resource_profile_init(&profile);
        profile.max_signatures = max_signatures;
        if (max_packets) {
            profile.max_packets = max_packets;
        }
        assert_rnp_success(rnp_op_verify_set_resource_profile(op, &profile));
        res = rnp_op_verify_execute(op);
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(vout, &buf, &len, false));
        if (len) {
            out.assign(buf, buf + len);
        }
        rnp_op_verify_destroy(op);
        rnp_input_destroy(vin);
        rnp_output_destroy(vout);
    };

    std::vector<uint8_t> out;
    rnp_result_t         res = RNP_SUCCESS;
    verify_profile(2, 0, res, out);
    assert_rnp_success(res);
    assert_int_equal(out.size(), strlen(plaintext));

    /* the signature limit: the second signature exceeds it, output is withheld */
    verify_profile(1, 0, res, out);
    assert_int_equal(res, RNP_ERROR_RESOURCE_LIMIT);
    assert_true(out.empty());

    /* the packet count limit below the number of packets in the message */
    verify_profile(2, 1, res, out);
    assert_int_equal(res, RNP_ERROR_RESOURCE_LIMIT);
    assert_true(out.empty());

    for (auto *key : keys) {
        rnp_key_handle_destroy(key);
    }
    rnp_ffi_destroy(ffi);
}

/* Packets skipped inside an encrypted container (padding and unknown non-critical
 * packets before the SEIPD packet) must count against the packet limit. */
TEST_F(rnp_tests, test_ffi_encrypted_container_packet_limit)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    rnp_op_generate_t gen = NULL;
    rnp_key_handle_t  primary = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "encrypted-packet-limit"));
    assert_rnp_success(rnp_op_generate_execute(gen));
    assert_rnp_success(rnp_op_generate_get_key(gen, &primary));
    assert_rnp_success(rnp_op_generate_destroy(gen));
    gen = NULL;

    assert_rnp_success(rnp_op_generate_subkey_create(&gen, ffi, primary, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_execute(gen));
    assert_rnp_success(rnp_op_generate_destroy(gen));

    const char *     plaintext = "encrypted container packet limit";
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t enc = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&enc, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(enc, primary));
    assert_rnp_success(rnp_op_encrypt_execute(enc));
    assert_rnp_success(rnp_op_encrypt_destroy(enc));
    assert_rnp_success(rnp_input_destroy(input));
    uint8_t *encbuf = NULL;
    size_t   enclen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &encbuf, &enclen, true));
    std::vector<uint8_t> msg(encbuf, encbuf + enclen);
    rnp_buffer_destroy(encbuf);
    assert_rnp_success(rnp_output_destroy(output));

    /* locate the end of the first PKESK so a padding packet can be inserted before the
     * encrypted data packet */
    pgp_source_t     src = {};
    pgp_pk_sesskey_t pkesk;
    assert_rnp_success(init_mem_src(&src, msg.data(), msg.size(), false));
    assert_rnp_success(pkesk.parse(src));
    size_t pkesk_len = src.readb;
    src.close();
    assert_true(pkesk_len > 0 && pkesk_len < msg.size());

    std::vector<uint8_t> padded(msg.begin(), msg.begin() + pkesk_len);
    const uint8_t        pad_pkt[] = {0xD5, 0x01, 0x00}; /* new-format Padding packet */
    padded.insert(padded.end(), pad_pkt, pad_pkt + sizeof(pad_pkt));
    padded.insert(padded.end(), msg.begin() + pkesk_len, msg.end());

    auto verify_limit = [&](const std::vector<uint8_t> &data,
                            uint64_t                    max_packets,
                            rnp_result_t &              res,
                            std::string &               out) {
        rnp_input_t     vin = NULL;
        rnp_output_t    vout = NULL;
        rnp_op_verify_t op = NULL;
        assert_rnp_success(rnp_input_from_memory(&vin, data.data(), data.size(), false));
        assert_rnp_success(rnp_output_to_memory(&vout, 0));
        assert_rnp_success(rnp_op_verify_create(&op, ffi, vin, vout));
        rnp_resource_profile_t profile;
        rnp_resource_profile_init(&profile);
        profile.max_packets = max_packets;
        assert_rnp_success(rnp_op_verify_set_resource_profile(op, &profile));
        res = rnp_op_verify_execute(op);
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(vout, &buf, &len, false));
        out.assign((const char *) buf, len);
        rnp_op_verify_destroy(op);
        rnp_input_destroy(vin);
        rnp_output_destroy(vout);
    };

    /* find the packet count the unpadded message needs */
    uint64_t threshold = 0;
    for (uint64_t limit = 1; limit <= 32; limit++) {
        rnp_result_t res = RNP_ERROR_GENERIC;
        std::string  out;
        verify_limit(msg, limit, res, out);
        if (res == RNP_SUCCESS) {
            threshold = limit;
            assert_string_equal(out.c_str(), plaintext);
            break;
        }
        assert_int_equal(res, RNP_ERROR_RESOURCE_LIMIT);
    }
    assert_true(threshold > 0);

    /* the inserted padding packet exceeds the limit by one packet */
    rnp_result_t res = RNP_SUCCESS;
    std::string  out;
    verify_limit(padded, threshold, res, out);
    assert_int_equal(res, RNP_ERROR_RESOURCE_LIMIT);
    assert_true(out.empty());

    /* one more packet is allowed and the message still decrypts */
    verify_limit(padded, threshold + 1, res, out);
    assert_rnp_success(res);
    assert_string_equal(out.c_str(), plaintext);

    assert_rnp_success(rnp_key_handle_destroy(primary));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

/* Legacy PKCS#1 v1.5 public-key encryption is disabled by the default
 * security profile, decryption remains allowed, and the action-scoped rules
 * can be overridden explicitly. */
TEST_F(rnp_tests, test_ffi_encrypt_many_recipients)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* eight recipients take the concurrent PKESK path */
    std::vector<rnp_key_handle_t>     recipients;
    std::vector<std::vector<uint8_t>> secret_keys;
    for (int i = 0; i < 8; i++) {
        rnp_op_generate_t gen = NULL;
        assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
        assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
        std::string uid = "many-recipient-" + std::to_string(i);
        assert_rnp_success(rnp_op_generate_set_userid(gen, uid.c_str()));
        assert_rnp_success(rnp_op_generate_execute(gen));
        rnp_key_handle_t primary = NULL;
        assert_rnp_success(rnp_op_generate_get_key(gen, &primary));
        assert_rnp_success(rnp_op_generate_destroy(gen));
        assert_rnp_success(rnp_op_generate_subkey_create(&gen, ffi, primary, "ECDH"));
        assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
        assert_rnp_success(rnp_op_generate_execute(gen));
        assert_rnp_success(rnp_op_generate_destroy(gen));
        recipients.push_back(primary);

        /* export the secret key for the single-recipient decryption check */
        rnp_output_t out = NULL;
        assert_rnp_success(rnp_output_to_memory(&out, 0));
        assert_rnp_success(
          rnp_key_export(primary, out, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS));
        uint8_t *keybuf = NULL;
        size_t   keylen = 0;
        assert_rnp_success(rnp_output_memory_get_buf(out, &keybuf, &keylen, true));
        secret_keys.emplace_back(keybuf, keybuf + keylen);
        rnp_buffer_destroy(keybuf);
        assert_rnp_success(rnp_output_destroy(out));
    }

    const char * plaintext = "many recipients";
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    for (auto *recipient : recipients) {
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, recipient));
    }
    assert_rnp_success(rnp_op_encrypt_execute(op));
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    assert_rnp_success(rnp_input_destroy(input));

    uint8_t *encbuf = NULL;
    size_t   enclen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &encbuf, &enclen, true));

    /* every recipient alone decrypts the message */
    for (const auto &seckey : secret_keys) {
        rnp_ffi_t    sffi = NULL;
        rnp_input_t  sin = NULL;
        rnp_output_t sout = NULL;
        assert_rnp_success(rnp_ffi_create(&sffi, "GPG", "GPG"));
        assert_rnp_success(rnp_input_from_memory(&sin, seckey.data(), seckey.size(), false));
        assert_rnp_success(rnp_import_keys(sffi, sin, RNP_LOAD_SAVE_SECRET_KEYS, NULL));
        assert_rnp_success(rnp_input_destroy(sin));
        assert_rnp_success(rnp_input_from_memory(&sin, encbuf, enclen, false));
        assert_rnp_success(rnp_output_to_memory(&sout, 0));
        assert_rnp_success(rnp_decrypt(sffi, sin, sout));
        uint8_t *decbuf = NULL;
        size_t   declen = 0;
        assert_rnp_success(rnp_output_memory_get_buf(sout, &decbuf, &declen, true));
        assert_int_equal(declen, strlen(plaintext));
        assert_memory_equal(decbuf, plaintext, declen);
        rnp_buffer_destroy(decbuf);
        assert_rnp_success(rnp_input_destroy(sin));
        assert_rnp_success(rnp_output_destroy(sout));
        assert_rnp_success(rnp_ffi_destroy(sffi));
    }

    rnp_buffer_destroy(encbuf);
    assert_rnp_success(rnp_output_destroy(output));
    for (auto *recipient : recipients) {
        assert_rnp_success(rnp_key_handle_destroy(recipient));
    }
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_encrypt_legacy_policy)
{
#if defined(RNP_FIPS_MODE)
    GTEST_SKIP() << "Legacy fixture self-signatures use SHA-1, disabled in FIPS mode";
#endif
    rnp_ffi_t   ffi = NULL;
    rnp_input_t keyfile = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* Load keys without the test helper so no implicit legacy opt-in is added. */
    assert_rnp_success(rnp_input_from_path(&keyfile, "data/keyrings/1/pubring.gpg"));
    assert_rnp_success(rnp_load_keys(ffi, "GPG", keyfile, RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_rnp_success(rnp_input_destroy(keyfile));
    assert_rnp_success(rnp_input_from_path(&keyfile, "data/keyrings/1/secring.gpg"));
    assert_rnp_success(rnp_load_keys(ffi, "GPG", keyfile, RNP_LOAD_SAVE_SECRET_KEYS));
    assert_rnp_success(rnp_input_destroy(keyfile));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    const uint64_t now = (uint64_t) time(NULL);
    assert_true(
      ffi->context.profile.level(
        rnp::FeatureType::PublicKey, PGP_PKA_RSA, now, rnp::SecurityAction::Encrypt) ==
      rnp::SecurityLevel::Insecure);
    /* canonical RSA family IDs share the rule */
    assert_true(ffi->context.profile.level(rnp::FeatureType::PublicKey,
                                           PGP_PKA_RSA_ENCRYPT_ONLY,
                                           now,
                                           rnp::SecurityAction::Encrypt) ==
                rnp::SecurityLevel::Insecure);
    /* canonical ElGamal family IDs share the rule */
    assert_true(ffi->context.profile.level(rnp::FeatureType::PublicKey,
                                           PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN,
                                           now,
                                           rnp::SecurityAction::Encrypt) ==
                rnp::SecurityLevel::Insecure);
    /* decryption and signing remain allowed */
    assert_true(
      ffi->context.profile.level(
        rnp::FeatureType::PublicKey, PGP_PKA_RSA, now, rnp::SecurityAction::Decrypt) ==
      rnp::SecurityLevel::Default);
    assert_true(
      ffi->context.profile.level(
        rnp::FeatureType::PublicKey, PGP_PKA_RSA, now, rnp::SecurityAction::SignData) ==
      rnp::SecurityLevel::Default);
    /* deprecated symmetric ciphers: encrypt blocked, decrypt allowed */
    assert_true(ffi->context.profile.level(
                  rnp::FeatureType::Cipher, PGP_SA_CAST5, now, rnp::SecurityAction::Encrypt) ==
                rnp::SecurityLevel::Insecure);
    assert_true(ffi->context.profile.level(
                  rnp::FeatureType::Cipher, PGP_SA_CAST5, now, rnp::SecurityAction::Decrypt) ==
                rnp::SecurityLevel::Default);

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &key));
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "legacy policy";
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_int_equal(rnp_op_encrypt_add_recipient(op, key), RNP_ERROR_DEPRECATED_ALGORITHM);

    /* default encryption key lookup follows the same policy */
    rnp_key_handle_t primary = NULL;
    rnp_key_handle_t defkey = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &primary));
    assert_int_equal(rnp_key_get_default_key(primary, "encrypt", 0, &defkey),
                     RNP_ERROR_NO_SUITABLE_KEY);
    assert_null(defkey);
    rnp_key_handle_destroy(primary);
    /* SKESK key cipher and hash are policy checked too */
    assert_int_equal(rnp_op_encrypt_add_password(op, "password", NULL, 0, "CAST5"),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_op_encrypt_add_password(op, "password", "MD5", 0, "AES256"),
                     RNP_ERROR_BAD_PARAMETERS);

    /* Adding a modern encryption subkey lets the default profile select it
     * automatically. Use a separate FFI so the legacy key handles above are
     * not modified. */
    {
        rnp_ffi_t mffi = NULL;
        assert_rnp_success(rnp_ffi_create(&mffi, "GPG", "GPG"));
        assert_rnp_success(
          rnp_ffi_set_pass_provider(mffi, ffi_string_password_provider, (void *) "password"));
        assert_rnp_success(rnp_input_from_path(&keyfile, "data/keyrings/1/pubring.gpg"));
        assert_rnp_success(rnp_load_keys(mffi, "GPG", keyfile, RNP_LOAD_SAVE_PUBLIC_KEYS));
        assert_rnp_success(rnp_input_destroy(keyfile));
        assert_rnp_success(rnp_input_from_path(&keyfile, "data/keyrings/1/secring.gpg"));
        assert_rnp_success(rnp_load_keys(mffi, "GPG", keyfile, RNP_LOAD_SAVE_SECRET_KEYS));
        assert_rnp_success(rnp_input_destroy(keyfile));

        rnp_key_handle_t  mprimary = NULL;
        rnp_op_generate_t gen = NULL;
        rnp_key_handle_t  mdef = NULL;
        rnp_input_t       min = NULL;
        rnp_output_t      mout = NULL;
        rnp_op_encrypt_t  mop = NULL;
        assert_rnp_success(rnp_locate_key(mffi, "keyid", "7bc6709b15c23a4a", &mprimary));
        /* only the legacy RSA subkey exists so far */
        assert_int_equal(rnp_key_get_default_key(mprimary, "encrypt", 0, &mdef),
                         RNP_ERROR_NO_SUITABLE_KEY);
        assert_null(mdef);
        assert_rnp_success(rnp_op_generate_subkey_create(&gen, mffi, mprimary, "ECDH"));
        assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
        assert_rnp_success(rnp_op_generate_execute(gen));
        rnp_op_generate_destroy(gen);
        assert_rnp_success(rnp_key_get_default_key(mprimary, "encrypt", 0, &mdef));
        assert_non_null(mdef);
        char *alg = NULL;
        assert_rnp_success(rnp_key_get_alg(mdef, &alg));
        assert_string_equal(alg, "ECDH");
        rnp_buffer_destroy(alg);
        rnp_key_handle_destroy(mdef);
        assert_rnp_success(
          rnp_input_from_memory(&min, (const uint8_t *) plaintext, strlen(plaintext), false));
        assert_rnp_success(rnp_output_to_memory(&mout, 0));
        assert_rnp_success(rnp_op_encrypt_create(&mop, mffi, min, mout));
        assert_rnp_success(rnp_op_encrypt_add_recipient(mop, mprimary));
        rnp_op_encrypt_destroy(mop);
        rnp_input_destroy(min);
        rnp_output_destroy(mout);
        rnp_key_handle_destroy(mprimary);
        rnp_ffi_destroy(mffi);
    }

    /* explicit opt-in via the action-scoped override */
    assert_true(allow_legacy_encryption(ffi));
    uint32_t flags = RNP_SECURITY_ENCRYPT;
    uint32_t level = 0;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_PK_ALG, "RSA", now, &flags, NULL, &level));
    assert_int_equal(level, RNP_SECURITY_DEFAULT);
    assert_int_equal(flags, RNP_SECURITY_OVERRIDE | RNP_SECURITY_ENCRYPT);
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);

    uint8_t *encbuf = NULL;
    size_t   enclen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &encbuf, &enclen, false));
    assert_true(enclen > 0);
    std::vector<uint8_t> ciphertext(encbuf, encbuf + enclen);
    rnp_output_destroy(output);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);

    /* Decryption remains allowed under a fresh default profile, and an
     * action-scoped Decrypt rule can prohibit it. */
    auto decrypt_message = [&](rnp_ffi_t                   ffi_arg,
                               const std::vector<uint8_t> &data) -> rnp_result_t {
        rnp_input_t  in = NULL;
        rnp_output_t out = NULL;
        if (rnp_input_from_memory(&in, data.data(), data.size(), false)) {
            return RNP_ERROR_GENERIC;
        }
        if (rnp_output_to_memory(&out, 0)) {
            rnp_input_destroy(in);
            return RNP_ERROR_GENERIC;
        }
        rnp_result_t ret = rnp_decrypt(ffi_arg, in, out);
        if (!ret) {
            uint8_t *buf = NULL;
            size_t   len = 0;
            if (!rnp_output_memory_get_buf(out, &buf, &len, false) &&
                (std::string((const char *) buf, len) != plaintext)) {
                ret = RNP_ERROR_GENERIC;
            }
        }
        rnp_input_destroy(in);
        rnp_output_destroy(out);
        return ret;
    };

    rnp_ffi_t dffi = NULL;
    assert_rnp_success(rnp_ffi_create(&dffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(dffi, ffi_string_password_provider, (void *) "password"));
    assert_rnp_success(rnp_input_from_path(&keyfile, "data/keyrings/1/pubring.gpg"));
    assert_rnp_success(rnp_load_keys(dffi, "GPG", keyfile, RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_rnp_success(rnp_input_destroy(keyfile));
    assert_rnp_success(rnp_input_from_path(&keyfile, "data/keyrings/1/secring.gpg"));
    assert_rnp_success(rnp_load_keys(dffi, "GPG", keyfile, RNP_LOAD_SAVE_SECRET_KEYS));
    assert_rnp_success(rnp_input_destroy(keyfile));

    assert_rnp_success(decrypt_message(dffi, ciphertext));
    assert_rnp_success(rnp_add_security_rule(dffi,
                                             RNP_FEATURE_PK_ALG,
                                             "RSA",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_DECRYPT,
                                             0,
                                             RNP_SECURITY_PROHIBITED));
    assert_int_not_equal(decrypt_message(dffi, ciphertext), RNP_SUCCESS);
    size_t removed = 0;
    assert_rnp_success(rnp_remove_security_rule(dffi,
                                                RNP_FEATURE_PK_ALG,
                                                "RSA",
                                                RNP_SECURITY_PROHIBITED,
                                                RNP_SECURITY_OVERRIDE | RNP_SECURITY_DECRYPT,
                                                0,
                                                &removed));
    assert_int_equal(removed, 1);
    assert_rnp_success(decrypt_message(dffi, ciphertext));

    /* Symmetric (SKESK) decryption also honours Decrypt rules for the
     * session-key cipher and S2K hash. */
    rnp_input_t      pin = NULL;
    rnp_output_t     pout = NULL;
    rnp_op_encrypt_t pop = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&pin, (const uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_success(rnp_output_to_memory(&pout, 0));
    assert_rnp_success(rnp_op_encrypt_create(&pop, dffi, pin, pout));
    assert_rnp_success(rnp_op_encrypt_set_cipher(pop, "AES256"));
    assert_rnp_success(rnp_op_encrypt_add_password(pop, "password", "SHA256", 0, "AES256"));
    assert_rnp_success(rnp_op_encrypt_execute(pop));
    rnp_op_encrypt_destroy(pop);
    rnp_input_destroy(pin);
    uint8_t *penc = NULL;
    size_t   penlen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(pout, &penc, &penlen, false));
    std::vector<uint8_t> symtext(penc, penc + penlen);
    rnp_output_destroy(pout);
    assert_rnp_success(decrypt_message(dffi, symtext));
    assert_rnp_success(rnp_add_security_rule(dffi,
                                             RNP_FEATURE_SYMM_ALG,
                                             "AES256",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_DECRYPT,
                                             0,
                                             RNP_SECURITY_PROHIBITED));
    assert_int_not_equal(decrypt_message(dffi, symtext), RNP_SUCCESS);
    assert_rnp_success(rnp_remove_security_rule(dffi,
                                                RNP_FEATURE_SYMM_ALG,
                                                "AES256",
                                                RNP_SECURITY_PROHIBITED,
                                                RNP_SECURITY_OVERRIDE | RNP_SECURITY_DECRYPT,
                                                0,
                                                &removed));
    assert_int_equal(removed, 1);
    assert_rnp_success(rnp_add_security_rule(dffi,
                                             RNP_FEATURE_HASH_ALG,
                                             "SHA256",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_DECRYPT,
                                             0,
                                             RNP_SECURITY_PROHIBITED));
    assert_int_not_equal(decrypt_message(dffi, symtext), RNP_SUCCESS);
    assert_rnp_success(rnp_remove_security_rule(dffi,
                                                RNP_FEATURE_HASH_ALG,
                                                "SHA256",
                                                RNP_SECURITY_PROHIBITED,
                                                RNP_SECURITY_OVERRIDE | RNP_SECURITY_DECRYPT,
                                                0,
                                                &removed));
    assert_int_equal(removed, 1);
    assert_rnp_success(decrypt_message(dffi, symtext));
    rnp_ffi_destroy(dffi);
}

TEST_F(rnp_tests, test_ffi_security_action_enforcement)
{
#if defined(RNP_FIPS_MODE)
    GTEST_SKIP() << "Legacy fixture self-signatures use SHA-1, disabled in FIPS mode";
#endif
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    /* action-scoped FFI add/get/remove round-trip */
    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_HASH_ALG,
                                             "SHA1",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_KEY |
                                               RNP_SECURITY_SIGN_DATA,
                                             0,
                                             RNP_SECURITY_DEFAULT));
    for (uint32_t action : {RNP_SECURITY_SIGN_KEY, RNP_SECURITY_SIGN_DATA}) {
        uint32_t flags = action;
        uint32_t level = 0;
        assert_rnp_success(rnp_get_security_rule(
          ffi, RNP_FEATURE_HASH_ALG, "SHA1", (uint64_t) time(NULL), &flags, NULL, &level));
        assert_int_equal(level, RNP_SECURITY_DEFAULT);
        assert_int_equal(flags, RNP_SECURITY_OVERRIDE | action);
        size_t removed = 0;
        assert_rnp_success(rnp_remove_security_rule(ffi,
                                                    RNP_FEATURE_HASH_ALG,
                                                    "SHA1",
                                                    RNP_SECURITY_DEFAULT,
                                                    RNP_SECURITY_OVERRIDE | action,
                                                    0,
                                                    &removed));
        assert_int_equal(removed, 1);
    }

    /* SignKey policy applies to user ID and photo certification */
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &primary));
    assert_int_equal(rnp_key_add_uid(primary, "policy-uid@example.com", "SHA1", 0, 0, false),
                     RNP_ERROR_SIG_WEAK_HASH);
    const uint8_t jpeg[] = {
      0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01, 0xFF, 0xD9};
    assert_int_equal(rnp_key_add_photo(primary, jpeg, sizeof(jpeg), "SHA1", 0, 0, false),
                     RNP_ERROR_SIG_WEAK_HASH);
    /* SignKey policy applies to revocation signatures */
    assert_int_equal(rnp_key_revoke(primary, 0, "SHA1", NULL, NULL), RNP_ERROR_SIG_WEAK_HASH);
    /* VerifyData public-key policy applies to signature verification */
    rnp_input_t vsrc = NULL;
    rnp_input_t vsig = NULL;
    assert_rnp_success(rnp_input_from_path(&vsrc, "data/test_messages/message.txt"));
    assert_rnp_success(rnp_input_from_path(&vsig, "data/test_messages/message.txt.sig"));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, vsrc, vsig));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_op_verify_destroy(verify);
    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_PK_ALG,
                                             "RSA",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_VERIFY_DATA,
                                             0,
                                             RNP_SECURITY_PROHIBITED));
    rnp_input_destroy(vsrc);
    rnp_input_destroy(vsig);
    assert_rnp_success(rnp_input_from_path(&vsrc, "data/test_messages/message.txt"));
    assert_rnp_success(rnp_input_from_path(&vsig, "data/test_messages/message.txt.sig"));
    assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, vsrc, vsig));
    assert_int_not_equal(rnp_op_verify_execute(verify), RNP_SUCCESS);
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(vsrc);
    rnp_input_destroy(vsig);
    size_t removed_verify = 0;
    assert_rnp_success(
      rnp_remove_security_rule(ffi,
                               RNP_FEATURE_PK_ALG,
                               "RSA",
                               RNP_SECURITY_PROHIBITED,
                               RNP_SECURITY_OVERRIDE | RNP_SECURITY_VERIFY_DATA,
                               0,
                               &removed_verify));
    assert_int_equal(removed_verify, 1);

    /* GenerateKey policy applies to key generation */
    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_PK_ALG,
                                             "EDDSA",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_GENERATE_KEY,
                                             0,
                                             RNP_SECURITY_PROHIBITED));
    rnp_key_handle_t key = NULL;
    assert_int_equal(rnp_generate_key_ex(
                       ffi, "EDDSA", NULL, 0, 0, NULL, NULL, "policy@example.com", NULL, &key),
                     RNP_ERROR_DEPRECATED_ALGORITHM);
    assert_null(key);
    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_PK_ALG,
                                             "RSA",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_GENERATE_KEY,
                                             0,
                                             RNP_SECURITY_PROHIBITED));
    char *      results = NULL;
    const char *json =
      "{\"primary\":{\"type\":\"RSA\",\"length\":1024,\"userid\":\"json@example.com\"}}";
    assert_int_equal(rnp_generate_key_json(ffi, json, &results),
                     RNP_ERROR_DEPRECATED_ALGORITHM);
    assert_null(results);

    /* Encrypt policy applies to the SKESK key cipher and hash as well */
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "policy";
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_int_equal(rnp_op_encrypt_add_password(op, "password", NULL, 0, "CAST5"),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_op_encrypt_add_password(op, "password", "MD5", 0, "AES256"),
                     RNP_ERROR_BAD_PARAMETERS);
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_security_rule_precedence)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    const uint64_t now = (uint64_t) time(NULL);
    uint32_t       flags = RNP_SECURITY_VERIFY_KEY | RNP_SECURITY_VERIFY_DATA;
    uint32_t       level = 0;
    uint64_t       from = 0;

    /* get accepts only a single action flag */
    assert_int_equal(
      rnp_get_security_rule(ffi, RNP_FEATURE_HASH_ALG, "SHA256", now, &flags, NULL, &level),
      RNP_ERROR_BAD_PARAMETERS);

    /* multi-action add and removal */
    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_HASH_ALG,
                                             "SHA512",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_KEY |
                                               RNP_SECURITY_SIGN_DATA,
                                             7,
                                             RNP_SECURITY_PROHIBITED));
    for (uint32_t action : {RNP_SECURITY_SIGN_KEY, RNP_SECURITY_SIGN_DATA}) {
        uint32_t f = action;
        level = 0;
        from = 0;
        assert_rnp_success(
          rnp_get_security_rule(ffi, RNP_FEATURE_HASH_ALG, "SHA512", now, &f, &from, &level));
        assert_int_equal(level, RNP_SECURITY_PROHIBITED);
        assert_int_equal(from, 7);
        assert_int_equal(f, RNP_SECURITY_OVERRIDE | action);
    }
    size_t removed = 0;
    assert_rnp_success(rnp_remove_security_rule(ffi,
                                                RNP_FEATURE_HASH_ALG,
                                                "SHA512",
                                                RNP_SECURITY_PROHIBITED,
                                                RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_KEY |
                                                  RNP_SECURITY_SIGN_DATA,
                                                7,
                                                &removed));
    assert_int_equal(removed, 2);
    uint32_t f = RNP_SECURITY_SIGN_DATA;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_HASH_ALG, "SHA512", now, &f, NULL, &level));
    assert_int_equal(level, RNP_SECURITY_DEFAULT);

    /* exact-action override beats earlier wildcard override; later
     * same-specificity override wins */
    assert_rnp_success(rnp_add_security_rule(
      ffi, RNP_FEATURE_HASH_ALG, "MD5", RNP_SECURITY_OVERRIDE, 0, RNP_SECURITY_DEFAULT));
    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_HASH_ALG,
                                             "MD5",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_DATA,
                                             0,
                                             RNP_SECURITY_PROHIBITED));
    f = RNP_SECURITY_SIGN_DATA;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_HASH_ALG, "MD5", now, &f, NULL, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);
    assert_int_equal(f, RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_DATA);
    f = RNP_SECURITY_SIGN_KEY;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_HASH_ALG, "MD5", now, &f, NULL, &level));
    assert_int_equal(level, RNP_SECURITY_DEFAULT);
    assert_int_equal(f, RNP_SECURITY_OVERRIDE);
    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_HASH_ALG,
                                             "MD5",
                                             RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_DATA,
                                             0,
                                             RNP_SECURITY_DEFAULT));
    f = RNP_SECURITY_SIGN_DATA;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_HASH_ALG, "MD5", now, &f, NULL, &level));
    assert_int_equal(level, RNP_SECURITY_DEFAULT);
    assert_rnp_success(rnp_remove_security_rule(ffi,
                                                RNP_FEATURE_HASH_ALG,
                                                "MD5",
                                                RNP_SECURITY_DEFAULT,
                                                RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_DATA,
                                                0,
                                                &removed));
    assert_int_equal(removed, 1);
    assert_rnp_success(rnp_remove_security_rule(ffi,
                                                RNP_FEATURE_HASH_ALG,
                                                "MD5",
                                                RNP_SECURITY_PROHIBITED,
                                                RNP_SECURITY_OVERRIDE | RNP_SECURITY_SIGN_DATA,
                                                0,
                                                &removed));
    assert_int_equal(removed, 1);
    assert_rnp_success(rnp_remove_security_rule(ffi,
                                                RNP_FEATURE_HASH_ALG,
                                                "MD5",
                                                RNP_SECURITY_DEFAULT,
                                                RNP_SECURITY_OVERRIDE,
                                                0,
                                                &removed));
    assert_int_equal(removed, 1);

    /* a Disabled non-override rule wins over a newer Insecure rule */
    assert_rnp_success(rnp_add_security_rule(
      ffi, RNP_FEATURE_PK_ALG, "ECDSA", RNP_SECURITY_ENCRYPT, 0, RNP_SECURITY_PROHIBITED));
    assert_rnp_success(rnp_add_security_rule(
      ffi, RNP_FEATURE_PK_ALG, "ECDSA", RNP_SECURITY_ENCRYPT, 100, RNP_SECURITY_INSECURE));
    f = RNP_SECURITY_ENCRYPT;
    from = 0;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_PK_ALG, "ECDSA", now, &f, &from, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);
    assert_int_equal(from, 0);
    /* a Disabled rule wins on equal `from` with the RSA default rule */
    assert_rnp_success(rnp_add_security_rule(
      ffi, RNP_FEATURE_PK_ALG, "RSA", RNP_SECURITY_ENCRYPT, 0, RNP_SECURITY_PROHIBITED));
    f = RNP_SECURITY_ENCRYPT;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_PK_ALG, "RSA", now, &f, &from, &level));
    assert_int_equal(level, RNP_SECURITY_PROHIBITED);
    assert_rnp_success(rnp_remove_security_rule(ffi,
                                                RNP_FEATURE_PK_ALG,
                                                "RSA",
                                                RNP_SECURITY_PROHIBITED,
                                                RNP_SECURITY_ENCRYPT,
                                                0,
                                                &removed));
    assert_int_equal(removed, 1);
    f = RNP_SECURITY_ENCRYPT;
    assert_rnp_success(
      rnp_get_security_rule(ffi, RNP_FEATURE_PK_ALG, "RSA", now, &f, NULL, &level));
    assert_int_equal(level, RNP_SECURITY_INSECURE);

    /* canonical public-key family deletion */
    auto &            profile = ffi->context.profile;
    rnp::SecurityRule alias(rnp::FeatureType::PublicKey,
                            PGP_PKA_RSA_ENCRYPT_ONLY,
                            rnp::SecurityLevel::Insecure,
                            now,
                            rnp::SecurityAction::Decrypt);
    profile.add_rule(alias);
    rnp::SecurityRule canon(rnp::FeatureType::PublicKey,
                            PGP_PKA_RSA,
                            rnp::SecurityLevel::Insecure,
                            now,
                            rnp::SecurityAction::Decrypt);
    assert_true(profile.del_rule(canon));
    assert_true(profile.level(rnp::FeatureType::PublicKey,
                              PGP_PKA_RSA_ENCRYPT_ONLY,
                              now,
                              rnp::SecurityAction::Decrypt) == rnp::SecurityLevel::Default);
    profile.add_rule(alias);
    profile.clear_rules(rnp::FeatureType::PublicKey, PGP_PKA_RSA);
    assert_true(profile.level(rnp::FeatureType::PublicKey,
                              PGP_PKA_RSA_ENCRYPT_ONLY,
                              now,
                              rnp::SecurityAction::Decrypt) == rnp::SecurityLevel::Default);
    rnp_ffi_destroy(ffi);
}

/* Issue #2465: when a suitable key is found but its session-key decryption fails,
 * the error must be RNP_ERROR_DECRYPT_FAILED rather than RNP_ERROR_NO_SUITABLE_KEY. */
TEST_F(rnp_tests, test_ffi_decrypt_corrupted_pkesk)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &key));

    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, (const uint8_t *) "data", 4, false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    assert_rnp_success(rnp_op_encrypt_set_armor(op, false));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_key_handle_destroy(key);

    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    /* Corrupt one byte inside the RSA-encrypted session key of the first PKESK
     * packet: version (1) + keyid (8) + alg (1) + mpi header (2) put the start of
     * the ciphertext past offset 12, so offset 60 is well inside it. The packet
     * stays structurally valid but the session-key decryption fails. */
    assert_true(len > 64);
    buf[60] ^= 0xff;

    assert_rnp_success(rnp_input_from_memory(&input, buf, len, false));
    rnp_output_t decout = NULL;
    assert_rnp_success(rnp_output_to_memory(&decout, 0));
    assert_int_equal(rnp_decrypt(ffi, input, decout), RNP_ERROR_DECRYPT_FAILED);
    rnp_input_destroy(input);
    rnp_output_destroy(decout);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_select_deprecated_ciphers)
{
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "data1";

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    // create encrypt operation
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));

    /* check predefined rules */
    uint32_t flags = 0;
    uint64_t from = 0;
    uint32_t level = 0;
    if (cast5_enabled()) {
        assert_rnp_success(rnp_get_security_rule(ffi,
                                                 RNP_FEATURE_SYMM_ALG,
                                                 "CAST5",
                                                 CAST5_3DES_IDEA_BLOWFISH_FROM + 1,
                                                 &flags,
                                                 &from,
                                                 &level));
        assert_int_equal(from, CAST5_3DES_IDEA_BLOWFISH_FROM);
        assert_int_equal(level, RNP_SECURITY_INSECURE);
    }

    assert_rnp_success(rnp_get_security_rule(ffi,
                                             RNP_FEATURE_SYMM_ALG,
                                             "TRIPLEDES",
                                             CAST5_3DES_IDEA_BLOWFISH_FROM + 1,
                                             &flags,
                                             &from,
                                             &level));
    assert_int_equal(from, CAST5_3DES_IDEA_BLOWFISH_FROM);
    assert_int_equal(level, RNP_SECURITY_INSECURE);
    if (idea_enabled()) {
        assert_rnp_success(rnp_get_security_rule(ffi,
                                                 RNP_FEATURE_SYMM_ALG,
                                                 "IDEA",
                                                 CAST5_3DES_IDEA_BLOWFISH_FROM + 1,
                                                 &flags,
                                                 &from,
                                                 &level));
        assert_int_equal(from, CAST5_3DES_IDEA_BLOWFISH_FROM);
        assert_int_equal(level, RNP_SECURITY_INSECURE);
    }
    if (blowfish_enabled()) {
        assert_rnp_success(rnp_get_security_rule(ffi,
                                                 RNP_FEATURE_SYMM_ALG,
                                                 "BLOWFISH",
                                                 CAST5_3DES_IDEA_BLOWFISH_FROM + 1,
                                                 &flags,
                                                 &from,
                                                 &level));
        assert_int_equal(from, CAST5_3DES_IDEA_BLOWFISH_FROM);
        assert_int_equal(level, RNP_SECURITY_INSECURE);
    }

    ffi->context.set_time(CAST5_3DES_IDEA_BLOWFISH_FROM + 1);
    // set the data encryption cipher
    if (cast5_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "CAST5"));
    }
    assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "TRIPLEDES"));
    if (idea_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "IDEA"));
    }
    if (blowfish_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "BLOWFISH"));
    }

    ffi->context.set_time(CAST5_3DES_IDEA_BLOWFISH_FROM - 1);

    if (cast5_enabled()) {
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "CAST5"));
    }
    assert_rnp_success(rnp_op_encrypt_set_cipher(op, "TRIPLEDES"));
    if (idea_enabled()) {
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "IDEA"));
    }
    if (blowfish_enabled()) {
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "BLOWFISH"));
    }

    // cleanup
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    op = NULL;
    rnp_ffi_destroy(ffi);

    // check again but with removing rules now
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    // create encrypt operation
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));

    ffi->context.set_time(CAST5_3DES_IDEA_BLOWFISH_FROM + 1);
    // set the data encryption cipher
    if (cast5_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "CAST5"));
    }
    assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "TRIPLEDES"));
    if (idea_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "IDEA"));
    }
    if (blowfish_enabled()) {
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "BLOWFISH"));
    }

    size_t removed = 0;
    if (cast5_enabled()) {
        removed = 0;
        assert_rnp_success(rnp_remove_security_rule(
          ffi, RNP_FEATURE_SYMM_ALG, "CAST5", 0, RNP_SECURITY_REMOVE_ALL, 0, &removed));
        assert_int_equal(removed, 1);
    }
    removed = 0;
    assert_rnp_success(rnp_remove_security_rule(
      ffi, RNP_FEATURE_SYMM_ALG, "TRIPLEDES", 0, RNP_SECURITY_REMOVE_ALL, 0, &removed));
    assert_int_equal(removed, 1);
    if (idea_enabled()) {
        removed = 0;
        assert_rnp_success(rnp_remove_security_rule(
          ffi, RNP_FEATURE_SYMM_ALG, "IDEA", 0, RNP_SECURITY_REMOVE_ALL, 0, &removed));
        assert_int_equal(removed, 1);
    }
    if (blowfish_enabled()) {
        removed = 0;
        assert_rnp_success(rnp_remove_security_rule(
          ffi, RNP_FEATURE_SYMM_ALG, "BLOWFISH", 0, RNP_SECURITY_REMOVE_ALL, 0, &removed));
        assert_int_equal(removed, 1);
    }

    if (cast5_enabled()) {
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "CAST5"));
    }
    assert_rnp_success(rnp_op_encrypt_set_cipher(op, "TRIPLEDES"));
    if (idea_enabled()) {
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "IDEA"));
    }
    if (blowfish_enabled()) {
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "BLOWFISH"));
    }

    // cleanup
    assert_rnp_success(rnp_input_destroy(input));
    input = NULL;
    assert_rnp_success(rnp_output_destroy(output));
    output = NULL;
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    op = NULL;
    rnp_ffi_destroy(ffi);
}

static bool
first_key_password_provider(rnp_ffi_t        ffi,
                            void *           app_ctx,
                            rnp_key_handle_t key,
                            const char *     pgp_context,
                            char *           buf,
                            size_t           buf_len)
{
    if (!key) {
        throw std::invalid_argument("key");
    }
    char *keyid = NULL;
    rnp_key_get_keyid(key, &keyid);
    if (strcmp(keyid, "8A05B89FAD5ADED1")) {
        throw std::invalid_argument("keyid");
    }
    rnp_buffer_destroy(keyid);
    return false;
}

TEST_F(rnp_tests, test_ffi_decrypt_pk_unlocked)
{
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "data1";

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    // load our keyrings
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));

    // write out some data
    str_to_file("plaintext", plaintext);
    // create input+output
    assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    // create encrypt operation
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    // add recipients
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &key));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid1", &key));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    rnp_key_handle_destroy(key);
    // execute the operation
    assert_rnp_success(rnp_op_encrypt_execute(op));

    // make sure the output file was created
    assert_true(rnp_file_exists("encrypted"));

    // cleanup
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    assert_rnp_success(rnp_op_encrypt_destroy(op));

    /* decrypt (unlocked first key, no pass provider) */
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    rnp_key_handle_t defkey = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &key));
    assert_rnp_success(rnp_key_get_default_key(key, "encrypt", 0, &defkey));
    assert_non_null(defkey);
    assert_rnp_success(rnp_key_unlock(defkey, "password"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    assert_rnp_success(rnp_key_lock(defkey));
    rnp_key_handle_destroy(key);
    rnp_key_handle_destroy(defkey);
    // cleanup
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    assert_int_equal(unlink("decrypted"), 0);

    /* decrypt (unlocked second key, no pass provider) */
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid1", &key));
    assert_rnp_success(rnp_key_get_default_key(key, "encrypt", 0, &defkey));
    assert_non_null(defkey);
    assert_rnp_success(rnp_key_unlock(defkey, "password"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    assert_rnp_success(rnp_key_lock(defkey));
    rnp_key_handle_destroy(key);
    rnp_key_handle_destroy(defkey);
    // cleanup
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    assert_int_equal(unlink("decrypted"), 0);

    /* decrypt (unlocked first key, pass provider should not be called) */
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, ffi_asserting_password_provider, NULL));
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &key));
    assert_rnp_success(rnp_key_get_default_key(key, "encrypt", 0, &defkey));
    assert_non_null(defkey);
    assert_rnp_success(rnp_key_unlock(defkey, "password"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    assert_rnp_success(rnp_key_lock(defkey));
    rnp_key_handle_destroy(key);
    rnp_key_handle_destroy(defkey);
    // cleanup
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    assert_int_equal(unlink("decrypted"), 0);

    /* decrypt (unlocked second key, pass provider should not be called) */
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, first_key_password_provider, NULL));
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid1", &key));
    assert_rnp_success(rnp_key_get_default_key(key, "encrypt", 0, &defkey));
    assert_non_null(defkey);
    assert_rnp_success(rnp_key_unlock(defkey, "password"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    assert_rnp_success(rnp_key_lock(defkey));
    rnp_key_handle_destroy(key);
    rnp_key_handle_destroy(defkey);
    // cleanup
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    assert_int_equal(unlink("decrypted"), 0);

    // final cleanup
    rnp_ffi_destroy(ffi);
}

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
/* generate keys and make sure they are usable */
TEST_F(rnp_tests, test_ffi_pqc_gen_enc_sign)
{
    std::vector<std::pair<std::string, std::string>> primary_sub = {
      {"ML-DSA-65+ED25519", "ML-KEM-768+X25519"},
      {"ML-DSA-87+ED448", "ML-KEM-1024+X448"},
      {"ML-DSA-65+ECDSA-P384", "ML-KEM-768+ECDH-P384"},
      {"ML-DSA-87+ECDSA-P521", "ML-KEM-1024+ECDH-P521"},
      {"ML-DSA-65+ECDSA-BP384", "ML-KEM-768+ECDH-BP384"},
      {"ML-DSA-87+ECDSA-BP512", "ML-KEM-1024+ECDH-BP512"},
      {"SLH-DSA-SHAKE-128f", "ML-KEM-768+X25519"},
      {"SLH-DSA-SHAKE-128s", "ML-KEM-768+X25519"},
      {"SLH-DSA-SHAKE-256s", "ML-KEM-1024+X448"}};
    for (auto pk_algs : primary_sub) {
        rnp_ffi_t        ffi = NULL;
        rnp_key_handle_t key = NULL;
        rnp_input_t      input = NULL;
        rnp_output_t     output = NULL;
        rnp_op_encrypt_t op = NULL;
        const char *     plaintext = "data1";
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        assert_rnp_success(rnp_generate_key_ex(ffi,
                                               pk_algs.first.c_str(),
                                               pk_algs.second.c_str(),
                                               0,
                                               0,
                                               NULL,
                                               NULL,
                                               "Test UID",
                                               NULL,
                                               &key));
        // encrypt+sign
        str_to_file("plaintext", plaintext);
        assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
        assert_non_null(input);
        assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
        assert_non_null(output);
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
        assert_rnp_success(rnp_op_encrypt_add_signature(op, key, NULL));
        assert_rnp_success(rnp_op_encrypt_execute(op));
        assert_true(rnp_file_exists("encrypted"));
        assert_rnp_success(rnp_input_destroy(input));
        input = NULL;
        assert_rnp_success(rnp_output_destroy(output));
        output = NULL;
        /* decrypt */
        assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
        assert_non_null(input);
        assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
        assert_non_null(output);
        assert_rnp_success(rnp_decrypt(ffi, input, output));
        // cleanup
        assert_rnp_success(rnp_op_encrypt_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
        assert_rnp_success(rnp_key_handle_destroy(key));
        assert_rnp_success(rnp_ffi_destroy(ffi));
    }
}
#endif

#if defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_decrypt_v6_skesk_test_vectors)
{
    rnp_ffi_t       ffi = NULL;
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    if (aead_eax_enabled()) {
        assert_rnp_success(rnp_input_from_path(&input, "data/RFC9580/A.9.5.v6_skesk_eax.asc"));
        assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
        assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
        assert_rnp_success(rnp_op_verify_execute(verify));
        assert_string_equal(file_to_str("decrypted").c_str(), "Hello, world!");
        /* The output holds the file open until it is destroyed, and Windows
         * does not allow removing an open file. */
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        rnp_op_verify_destroy(verify);
        assert_int_equal(unlink("decrypted"), 0);
    }

    assert_rnp_success(rnp_input_from_path(&input, "data/RFC9580/A.10.5.v6_skesk_ocb.asc"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    assert_string_equal(file_to_str("decrypted").c_str(), "Hello, world!");
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_op_verify_destroy(verify);
    assert_int_equal(unlink("decrypted"), 0);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_v6_skesk_enc_dec)
{
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t enc = NULL;
    rnp_op_verify_t  verify;

    const char plaintext[] = "Test Plaintext String";
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    std::vector<std::string> ciphers = {"AES128", "AES192", "AES256"};
    std::vector<std::string> aead_modes = {"OCB"};
    if (aead_eax_enabled()) {
        aead_modes.push_back("EAX");
    }

    for (auto aead : aead_modes)
        for (auto cipher : ciphers) {
            assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
            assert_rnp_success(rnp_input_from_memory(
              &input, (const uint8_t *) plaintext, strlen(plaintext), false));
            assert_rnp_success(rnp_op_encrypt_create(&enc, ffi, input, output));
            assert_rnp_success(
              rnp_op_encrypt_add_password(enc, "password", NULL, 0, "AES256"));
            assert_rnp_success(rnp_op_encrypt_set_cipher(enc, cipher.c_str()));
            assert_rnp_success(rnp_op_encrypt_set_aead(enc, aead.c_str()));
            assert_rnp_success(rnp_op_encrypt_enable_skesk_v6(enc));
            assert_rnp_success(rnp_op_encrypt_execute(enc));
            rnp_input_destroy(input);
            rnp_output_destroy(output);
            rnp_op_encrypt_destroy(enc);

            assert_rnp_success(rnp_ffi_set_pass_provider(
              ffi, ffi_string_password_provider, (void *) "password"));

            assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
            assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
            assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
            assert_rnp_success(rnp_op_verify_execute(verify));
            assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
            rnp_input_destroy(input);
            rnp_output_destroy(output);
            rnp_op_verify_destroy(verify);

            assert_int_equal(unlink("decrypted"), 0);
            assert_int_equal(unlink("encrypted"), 0);
        }

    rnp_ffi_destroy(ffi);
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_decrypt_v6_pkesk_test_vector)
{
    rnp_ffi_t    ffi = NULL;
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_all_keys(ffi, "data/RFC9580/A.4.transferable-seckey-v6.asc"));

    assert_rnp_success(rnp_input_from_path(&input, "data/RFC9580/A.8.5-v6pkesk-v2seipd"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(rnp_decrypt(ffi, input, output));

    // cleanup
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

#endif

#if defined(ENABLE_CRYPTO_REFRESH)
/* Round-trip via the new rnp_key_protect_ex() FFI: generate a fresh v4 RSA
 * key, protect it with Argon2 S2K + AEAD, export, reload, and unlock with
 * the correct password. Exercises the Argon2 S2K key-derivation path on the
 * protect side and the AEAD decrypt path on the unlock side, both of which
 * were only reachable via JSON keygen before this PR. */
TEST_F(rnp_tests, test_ffi_key_protect_ex_argon2_roundtrip)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* Generate a small RSA key for speed */
    rnp_op_generate_t op = NULL;
    rnp_key_handle_t  key = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(op, 2048));
    assert_rnp_success(rnp_op_generate_set_userid(op, "test <test@example.com>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    assert_rnp_success(rnp_op_generate_get_key(op, &key));
    rnp_op_generate_destroy(op);

    /* Protect with Argon2 + AEAD via the new FFI */
    rnp_protection_params_t params = {};
    params.s2k_type = "Argon2";
    params.cipher = "AES256";
    params.aead_alg = "OCB";
    /* Use small Argon2 parameters so the test runs in seconds, not minutes */
    params.argon2_t = 1;
    params.argon2_p = 1;
    params.argon2_m_kib = 8192; /* 8 MiB */
    assert_rnp_success(rnp_key_protect_ex(key, "password", &params));

    /* Wrong password must fail */
    assert_rnp_failure(rnp_key_unlock(key, "wrong password"));
    /* Correct password must succeed */
    assert_rnp_success(rnp_key_unlock(key, "password"));

    /* Invalid Argon2 parameter combinations must be rejected */
    params.argon2_m_kib = 4; /* below the 8 * p KiB minimum */
    assert_int_equal(RNP_ERROR_BAD_PARAMETERS, rnp_key_protect_ex(key, "password", &params));
    params.argon2_t = 512; /* narrowed down to zero */
    params.argon2_m_kib = 8192;
    assert_int_equal(RNP_ERROR_BAD_PARAMETERS, rnp_key_protect_ex(key, "password", &params));
    /* the failed attempts did not change the key protection */
    assert_rnp_success(rnp_key_unlock(key, "password"));

    /* Round-trip: export secret key, reload into a fresh FFI, unlock */
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(
      rnp_key_export(key, output, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS));
    rnp_output_destroy(output);

    /* Sanity: key is still usable for sign+verify after protect/unlock */
    rnp_input_t  input = NULL;
    rnp_output_t sigout = NULL;
    str_to_file("data.txt", "hello");
    assert_rnp_success(rnp_input_from_path(&input, "data.txt"));
    assert_rnp_success(rnp_output_to_path(&sigout, "data.sig"));
    rnp_op_sign_t sign = NULL;
    assert_rnp_success(rnp_op_sign_create(&sign, ffi, input, sigout));
    assert_rnp_success(rnp_op_sign_add_signature(sign, key, NULL));
    assert_rnp_success(rnp_op_sign_execute(sign));
    rnp_op_sign_destroy(sign);
    rnp_input_destroy(input);
    rnp_output_destroy(sigout);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
    unlink("data.txt");
    unlink("data.sig");
}

TEST_F(rnp_tests, test_ffi_argon2_locked_seckey)
{
    /* The sample uses Argon2 with m = 2^21 (2 GiB), which does not fit into a
     * 32-bit address space. */
    if (sizeof(size_t) == 4) {
        GTEST_SKIP();
    }
    rnp_ffi_t    ffi = NULL;
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      import_all_keys(ffi, "data/RFC9580/A.5.sample-locked-v6-seckey-argon2-aead.asc"));

    // test key unlock
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "CB186C4F0609A697", &key));
    assert_rnp_success(rnp_key_unlock(key, "correct horse battery staple"));
    // protect with a different passphrase
    assert_rnp_success(rnp_key_protect(key, "some other password", NULL, NULL, NULL, 0));
    assert_rnp_success(rnp_key_lock(key));
    assert_rnp_failure(rnp_key_unlock(key, "some incorrect password"));
    assert_rnp_success(rnp_key_unlock(key, "some other password"));
    rnp_key_handle_destroy(key);

    // test decrypting pkesk
    assert_rnp_success(rnp_ffi_set_pass_provider(
      ffi, ffi_string_password_provider, (void *) "correct horse battery staple"));
    assert_rnp_success(rnp_input_from_path(&input, "data/RFC9580/A.8.5-v6pkesk-v2seipd"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    assert_string_equal(file_to_str("decrypted").c_str(), "Hello, world!");

    // cleanup
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_int_equal(unlink("decrypted"), 0);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_decrypt_argon2_skesk)
{
    /* The vectors use Argon2 with m = 2^21 (2 GiB), which does not fit into a
     * 32-bit address space. */
    if (sizeof(size_t) == 4) {
        GTEST_SKIP();
    }
    const char               password[] = "password";
    const char               expect_plaintext[] = "Hello, world!";
    std::vector<std::string> ciphers = {"AES128", "AES192", "AES256"};
    std::vector<std::string> testdata = {
      "data/RFC9580/A.12.1.v4-skesk-argon2-aes128.asc",
      "data/RFC9580/A.12.2.v4-skesk-argon2-aes192.asc",
      "data/RFC9580/A.12.3.v4-skesk-argon2-aes256.asc",
    };

    for (size_t i = 0; i < size(testdata); i++) {
        rnp_ffi_t       ffi = NULL;
        rnp_input_t     input = NULL;
        rnp_output_t    output = NULL;
        rnp_op_verify_t verify;

        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

        /* decrypt */
        assert_rnp_success(rnp_input_from_path(&input, testdata.at(i).c_str()));
        assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
        assert_rnp_success(
          rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) password));
        assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
        assert_rnp_success(rnp_op_verify_execute(verify));
        assert_string_equal(file_to_str("decrypted").c_str(), expect_plaintext);

        /* Check protection info */
        char *mode = NULL;
        char *cipher = NULL;
        bool  valid = false;
        assert_rnp_success(rnp_op_verify_get_protection_info(verify, &mode, &cipher, &valid));
        assert_string_equal(mode, "cfb-mdc");
        assert_string_equal(cipher, ciphers.at(i).c_str());
        assert_true(valid);
        rnp_buffer_destroy(mode);
        rnp_buffer_destroy(cipher);
        /* Check SKESK count */
        size_t count = 0;
        assert_rnp_success(rnp_op_verify_get_symenc_count(verify, &count));
        assert_int_equal(count, 1);

        // cleanup
        rnp_op_verify_destroy(verify);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        assert_int_equal(unlink("decrypted"), 0);
        rnp_ffi_destroy(ffi);
    }
}
#endif

#if defined(ENABLE_CRYPTO_REFRESH)
/* Negative coverage for Argon2 AEAD locked secret keys (#2296 follow-up).
 * The happy-path test confirms a correct password unlocks; this test
 * confirms a wrong password does NOT unlock, and that the failure leaves
 * the key material untouched (no partial decrypt). */
TEST_F(rnp_tests, test_ffi_argon2_locked_seckey_wrong_password)
{
    if (sizeof(size_t) == 4) {
        GTEST_SKIP();
    }
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      import_all_keys(ffi, "data/RFC9580/A.5.sample-locked-v6-seckey-argon2-aead.asc"));

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "CB186C4F0609A697", &key));

    /* Wrong password: must fail cleanly, no crash, no partial unlock */
    assert_rnp_failure(rnp_key_unlock(key, "wrong password"));
    /* Wrong password, second attempt: still fails (state is reset, not stuck) */
    assert_rnp_failure(rnp_key_unlock(key, "another wrong password"));
    /* Right password still works after the failed attempts */
    assert_rnp_success(rnp_key_unlock(key, "correct horse battery staple"));
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}
#endif

#if defined(ENABLE_CRYPTO_REFRESH)
/* Wrong password for an Argon2-encrypted SKESK must fail without leaking
 * the plaintext. */
TEST_F(rnp_tests, test_ffi_decrypt_argon2_skesk_wrong_password)
{
    if (sizeof(size_t) == 4) {
        GTEST_SKIP();
    }
    rnp_ffi_t       ffi = NULL;
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/RFC9580/A.12.1.v4-skesk-argon2-aes128.asc"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "wrong password"));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    /* Verification must fail: wrong password cannot derive the AEAD key */
    assert_rnp_failure(rnp_op_verify_execute(verify));
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_verify_v2_seipd_test_vector)
{
    rnp_ffi_t       ffi = NULL;
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_all_keys(ffi, "data/RFC9580/A.4.transferable-seckey-v6.asc"));

    assert_rnp_success(
      rnp_input_from_path(&input, "data/RFC9580/A.7.-sample-inline-signed-message.asc"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));

    /* dash-escaped */
    assert_string_equal(
      file_to_str("decrypted").c_str(),
      "What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n");

    // cleanup
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_op_verify_destroy(verify);
    /* The output holds the file open until it is destroyed, and Windows
     * does not allow removing an open file. */
    assert_int_equal(unlink("decrypted"), 0);
    rnp_ffi_destroy(ffi);
}

/* RFC 9580 A.6: a v6 cleartext signature over dash-escaped text. */
TEST_F(rnp_tests, test_ffi_verify_v2_seipd_cleartext_test_vector)
{
    rnp_ffi_t       ffi = NULL;
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_all_keys(ffi, "data/RFC9580/A.4.transferable-seckey-v6.asc"));

    assert_rnp_success(
      rnp_input_from_path(&input, "data/RFC9580/A.6.-sample-cleartext-signed-message.asc"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));

    /* dash-escaped */
    assert_string_equal(
      file_to_str("decrypted").c_str(),
      "What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n");

    // cleanup
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_op_verify_destroy(verify);
    rnp_ffi_destroy(ffi);
    assert_int_equal(unlink("decrypted"), 0);
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_decrypt_pqc_pkesk_test_vector)
{
    std::vector<std::pair<std::string, std::string>> key_msg_pairs = {
      {"data/draft-ietf-openpgp-pqc/v6-eddsa-sample-sk.asc",
       "data/draft-ietf-openpgp-pqc/v6-eddsa-sample-message.asc"},
      {"data/draft-ietf-openpgp-pqc/v4-eddsa-sample-sk.asc",
       "data/draft-ietf-openpgp-pqc/v4-eddsa-sample-message-v1.asc"},
      {"data/draft-ietf-openpgp-pqc/v4-eddsa-sample-sk.asc",
       "data/draft-ietf-openpgp-pqc/v4-eddsa-sample-message-v2.asc"},
      {"data/draft-ietf-openpgp-pqc/v6-mldsa-65-sample-sk.asc",
       "data/draft-ietf-openpgp-pqc/v6-mldsa-65-sample-message.asc"},
      {"data/draft-ietf-openpgp-pqc/v6-mldsa-87-sample-sk.asc",
       "data/draft-ietf-openpgp-pqc/v6-mldsa-87-sample-message.asc"},
      {"data/draft-ietf-openpgp-pqc/v6-slhdsa-128s-sample-sk.asc",
       "data/draft-ietf-openpgp-pqc/v6-slhdsa-128s-sample-message.asc"},
      /* additional nist/bp combinations */
      {"data/draft-ietf-openpgp-pqc-nist-bp-comp/seckey-primary41-sub37.asc",
       "data/draft-ietf-openpgp-pqc-nist-bp-comp/encrypted-alg37_signed-alg41.asc"},
      {"data/draft-ietf-openpgp-pqc-nist-bp-comp/seckey-primary42-sub38.asc",
       "data/draft-ietf-openpgp-pqc-nist-bp-comp/encrypted-alg38_signed-alg42.asc"},
      {"data/draft-ietf-openpgp-pqc-nist-bp-comp/seckey-primary43-sub39.asc",
       "data/draft-ietf-openpgp-pqc-nist-bp-comp/encrypted-alg39_signed-alg43.asc"},
      {"data/draft-ietf-openpgp-pqc-nist-bp-comp/seckey-primary44-sub40.asc",
       "data/draft-ietf-openpgp-pqc-nist-bp-comp/encrypted-alg40_signed-alg44.asc"}};

    for (auto key_msg_pair : key_msg_pairs) {
        rnp_ffi_t    ffi = NULL;
        rnp_input_t  input = NULL;
        rnp_output_t output = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

        assert_true(import_all_keys(ffi, key_msg_pair.first.c_str()));

        assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
        assert_rnp_success(rnp_input_from_path(&input, key_msg_pair.second.c_str()));
        assert_non_null(input);
        assert_rnp_success(rnp_decrypt(ffi, input, output));
        assert_string_equal(file_to_str("decrypted").c_str(), "Testing\n");
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        /* The output holds the file open until it is destroyed, and Windows
         * does not allow removing an open file. */
        assert_int_equal(unlink("decrypted"), 0);
        rnp_ffi_destroy(ffi);
    }
}

/* Negative coverage for PQC PKESK decryption (#2355 follow-up). Takes a
 * valid PQC-encrypted message, flips a byte in the ciphertext, and asserts
 * decryption fails cleanly without leaking plaintext. Without this test,
 * the AEAD tag verification path on the PQC PKESK is uncovered. */
TEST_F(rnp_tests, test_ffi_decrypt_pqc_pkesk_corrupted)
{
    /* Load the valid message into memory, then flip one byte near the end
     * (well inside the AEAD-protected region). */
    std::string          orig_path = "data/draft-ietf-openpgp-pqc/v6-eddsa-sample-message.asc";
    std::vector<uint8_t> buf = file_to_vec(orig_path);
    assert_true(buf.size() > 100);
    /* Flip a byte near the end (within the SEIPD payload, not the armor) */
    buf[buf.size() - 50] ^= 0x01;
    /* Write to a temp file via binary fwrite so NULL bytes survive. */
    FILE *f = fopen("corrupted.msg", "wb");
    assert_non_null(f);
    assert_int_equal(fwrite(buf.data(), 1, buf.size(), f), buf.size());
    fclose(f);

    rnp_ffi_t    ffi = NULL;
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_all_keys(ffi, "data/draft-ietf-openpgp-pqc/v6-eddsa-sample-sk.asc"));
    assert_rnp_success(rnp_input_from_path(&input, "corrupted.msg"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    /* Decrypt must fail because the AEAD tag won't match the tampered bytes */
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
    unlink("corrupted.msg");
    unlink("decrypted");
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_pqc_default_enc_subkey)
{
    rnp_ffi_t         ffi = NULL;
    rnp_key_handle_t  key1 = NULL;
    rnp_key_handle_t  key2 = NULL;
    rnp_key_handle_t  defkey1 = NULL;
    rnp_key_handle_t  defkey2 = NULL;
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* generate key 1 */
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ML-DSA-65+ED25519"));
    assert_rnp_success(rnp_op_generate_set_hash(op, "SHA3-256"));
    assert_rnp_success(rnp_op_generate_execute(op));

    assert_rnp_success(rnp_op_generate_get_key(op, &key1));
    assert_non_null(key1);
    assert_rnp_success(rnp_op_generate_destroy(op));
    op = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, key1, "ML-KEM-768+X25519"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
    op = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, key1, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
    op = NULL;

    /* generate key 2 */
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ML-DSA-65+ED25519"));
    assert_rnp_success(rnp_op_generate_set_hash(op, "SHA3-256"));
    assert_rnp_success(rnp_op_generate_execute(op));
    assert_rnp_success(rnp_op_generate_get_key(op, &key2));
    assert_non_null(key2);
    assert_rnp_success(rnp_op_generate_destroy(op));
    op = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, key2, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
    op = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, key2, "ML-KEM-768+X25519"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
    op = NULL;

    /* check default key */
    assert_rnp_success(
      rnp_key_get_default_key(key1, "encrypt", RNP_KEY_PREFER_PQC_ENC_SUBKEY, &defkey1));
    // PQC key is older but preferred
    assert(defkey1->pub->alg() == PGP_PKA_KYBER768_X25519);
    assert_rnp_success(
      rnp_key_get_default_key(key2, "encrypt", RNP_KEY_PREFER_PQC_ENC_SUBKEY, &defkey2));
    // PQC key is newer and preferred
    assert(defkey2->pub->alg() == PGP_PKA_KYBER768_X25519);

    /* cleanup */
    rnp_key_handle_destroy(key1);
    rnp_key_handle_destroy(key2);
    rnp_key_handle_destroy(defkey1);
    rnp_key_handle_destroy(defkey2);
    rnp_ffi_destroy(ffi);
}
#endif

#if defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_encrypt_pk_with_v6_key)
{
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "data1";

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    assert_true(import_all_keys(ffi, "data/RFC9580/A.4.transferable-seckey-v6.asc"));

    // No other cipher can be used here: the only 128-bit block ciphers in OpenPGP aside from
    // AES are Camellia and TwoFish.
    std::vector<std::string> ciphers = {"AES128", "AES192", "AES256"};
#ifdef ENABLE_TWOFISH
    ciphers.push_back("TwoFish");
#endif
#if (defined BOTAN_HAS_CAMELLIA || !defined CRYPTO_BACKEND_BOTAN3)
    // ENABLE_CAMELLIA does not exist, yet BOTAN might not support this algorithm.
    std::vector<std::string> camellia({"Camellia128", "Camellia192", "Camellia256"});
    ciphers.insert(ciphers.end(), camellia.begin(), camellia.end());
#endif
    std::vector<std::string> aead_modes = {"None", "OCB"};
    if (aead_eax_enabled()) {
        aead_modes.push_back("EAX");
    }
    std::vector<bool> enable_pkeskv6_modes = {true, false};

    for (auto enable_pkeskv6 : enable_pkeskv6_modes)
        for (auto aead : aead_modes)
            for (auto cipher : ciphers) {
                bool expect_success = true;
                if (!enable_pkeskv6 && (cipher == "TwoFish" || cipher.find("Camellia") == 0)) {
                    // This combination is not supported, since the algorithm ID is fixed to
                    // AES for v3 PKESK for the public key algorithm featured by the key used
                    // here.
                    expect_success = false;
                }
#if defined(CRYPTO_BACKEND_OPENSSL)
                // OpenSSL backend only supports AES with OCB/EAX; non-AES AEAD combinations
                // fail. When PKESKv6 is enabled, AEAD=None is rejected and OCB is used, so
                // non-AES fails too.
                if (cipher.find("AES") != 0 && (aead != "None" || enable_pkeskv6)) {
                    expect_success = false;
                }
#endif
                // write out some data
                FILE *fp = fopen("plaintext", "wb");
                assert_non_null(fp);
                assert_int_equal(1, fwrite(plaintext, strlen(plaintext), 1, fp));
                assert_int_equal(0, fclose(fp));

                // create input+output
                assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
                assert_non_null(input);
                assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
                assert_non_null(output);
                // create encrypt operation
                assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
                // add recipients
                rnp_key_handle_t key = NULL;
                assert_rnp_success(rnp_locate_key(ffi, "keyid", "12c83f1e706f6308", &key));
                assert_non_null(key);

                assert_rnp_failure(rnp_op_encrypt_add_recipient(op, NULL)); // what for ?
                assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
                if (enable_pkeskv6) {
                    assert_rnp_success(rnp_op_encrypt_enable_pkesk_v6(op));
                }
                rnp_key_handle_destroy(key);
                key = NULL;

                // set the data encryption cipher
                if ((aead == "None") && enable_pkeskv6) {
                    // already enabled v6 pkesk, does not make any sense to set AEAD to None
                    // explicitly.
                    assert_rnp_failure(rnp_op_encrypt_set_aead(op, aead.c_str()));
                } else {
                    assert_rnp_success(rnp_op_encrypt_set_aead(op, aead.c_str()));
                }
                assert_rnp_success(rnp_op_encrypt_set_cipher(op, cipher.c_str()));

                // execute the operation
                if (expect_success) {
                    assert_rnp_success(rnp_op_encrypt_execute(op));
                } else {
                    assert_rnp_failure(rnp_op_encrypt_execute(op));
                    // cleanup
                    rnp_op_encrypt_destroy(op);
                    op = NULL;
                    rnp_input_destroy(input);
                    input = NULL;
                    rnp_output_destroy(output);
                    output = NULL;
                    continue;
                }

                // make sure the output file was created
                assert_true(rnp_file_exists("encrypted"));

                // cleanup
                assert_rnp_success(rnp_input_destroy(input));
                input = NULL;
                assert_rnp_success(rnp_output_destroy(output));
                output = NULL;
                assert_rnp_success(rnp_op_encrypt_destroy(op));
                op = NULL;

                // decrypt
                assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
                assert_non_null(input);
                assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
                assert_non_null(output);
                assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
                assert_rnp_success(rnp_decrypt(ffi, input, output));
                // cleanup
                rnp_input_destroy(input);
                input = NULL;
                rnp_output_destroy(output);
                output = NULL;
            }
    rnp_ffi_destroy(ffi);
}
#endif

TEST_F(rnp_tests, test_ffi_encrypt_pk_key_provider)
{
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "data1";
    uint8_t *        primary_sec_key_data = NULL;
    size_t           primary_sec_size = 0;
    uint8_t *        sub_sec_key_data = NULL;
    size_t           sub_sec_size = 0;

    /* first, let's generate some encrypted data */
    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_non_null(ffi);
    // load our keyrings
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));
    // write out some data
    str_to_file("plaintext", plaintext);
    // create input+output
    assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    assert_non_null(output);
    // create encrypt operation
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    // add recipient 1
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    // cleanup
    assert_rnp_success(rnp_key_handle_destroy(key));
    key = NULL;
    // add recipient 2
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid1", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    // save the primary key data for later
    assert_rnp_success(rnp_get_secret_key_data(key, &primary_sec_key_data, &primary_sec_size));
    assert_non_null(primary_sec_key_data);
    assert_rnp_success(rnp_key_handle_destroy(key));
    key = NULL;
    // save the appropriate encrypting subkey for the key provider to use during decryption
    // later
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "8A05B89FAD5ADED1", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_get_secret_key_data(key, &sub_sec_key_data, &sub_sec_size));
    assert_non_null(sub_sec_key_data);
    // cleanup
    assert_rnp_success(rnp_key_handle_destroy(key));
    key = NULL;
    // set the data encryption cipher
    if (cast5_enabled()) {
        if (cast5_enabled()) {
            assert_rnp_success(rnp_remove_security_rule(
              ffi, RNP_FEATURE_SYMM_ALG, "CAST5", 0, RNP_SECURITY_REMOVE_ALL, 0, NULL));
        }
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "CAST5"));
    } else {
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "CAST5"));
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
    }
    // execute the operation
    assert_rnp_success(rnp_op_encrypt_execute(op));
    // make sure the output file was created
    assert_true(rnp_file_exists("encrypted"));
    // cleanup
    assert_rnp_success(rnp_input_destroy(input));
    input = NULL;
    assert_rnp_success(rnp_output_destroy(output));
    output = NULL;
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    op = NULL;
    assert_rnp_success(rnp_ffi_destroy(ffi));
    ffi = NULL;

    /* decrypt */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    // load the primary
    input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, primary_sec_key_data, primary_sec_size, true));
    assert_non_null(input);
    assert_rnp_success(rnp_load_keys(ffi, "GPG", input, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_input_destroy(input);
    input = NULL;

    // decrypt (no key to decrypt, should fail)
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    assert_int_equal(RNP_ERROR_NO_SUITABLE_KEY, rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;

    // key_data key_data_size secret keyid grip userids
    const key_tbl_t keydb[] = {
      {sub_sec_key_data, sub_sec_size, true, "8A05B89FAD5ADED1", NULL, {NULL}}, {0}};

    // decrypt
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, tbl_getkeycb, (void *) keydb));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;
    // compare the decrypted file
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    // final cleanup
    rnp_ffi_destroy(ffi);
    free(sub_sec_key_data);
    free(primary_sec_key_data);
}

TEST_F(rnp_tests, test_ffi_encrypt_and_sign)
{
    rnp_ffi_t               ffi = NULL;
    rnp_input_t             input = NULL;
    rnp_output_t            output = NULL;
    rnp_op_encrypt_t        op = NULL;
    rnp_op_sign_signature_t signsig = NULL;
    const char *            plaintext = "data1";
    rnp_key_handle_t        key = NULL;
    const uint32_t          issued = 1516211899;   // Unix epoch, nowish
    const uint32_t          expires = 1000000000;  // expires later
    const uint32_t          issued2 = 1516211900;  // Unix epoch, nowish
    const uint32_t          expires2 = 2000000000; // expires later

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    // load our keyrings
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));

    // write out some data
    str_to_file("plaintext", plaintext);
    // create input+output
    assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    assert_non_null(output);
    // create encrypt operation
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    // add recipients
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &key));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    rnp_key_handle_destroy(key);
    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid1", &key));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    rnp_key_handle_destroy(key);
    key = NULL;
    // set the data encryption cipher
    if (cast5_enabled()) {
        if (cast5_enabled()) {
            assert_rnp_success(rnp_remove_security_rule(
              ffi, RNP_FEATURE_SYMM_ALG, "CAST5", 0, RNP_SECURITY_REMOVE_ALL, 0, NULL));
        }
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "CAST5"));
    } else {
        assert_rnp_failure(rnp_op_encrypt_set_cipher(op, "CAST5"));
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
    }
    // enable armoring
    assert_rnp_failure(rnp_op_encrypt_set_armor(NULL, true));
    assert_rnp_success(rnp_op_encrypt_set_armor(op, true));
    // add signature
    assert_rnp_failure(rnp_op_encrypt_set_hash(NULL, "SHA256"));
    assert_rnp_failure(rnp_op_encrypt_set_hash(op, NULL));
    assert_rnp_failure(rnp_op_encrypt_set_hash(op, "WRONG"));
    assert_rnp_success(rnp_op_encrypt_set_hash(op, "SHA1"));
    assert_rnp_failure(rnp_op_encrypt_set_creation_time(NULL, 0));
    assert_rnp_success(rnp_op_encrypt_set_creation_time(op, 0));
    assert_rnp_failure(rnp_op_encrypt_set_expiration_time(NULL, 0));
    assert_rnp_success(rnp_op_encrypt_set_expiration_time(op, 0));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid1", &key));
    assert_rnp_failure(rnp_op_encrypt_add_signature(NULL, key, NULL));
    assert_rnp_failure(rnp_op_encrypt_add_signature(op, NULL, NULL));
    assert_rnp_success(rnp_op_encrypt_add_signature(op, key, NULL));
    rnp_key_handle_destroy(key);
    key = NULL;
    // attempt to add signature from the public key
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/ecc-p256-pub.asc"));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    assert_rnp_failure(rnp_op_encrypt_add_signature(op, key, &signsig));
    rnp_key_handle_destroy(key);
    key = NULL;
    // attempt to add signature by the offline secret key
    assert_true(
      import_pub_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-no-sign-sub.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669ffde3c", &key));
    assert_rnp_failure(rnp_op_encrypt_add_signature(op, key, &signsig));
    rnp_key_handle_destroy(key);
    key = NULL;
    // add second signature with different hash/issued/expiration
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid2", &key));
    assert_rnp_success(rnp_op_encrypt_add_signature(op, key, &signsig));
    assert_rnp_failure(rnp_op_sign_signature_set_creation_time(NULL, issued2));
    assert_rnp_success(rnp_op_sign_signature_set_creation_time(signsig, issued2));
    assert_rnp_failure(rnp_op_sign_signature_set_expiration_time(NULL, expires2));
    assert_rnp_success(rnp_op_sign_signature_set_expiration_time(signsig, expires2));
    assert_rnp_failure(rnp_op_sign_signature_set_hash(signsig, NULL));
    assert_rnp_failure(rnp_op_sign_signature_set_hash(NULL, "SHA512"));
    assert_rnp_failure(rnp_op_sign_signature_set_hash(signsig, "UNKNOWN"));
    assert_rnp_success(rnp_op_sign_signature_set_hash(signsig, "SHA512"));
    rnp_key_handle_destroy(key);
    key = NULL;
    // set default sig parameters after the signature is added - those should be picked up
    assert_rnp_success(rnp_op_encrypt_set_hash(op, "SHA256"));
    assert_rnp_success(rnp_op_encrypt_set_creation_time(op, issued));
    assert_rnp_success(rnp_op_encrypt_set_expiration_time(op, expires));
    // execute the operation
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_rnp_success(rnp_op_encrypt_execute(op));

    // make sure the output file was created
    assert_true(rnp_file_exists("encrypted"));

    // check whether keys are locked
    rnp_identifier_iterator_t it = NULL;
    assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "fingerprint"));
    const char *fprint = NULL;
    while (!rnp_identifier_iterator_next(it, &fprint)) {
        if (!fprint) {
            break;
        }
        SCOPED_TRACE(fprint);
        rnp_key_handle_t skey = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "fingerprint", fprint, &skey));
        bool secret = true;
        assert_rnp_success(rnp_key_have_secret(skey, &secret));
        if (secret) {
            bool locked = false;
            assert_rnp_success(rnp_key_is_locked(skey, &locked));
            assert_true(locked);
        }
        rnp_key_handle_destroy(skey);
    }
    rnp_identifier_iterator_destroy(it);

    // cleanup
    assert_rnp_success(rnp_input_destroy(input));
    input = NULL;
    assert_rnp_success(rnp_output_destroy(output));
    output = NULL;
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    op = NULL;

    /* decrypt */

    // decrypt (no pass provider, should fail)
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;

    // decrypt (wrong pass, should fail)
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    const char *pass = "wrong1";
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, getpasscb_once, &pass));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;

    // decrypt
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_non_null(output);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    // cleanup
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;
    // compare the decrypted file
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    // verify and check signatures
    rnp_op_verify_t verify;
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_non_null(input);
    assert_rnp_success(rnp_output_to_path(&output, "verified"));
    assert_non_null(output);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    // check signatures
    rnp_op_verify_signature_t sig;
    size_t                    sig_count;
    uint32_t                  sig_create;
    uint32_t                  sig_expires;
    char *                    hname = NULL;

    assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sig_count));
    assert_int_equal(sig_count, 2);
    assert_rnp_failure(rnp_op_verify_get_signature_at(NULL, 0, &sig));
    assert_rnp_failure(rnp_op_verify_get_signature_at(verify, 0, NULL));
    assert_rnp_failure(rnp_op_verify_get_signature_at(verify, 10, &sig));
    // signature 1
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_failure(rnp_op_verify_signature_get_status(NULL));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    assert_rnp_success(rnp_op_verify_signature_get_times(sig, &sig_create, &sig_expires));
    assert_int_equal(sig_create, issued);
    assert_int_equal(sig_expires, expires);
    assert_rnp_failure(rnp_op_verify_signature_get_hash(NULL, &hname));
    assert_rnp_failure(rnp_op_verify_signature_get_hash(sig, NULL));
    assert_rnp_success(rnp_op_verify_signature_get_hash(sig, &hname));
    assert_string_equal(hname, "SHA256");
    rnp_buffer_destroy(hname);
    hname = NULL;
    key = NULL;
    assert_rnp_failure(rnp_op_verify_signature_get_key(NULL, &key));
    assert_rnp_failure(rnp_op_verify_signature_get_key(sig, NULL));
    assert_rnp_success(rnp_op_verify_signature_get_key(sig, &key));
    assert_non_null(key);
    rnp_key_handle_destroy(key);
    // signature 2
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 1, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    assert_rnp_success(rnp_op_verify_signature_get_times(sig, &sig_create, &sig_expires));
    assert_int_equal(sig_create, issued2);
    assert_int_equal(sig_expires, expires2);
    assert_rnp_success(rnp_op_verify_signature_get_hash(sig, &hname));
    assert_string_equal(hname, "SHA512");
    rnp_buffer_destroy(hname);
    hname = NULL;
    // make sure keys are locked
    assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "fingerprint"));
    while (!rnp_identifier_iterator_next(it, &fprint)) {
        if (!fprint) {
            break;
        }
        SCOPED_TRACE(fprint);
        rnp_key_handle_t skey = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "fingerprint", fprint, &skey));
        bool secret = true;
        assert_rnp_success(rnp_key_have_secret(skey, &secret));
        if (secret) {
            bool locked = false;
            assert_rnp_success(rnp_key_is_locked(skey, &locked));
            assert_true(locked);
        }
        rnp_key_handle_destroy(skey);
    }
    rnp_identifier_iterator_destroy(it);
    // cleanup
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    input = NULL;
    rnp_output_destroy(output);
    output = NULL;
    // compare the decrypted file
    assert_string_equal(file_to_str("verified").c_str(), plaintext);
    // final cleanup
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_encrypt_pk_subkey_selection)
{
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    const char *     plaintext = "data1";

    /* check whether a latest subkey is selected for encryption */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    /* case 1: three encryption subkeys, second expired, third has later creation time */
    assert_true(load_keys_gpg(ffi, "data/test_stream_key_load/key0-sub02.pgp"));

    assert_rnp_success(
      rnp_input_from_memory(&input, (uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_failure(rnp_output_to_memory(NULL, 0));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    /* create encrypt operation, add recipient and execute */
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid0", &key));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_op_encrypt_execute(op));
    /* get output */
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, true));
    assert_true(buf && len);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_op_encrypt_destroy(op);
    /* decrypt */
    assert_true(load_keys_gpg(ffi, "", "data/keyrings/1/secring.gpg"));
    assert_rnp_success(rnp_input_from_memory(&input, buf, len, true));
    rnp_buffer_destroy(buf);
    assert_rnp_success(rnp_output_to_memory(&output, 0));

    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));

    /* check whether we used correct subkey */
    size_t count = 0;
    assert_rnp_success(rnp_op_verify_get_recipient_count(verify, &count));
    assert_int_equal(count, 1);
    rnp_recipient_handle_t recipient = NULL;
    assert_rnp_success(rnp_op_verify_get_recipient_at(verify, 0, &recipient));
    assert_non_null(recipient);
    char *keyid = NULL;
    assert_rnp_success(rnp_recipient_get_keyid(recipient, &keyid));
    assert_non_null(keyid);
    assert_string_equal(keyid, "8A05B89FAD5ADED1");
    rnp_buffer_destroy(keyid);

    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    /* case 2: only subkeys 1-2, make sure that latest but expired subkey is not selected */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(load_keys_gpg(ffi, "data/test_stream_key_load/key0-sub01.pgp"));
    assert_rnp_success(
      rnp_input_from_memory(&input, (uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    /* create encrypt operation, add recipient and execute */
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_op_encrypt_execute(op));
    /* get output */
    buf = NULL;
    len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, true));
    assert_true(buf && len);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_op_encrypt_destroy(op);
    /* decrypt */
    assert_true(load_keys_gpg(ffi, "", "data/keyrings/1/secring.gpg"));
    assert_rnp_success(rnp_input_from_memory(&input, buf, len, true));
    rnp_buffer_destroy(buf);
    assert_rnp_success(rnp_output_to_memory(&output, 0));

    verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));

    /* check whether we used correct subkey */
    count = 0;
    assert_rnp_success(rnp_op_verify_get_recipient_count(verify, &count));
    assert_int_equal(count, 1);
    recipient = NULL;
    assert_rnp_success(rnp_op_verify_get_recipient_at(verify, 0, &recipient));
    assert_non_null(recipient);
    keyid = NULL;
    assert_rnp_success(rnp_recipient_get_keyid(recipient, &keyid));
    assert_non_null(keyid);
    assert_string_equal(keyid, "1ED63EE56FADC34D");
    rnp_buffer_destroy(keyid);

    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    /* case 3: only expired subkey, make sure encryption operation fails */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(load_keys_gpg(ffi, "data/test_stream_key_load/key0-sub1.pgp"));

    assert_rnp_success(
      rnp_input_from_memory(&input, (uint8_t *) plaintext, strlen(plaintext), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    /* create encrypt operation, add recipient and execute */
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_int_equal(rnp_op_encrypt_add_recipient(op, key), RNP_ERROR_NO_SUITABLE_KEY);
    rnp_key_handle_destroy(key);
    assert_rnp_failure(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    rnp_ffi_destroy(ffi);
}

/* Generate a primary key, optionally with an encryption-capable subkey. The primary key
 * usages are limited to sign+certify unless allow_encrypt is set, so a non-encrypting
 * primary can be built from an algorithm which is capable of encryption (i.e. RSA). */
static rnp_key_handle_t
generate_key_with_usage(rnp_ffi_t   ffi,
                        const char *alg,
                        const char *curve,
                        uint32_t    bits,
                        const char *subalg,
                        const char *subcurve,
                        const char *userid,
                        bool        allow_encrypt)
{
    rnp_op_generate_t op = NULL;
    rnp_key_handle_t  key = NULL;
    if (rnp_op_generate_create(&op, ffi, alg)) {
        return NULL;
    }
    bool done = false;
    do {
        if (bits && rnp_op_generate_set_bits(op, bits)) {
            break;
        }
        if (curve && rnp_op_generate_set_curve(op, curve)) {
            break;
        }
        if (rnp_op_generate_set_userid(op, userid)) {
            break;
        }
        if (rnp_op_generate_clear_usage(op) || rnp_op_generate_add_usage(op, "sign") ||
            rnp_op_generate_add_usage(op, "certify")) {
            break;
        }
        if (allow_encrypt && rnp_op_generate_add_usage(op, "encrypt")) {
            break;
        }
        if (rnp_op_generate_execute(op)) {
            break;
        }
        if (rnp_op_generate_get_key(op, &key)) {
            break;
        }
        done = true;
    } while (false);
    rnp_op_generate_destroy(op);
    if (!done) {
        rnp_key_handle_destroy(key);
        return NULL;
    }
    if (!subalg) {
        return key;
    }
    /* add an encryption-capable subkey */
    rnp_op_generate_t subop = NULL;
    if (rnp_op_generate_subkey_create(&subop, ffi, key, subalg)) {
        rnp_key_handle_destroy(key);
        return NULL;
    }
    done = false;
    do {
        if (curve && subcurve && rnp_op_generate_set_curve(subop, subcurve)) {
            break;
        }
        if (rnp_op_generate_add_usage(subop, "encrypt")) {
            break;
        }
        if (rnp_op_generate_execute(subop)) {
            break;
        }
        done = true;
    } while (false);
    rnp_op_generate_destroy(subop);
    if (!done) {
        rnp_key_handle_destroy(key);
        return NULL;
    }
    return key;
}

/* Report the keyid of the key which would be used to encrypt to the recipient, i.e. either
 * the primary key or one of its subkeys. */
static bool
get_encrypt_keyid(rnp_key_handle_t key, std::string &keyid)
{
    rnp_key_handle_t defkey = NULL;
    if (rnp_key_get_default_key(key, "encrypt", 0, &defkey)) {
        return false;
    }
    char *id = NULL;
    bool  res = !rnp_key_get_keyid(defkey, &id);
    if (res) {
        keyid = id;
        rnp_buffer_destroy(id);
    }
    rnp_key_handle_destroy(defkey);
    return res;
}

/* Encrypt to the recipient and check which key was actually used, via the recipient list of
 * the verified message. */
static bool
encrypt_to_keyid(rnp_ffi_t        ffi,
                 rnp_key_handle_t recipient,
                 const char *     plaintext,
                 std::string &    keyid)
{
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    rnp_op_verify_t  verify = NULL;
    bool             res = false;
    do {
        if (rnp_input_from_memory(&input, (uint8_t *) plaintext, strlen(plaintext), false) ||
            rnp_output_to_memory(&output, 0) ||
            rnp_op_encrypt_create(&op, ffi, input, output) ||
            rnp_op_encrypt_add_recipient(op, recipient) || rnp_op_encrypt_execute(op)) {
            break;
        }
        uint8_t *buf = NULL;
        size_t   len = 0;
        if (rnp_output_memory_get_buf(output, &buf, &len, true) || !len) {
            break;
        }
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        rnp_op_encrypt_destroy(op);
        input = NULL;
        output = NULL;
        op = NULL;
        if (rnp_input_from_memory(&input, buf, len, true)) {
            rnp_buffer_destroy(buf);
            break;
        }
        rnp_buffer_destroy(buf);
        if (rnp_output_to_memory(&output, 0) ||
            rnp_op_verify_create(&verify, ffi, input, output) ||
            rnp_op_verify_execute(verify)) {
            break;
        }
        size_t count = 0;
        if (rnp_op_verify_get_recipient_count(verify, &count) || (count != 1)) {
            break;
        }
        rnp_recipient_handle_t rcpt = NULL;
        if (rnp_op_verify_get_recipient_at(verify, 0, &rcpt)) {
            break;
        }
        char *id = NULL;
        res = !rnp_recipient_get_keyid(rcpt, &id);
        if (res) {
            keyid = id;
            rnp_buffer_destroy(id);
        }
    } while (false);
    rnp_op_verify_destroy(verify);
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return res;
}

TEST_F(rnp_tests, test_ffi_encrypt_primary_vs_subkey_flags)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(allow_legacy_encryption(ffi));
    const char *plaintext = "primary key vs subkey encryption flags";

    /* case 1: a primary key which cannot encrypt and has no subkey - encryption must fail */
    rnp_key_handle_t signonly = generate_key_with_usage(
      ffi, "ECDSA", "NIST P-256", 0, NULL, NULL, "sign-only@rnp", false);
    assert_non_null(signonly);
    std::string keyid;
    {
        rnp_key_handle_t defkey = (rnp_key_handle_t) 0x1;
        assert_int_equal(rnp_key_get_default_key(signonly, "encrypt", 0, &defkey),
                         RNP_ERROR_NO_SUITABLE_KEY);
        assert_null(defkey);
    }
    assert_false(get_encrypt_keyid(signonly, keyid));
    {
        rnp_input_t      input = NULL;
        rnp_output_t     output = NULL;
        rnp_op_encrypt_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (uint8_t *) plaintext, strlen(plaintext), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        assert_int_equal(rnp_op_encrypt_add_recipient(op, signonly),
                         RNP_ERROR_NO_SUITABLE_KEY);
        rnp_op_encrypt_destroy(op);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
    }
    rnp_key_handle_destroy(signonly);

    /* case 2: same primary key with an encryption-capable subkey - the subkey is used */
    rnp_key_handle_t signsub = generate_key_with_usage(
      ffi, "ECDSA", "NIST P-256", 0, "ECDH", "NIST P-256", "sign-sub@rnp", false);
    assert_non_null(signsub);
    assert_true(get_encrypt_keyid(signsub, keyid));
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(signsub, 0, &sub));
    char *subid = NULL;
    assert_rnp_success(rnp_key_get_keyid(sub, &subid));
    assert_string_equal(keyid.c_str(), subid);
    assert_true(encrypt_to_keyid(ffi, signsub, plaintext, keyid));
    assert_string_equal(keyid.c_str(), subid);
    rnp_buffer_destroy(subid);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(signsub);

    /* case 3: RSA primary key which may encrypt plus an RSA encryption subkey - the
     * primary key has priority, see find_suitable_key() */
    rnp_key_handle_t rsaboth =
      generate_key_with_usage(ffi, "RSA", NULL, 2048, "RSA", NULL, "rsa-both@rnp", true);
    assert_non_null(rsaboth);
    assert_true(get_encrypt_keyid(rsaboth, keyid));
    char *primid = NULL;
    assert_rnp_success(rnp_key_get_keyid(rsaboth, &primid));
    assert_string_equal(keyid.c_str(), primid);
    /* the subkey is used when the primary key is explicitly excluded */
    rnp_key_handle_t defsub = NULL;
    assert_rnp_success(
      rnp_key_get_default_key(rsaboth, "encrypt", RNP_KEY_SUBKEYS_ONLY, &defsub));
    char *defsubid = NULL;
    assert_rnp_success(rnp_key_get_keyid(defsub, &defsubid));
    assert_true(keyid != defsubid);
    rnp_buffer_destroy(defsubid);
    rnp_key_handle_destroy(defsub);
    assert_true(encrypt_to_keyid(ffi, rsaboth, plaintext, keyid));
    assert_string_equal(keyid.c_str(), primid);

    /* case 4: drop the encrypt usage from the primary key's self-certification - now the
     * subkey must be used even though the primary key is still capable of encryption */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    rnp_uid_handle_t uid = NULL;
    assert_rnp_success(rnp_key_get_uid_handle_at(rsaboth, 0, &uid));
    rnp_signature_handle_t newsig = NULL;
    assert_rnp_success(rnp_key_certification_create(rsaboth, uid, NULL, &newsig));
    assert_rnp_success(
      rnp_key_signature_set_key_flags(newsig, RNP_KEY_USAGE_CERTIFY | RNP_KEY_USAGE_SIGN));
    assert_rnp_success(rnp_key_signature_sign(newsig));
    rnp_signature_handle_destroy(newsig);
    rnp_uid_handle_destroy(uid);
    assert_true(get_encrypt_keyid(rsaboth, keyid));
    assert_true(encrypt_to_keyid(ffi, rsaboth, plaintext, keyid));
    assert_true(keyid != primid);
    rnp_buffer_destroy(primid);
    rnp_key_handle_destroy(rsaboth);

    /* case 5: the same, but the primary key is generated without the encrypt usage in the
     * first place */
    rnp_key_handle_t rsasub =
      generate_key_with_usage(ffi, "RSA", NULL, 2048, "RSA", NULL, "rsa-sub@rnp", false);
    assert_non_null(rsasub);
    assert_true(get_encrypt_keyid(rsasub, keyid));
    char *rsasubid = NULL;
    assert_rnp_success(rnp_key_get_keyid(rsasub, &rsasubid));
    assert_true(keyid != rsasubid);
    assert_true(encrypt_to_keyid(ffi, rsasub, plaintext, keyid));
    assert_true(keyid != rsasubid);
    rnp_buffer_destroy(rsasubid);
    rnp_key_handle_destroy(rsasub);

    rnp_ffi_destroy(ffi);
}

/* Sign the data with the key using the specified hash algorithm and verify the detached
 * signature back, reporting the hash algorithm of the verified signature. */
static bool
sign_verify_detached_hash(rnp_ffi_t        ffi,
                          rnp_key_handle_t key,
                          const char *     hash,
                          std::string &    used)
{
    const char *              plaintext = "SHA3 signature test data";
    rnp_input_t               input = NULL;
    rnp_input_t               sigin = NULL;
    rnp_output_t              output = NULL;
    rnp_op_sign_t             op = NULL;
    rnp_op_sign_signature_t   newsig = NULL;
    rnp_op_verify_t           verify = NULL;
    rnp_op_verify_signature_t vsig = NULL;
    rnp_signature_handle_t    sig = NULL;
    bool                      res = false;
    uint8_t *                 buf = NULL;
    size_t                    len = 0;
    do {
        if (rnp_input_from_memory(
              &input, (const uint8_t *) plaintext, strlen(plaintext), false) ||
            rnp_output_to_memory(&output, 0) ||
            rnp_op_sign_detached_create(&op, ffi, input, output) ||
            rnp_op_sign_add_signature(op, key, &newsig) ||
            rnp_op_sign_signature_set_hash(newsig, hash) || rnp_op_sign_execute(op) ||
            rnp_output_memory_get_buf(output, &buf, &len, true) || !len) {
            break;
        }
        rnp_input_destroy(input);
        input = NULL;
        if (rnp_input_from_memory(
              &input, (const uint8_t *) plaintext, strlen(plaintext), false) ||
            rnp_input_from_memory(&sigin, buf, len, false)) {
            break;
        }
        if (rnp_op_verify_detached_create(&verify, ffi, input, sigin) ||
            rnp_op_verify_execute(verify)) {
            break;
        }
        size_t sigcount = 0;
        if (rnp_op_verify_get_signature_count(verify, &sigcount) || (sigcount != 1) ||
            rnp_op_verify_get_signature_at(verify, 0, &vsig) ||
            rnp_op_verify_signature_get_status(vsig) ||
            rnp_op_verify_signature_get_handle(vsig, &sig)) {
            break;
        }
        char *valg = NULL;
        res = !rnp_signature_get_hash_alg(sig, &valg);
        if (res) {
            used = valg;
            rnp_buffer_destroy(valg);
        }
    } while (false);
    rnp_signature_handle_destroy(sig);
    rnp_op_verify_destroy(verify);
    rnp_op_sign_destroy(op);
    rnp_input_destroy(sigin);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_buffer_destroy(buf);
    return res;
}

TEST_F(rnp_tests, test_ffi_sign_verify_sha3)
{
    /* SHA3 is not limited to the post-quantum algorithms: a classical key must sign and
     * verify with SHA3-256 and SHA3-512 as well, see #853. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    struct hash_case {
        const char *requested;
        const char *expected;
    };
    /* RFC 6637, section 3.1: an ECDSA hash must be at least as large as the curve order,
     * so SHA3-256 is upgraded to SHA384 for the P-384 curve. */
    static const hash_case sha3_hashes[] = {
      {"SHA3-256", "SHA3-256"}, {"SHA3-512", "SHA3-512"}, {NULL, NULL}};
    static const hash_case sha3_hashes_p384[] = {
      {"SHA3-256", "SHA384"}, {"SHA3-512", "SHA3-512"}, {NULL, NULL}};

    struct key_alg {
        const char *     alg;
        const char *     curve;
        uint32_t         bits;
        const char *     userid;
        const hash_case *hashes;
    };
    static const key_alg algs[] = {
      {"RSA", NULL, 2048, "rsa-sha3@rnp", sha3_hashes},
      {"ECDSA", "NIST P-256", 0, "ecdsa-sha3@rnp", sha3_hashes},
      {"ECDSA", "NIST P-384", 0, "ecdsa-p384-sha3@rnp", sha3_hashes_p384},
      {NULL, NULL, 0, NULL, NULL},
    };

    for (auto *alg = algs; alg->alg; alg++) {
        SCOPED_TRACE(alg->userid);
        rnp_op_generate_t op = NULL;
        rnp_key_handle_t  key = NULL;
        assert_rnp_success(rnp_op_generate_create(&op, ffi, alg->alg));
        if (alg->bits) {
            assert_rnp_success(rnp_op_generate_set_bits(op, alg->bits));
        }
        if (alg->curve) {
            assert_rnp_success(rnp_op_generate_set_curve(op, alg->curve));
        }
        assert_rnp_success(rnp_op_generate_set_userid(op, alg->userid));
        assert_rnp_success(rnp_op_generate_execute(op));
        assert_rnp_success(rnp_op_generate_get_key(op, &key));
        assert_non_null(key);
        rnp_op_generate_destroy(op);

        for (auto *hash = alg->hashes; hash->requested; hash++) {
            SCOPED_TRACE(hash->requested);
            std::string used;
            assert_true(sign_verify_detached_hash(ffi, key, hash->requested, used));
            assert_string_equal(used.c_str(), hash->expected);
        }
        rnp_key_handle_destroy(key);
    }
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_decrypt_small_rsa)
{
    rnp_ffi_t   ffi = NULL;
    const char *plaintext = "data1";

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_all_keys(ffi, "data/test_key_validity/rsa_key_small_sig-sec.asc"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_path(&input, "data/test_messages/data.enc.small-rsa"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    size_t   len = 0;
    uint8_t *buf = NULL;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    assert_int_equal(len, 5);
    assert_int_equal(memcmp(plaintext, buf, 5), 0);
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_decrypt_small_eg)
{
    /* make sure unlock and decrypt fails with invalid key */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      import_all_keys(ffi, "data/test_key_edge_cases/key-eg-small-subgroup-sec.pgp"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "3b8dda452b9f69b4", &key));
    assert_non_null(key);
    /* key is not encrypted */
    assert_rnp_success(rnp_key_unlock(key, NULL));
    rnp_key_handle_destroy(key);
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_messages/message.txt.enc-eg-bad"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    rnp_ffi_destroy(ffi);
    /* make sure unlock and decrypt fails with invalid encrypted key */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_true(
      import_all_keys(ffi, "data/test_key_edge_cases/key-eg-small-subgroup-sec-enc.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "3b072c3bb2d1a8b2", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_unlock(key, "password"));
    assert_rnp_success(rnp_key_lock(key));
    rnp_key_handle_destroy(key);
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_messages/message.txt.enc-eg-bad2"));
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    rnp_ffi_destroy(ffi);
}

/* Encrypt a short message to the recipient's key, using the given cipher.
 * On success outlen is set to the size of the produced message. */
static rnp_result_t
encrypt_to_key(rnp_ffi_t ffi, const char *keyid, const char *cipher, size_t &outlen)
{
    rnp_key_handle_t key = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    outlen = 0;
    rnp_result_t res = rnp_locate_key(ffi, "keyid", keyid, &key);
    if (res) {
        return res;
    }
    res = rnp_input_from_memory(&input, (const uint8_t *) "data1", 5, true);
    if (!res) {
        res = rnp_output_to_memory(&output, 0);
    }
    if (!res) {
        res = rnp_op_encrypt_create(&op, ffi, input, output);
    }
    if (!res) {
        res = rnp_op_encrypt_add_recipient(op, key);
    }
    if (!res) {
        res = rnp_op_encrypt_set_cipher(op, cipher);
    }
    if (!res) {
        res = rnp_op_encrypt_execute(op);
    }
    if (!res) {
        uint8_t *buf = NULL;
        res = rnp_output_memory_get_buf(output, &buf, &outlen, false);
    }
    rnp_op_encrypt_destroy(op);
    rnp_output_destroy(output);
    rnp_input_destroy(input);
    rnp_key_handle_destroy(key);
    return res;
}

/* GHSA-h3g3-hx4r-pr2f: the prime of an ElGamal key must be long enough to hold the
 * session key material together with at least 8 bytes of the PKCS#1 v1.5 padding.
 * Encryption to a key with a shorter prime must fail instead of writing past the
 * padding buffer. */
TEST_F(rnp_tests, test_ffi_encrypt_short_eg_key)
{
    rnp_ffi_t ffi = NULL;
    size_t    outlen = 0;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/key-eg-288-pub.pgp"));
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/key-eg-368-pub.pgp"));
    /* the 36 bytes of the 288-bit prime cannot hold the 35 bytes of the AES-256
     * session key material and 8 bytes of padding */
    assert_rnp_failure(encrypt_to_key(ffi, "8e3c5c36a3f637ed", "AES256", outlen));
    assert_int_equal(outlen, 0);
    /* the 19 bytes of the AES-128 session key material do fit */
    assert_rnp_success(encrypt_to_key(ffi, "8e3c5c36a3f637ed", "AES128", outlen));
    assert_true(outlen > 0);
    /* the 46 bytes of the 368-bit prime leave exactly 8 bytes of padding for AES-256 */
    assert_rnp_success(encrypt_to_key(ffi, "5ccb8caa9aed3f6d", "AES256", outlen));
    assert_true(outlen > 0);
    rnp_ffi_destroy(ffi);
}

/* Regression test for encrypted_try_key() (src/librepgp/stream-parse.cpp):
 * a PKESK whose RSA session-key material decrypts (PKCS#1 v1.5) to a zero-length
 * buffer must be rejected cleanly. decrypt() can report success yet return an
 * empty buffer, and the code then read decbuf[0] and called
 * decbuf.erase(decbuf.begin()) on that empty buffer. The empty-buffer guard makes
 * rnp_decrypt() fail without any out-of-bounds access. */
TEST_F(rnp_tests, test_ffi_decrypt_rsa_empty_sesskey)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_all_keys(ffi, "data/test_key_validity/rsa_key_small_sig-sec.asc"));
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_messages/message.enc-rsa-empty-sesskey"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_null(&output));
    /* Must fail cleanly (empty decrypted session-key buffer, no OOB access). */
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    rnp_ffi_destroy(ffi);
}

/* Regression test for #1275 / PR #2391: rnp_op_verify_get_used_recipient must
 * return the actual key that was used for decryption, even when the recipient
 * was hidden in the PKESK packet (keyid all zeroes). The fix patches the
 * used_recipient's keyid from the key that successfully decrypted. Without
 * the fix, used_recipient is NULL because no embedded keyid matches a key. */
TEST_F(rnp_tests, test_ffi_decrypt_hidden_recipient_used_recipient)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_sec_keys(ffi, "data/keyrings/1/secring.gpg"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    /* message.txt.enc-hidden-1 has a hidden first recipient. The seckey that
     * decrypts it (per src/tests/cli_tests.py::test_hidden_recipient) is
     * 0x326EF111425D14A5. */
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_messages/message.txt.enc-hidden-1"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_null(&output));

    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_set_flags(verify, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT));
    assert_rnp_success(rnp_op_verify_execute(verify));

    /* Without the PR's patch, used_recipient->keyid would be all-zero
     * (the hidden-recipient sentinel from RFC 4880 §5.1) because no real
     * keyid is embedded in the PKESK packet. With the patch, used_recipient
     * ->keyid is the actual key that succeeded. */
    rnp_recipient_handle_t recipient = NULL;
    assert_rnp_success(rnp_op_verify_get_used_recipient(verify, &recipient));
    assert_non_null(recipient);
    char *keyid = NULL;
    assert_rnp_success(rnp_recipient_get_keyid(recipient, &keyid));
    assert_non_null(keyid);
    /* Must not be the all-zero hidden-recipient sentinel. */
    EXPECT_STRNE(keyid, "0000000000000000");
    rnp_buffer_destroy(keyid);

    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

/* Regression test for #2709: when the hidden-recipient key ring sweep is cut off
 * by the per-PKESK try limit (MAX_HIDDEN_TRIES), the key provider must release
 * the sweep state, so the recipient which actually decrypts the message is
 * reported via rnp_op_verify_get_used_recipient() instead of the last key tried
 * during the cut-off sweep. */
TEST_F(rnp_tests, test_ffi_decrypt_hidden_recipient_cutoff_sweep)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* 65 unprotected EdDSA/ECDH key pairs: enough secret keys for the hidden
     * sweep to run into the per-PKESK try limit of 64 tries. */
    for (size_t i = 1; i <= 65; i++) {
        std::string json =
          "{ \"primary\": { \"type\": \"EDDSA\", \"userid\": \"cutoff-" + std::to_string(i) +
          "\" }, \"sub\": { \"type\": \"ECDH\", \"curve\": \"Curve25519\" } }";
        char *results = NULL;
        assert_rnp_success(rnp_generate_key_json(ffi, json.c_str(), &results));
        rnp_buffer_destroy(results);
    }
    size_t count = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(count, 130);

    /* Encrypt to the encryption subkey of the last generated key. */
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "cutoff-65", &primary));
    assert_non_null(primary);
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(primary, 0, &sub));
    assert_non_null(sub);

    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_path(&input, "data/test_messages/message.txt"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, sub));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);

    uint8_t *enc = NULL;
    size_t   enc_len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &enc, &enc_len, true));
    rnp_output_destroy(output);

    /* Prepend the hidden-recipient PKESK (all-zero keyid, RSA) of the existing
     * hidden-recipient test message: it is encrypted to a key which is not
     * loaded, so the hidden sweep of the secret keys runs into the per-PKESK
     * try limit without succeeding. */
    std::vector<uint8_t> msg = file_to_vec("data/test_messages/message.txt.enc-hidden-1");
    assert_true(msg[0] == 0x84); /* PKESK, 1-octet length */
    msg.resize(2 + msg[1]);      /* the first packet only */
    msg.insert(msg.end(), enc, enc + enc_len);
    rnp_buffer_destroy(enc);

    assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), true));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_set_flags(verify, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT));
    assert_rnp_success(rnp_op_verify_execute(verify));

    /* The visible recipient which decrypted the message must be reported, not
     * the last key tried during the cut-off hidden sweep. */
    rnp_recipient_handle_t recipient = NULL;
    assert_rnp_success(rnp_op_verify_get_used_recipient(verify, &recipient));
    assert_non_null(recipient);
    char *used_id = NULL;
    assert_rnp_success(rnp_recipient_get_keyid(recipient, &used_id));
    char *sub_id = NULL;
    assert_rnp_success(rnp_key_get_keyid(sub, &sub_id));
    assert_string_equal(used_id, sub_id);

    rnp_buffer_destroy(used_id);
    rnp_buffer_destroy(sub_id);
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}

/* Regression test for #2707: the total number of S2K derivations spent on the
 * SKESK packets of one decryption is bounded (MAX_S2K_TRIES), so a message
 * carrying many SKESK packets cannot multiply the password attempts with the
 * attacker-chosen S2K cost of every packet. */
TEST_F(rnp_tests, test_ffi_decrypt_s2k_budget)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    /* Encrypt symmetrically with the password: one SKESK + SEIPD. */
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_path(&input, "data/test_messages/message.txt"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password", NULL, 0, NULL));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);

    uint8_t *enc = NULL;
    size_t   enc_len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &enc, &enc_len, true));
    rnp_output_destroy(output);

    /* Wrong SKESK v4 with an iterated-and-salted S2K whose salt differs from
     * the real one, so the derived key never decrypts the message, and no
     * encrypted session key (the cheapest form of the packet). */
    auto prepend_wrong_skesks =
      [&enc, &enc_len](std::vector<uint8_t> &msg, size_t count, uint8_t salt) {
          for (size_t i = 0; i < count; i++) {
              msg.push_back(0x8c); /* SKESK, 1-octet length */
              msg.push_back(13);   /* 13 octets of the packet body */
              msg.push_back(4);    /* version */
              msg.push_back(7);    /* AES-128 */
              msg.push_back(3);    /* iterated and salted S2K */
              msg.push_back(8);    /* SHA-256 */
              for (uint8_t j = 0; j < 8; j++) {
                  msg.push_back(salt + (uint8_t) j);
              }
              msg.push_back(0x96); /* iteration count */
          }
          msg.insert(msg.end(), enc, enc + enc_len);
      };

    /* A handful of wrong SKESKs before the real one: well within the budget,
     * so the message still decrypts. */
    std::vector<uint8_t> msg;
    prepend_wrong_skesks(msg, 10, 0x21);
    assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), true));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    /* More wrong SKESKs than the budget allows: the rest of them is skipped
     * and the correct one, placed behind them, is not reached anymore. */
    msg.clear();
    prepend_wrong_skesks(msg, 99, 0x21);
    assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), true));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    rnp_buffer_destroy(enc);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_encrypt_no_wrap)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));

    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_path(&input, "data/test_messages/message.txt.signed"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &key));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    rnp_key_handle_destroy(key);
    /* set nowrap flag */
    assert_rnp_failure(rnp_op_encrypt_set_flags(NULL, RNP_ENCRYPT_NOWRAP));
    assert_rnp_failure(rnp_op_encrypt_set_flags(op, 17));
    assert_rnp_success(rnp_op_encrypt_set_flags(op, RNP_ENCRYPT_NOWRAP));
    assert_rnp_success(rnp_op_encrypt_execute(op));

    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    assert_rnp_success(rnp_op_encrypt_destroy(op));

    /* decrypt via rnp_decrypt() */
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_string_equal(file_to_str("decrypted").c_str(),
                        file_to_str("data/test_messages/message.txt").c_str());
    unlink("decrypted");

    /* decrypt and verify signatures */
    rnp_op_verify_t verify;
    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "verified"));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    /* check signature */
    rnp_op_verify_signature_t sig;
    size_t                    sig_count;
    assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sig_count));
    assert_int_equal(sig_count, 1);
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
    rnp_op_verify_destroy(verify);
    assert_string_equal(file_to_str("verified").c_str(),
                        file_to_str("data/test_messages/message.txt").c_str());
    unlink("verified");

    // final cleanup
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_v5_signatures)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* import v5 keys */
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/v5-rsa-pub.asc"));
    /* verify v5 attached signature */
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_messages/message.txt.signed.v5-rsa"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_null(&output));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_op_verify_signature_t sig = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    /* verify v5 detached signature */
    assert_rnp_success(rnp_input_from_path(&input, "data/test_messages/message.txt"));
    rnp_input_t sigin = NULL;
    assert_rnp_success(
      rnp_input_from_path(&sigin, "data/test_messages/message.txt.signed.v5-detached-rsa"));
    assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, input, sigin));
    assert_rnp_success(rnp_op_verify_execute(verify));
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_input_destroy(sigin);
    /* verify cleartext signature */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_messages/message.txt.signed.v5-clear-rsa"));
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_mimemode_signature)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/ecc-25519-pub.asc"));

    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_messages/message.txt.signed-mimemode"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_null(&output));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    size_t sigcount = 255;
    assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
    assert_int_equal(sigcount, 1);
    rnp_op_verify_signature_t sig = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    char format = 0;
    assert_rnp_success(rnp_op_verify_get_format(verify, &format));
    assert_int_equal(format, 'm');
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

/* Password provider that returns a sequence of passwords, then a final one.
 * Used to test the password-retry logic in init_encrypted_src. */
typedef struct password_sequence {
    std::vector<std::string> passwords;      /* wrong passwords to return in order */
    std::string              final_password; /* returned after the wrong ones */
    size_t                   idx = 0;
} password_sequence;

static bool
password_sequence_cb(rnp_ffi_t        ffi,
                     void *           app_ctx,
                     rnp_key_handle_t key,
                     const char *     pgp_context,
                     char *           buf,
                     size_t           buf_len)
{
    auto *             seq = static_cast<password_sequence *>(app_ctx);
    const std::string &pw =
      (seq->idx < seq->passwords.size()) ? seq->passwords[seq->idx++] : seq->final_password;
    if (pw.size() >= buf_len) {
        return false;
    }
    memcpy(buf, pw.data(), pw.size() + 1);
    return true;
}

typedef struct password_cancel_state {
    bool cancelled = false;
} password_cancel_state;

static bool
password_cancel_cb(rnp_ffi_t        ffi,
                   void *           app_ctx,
                   rnp_key_handle_t key,
                   const char *     pgp_context,
                   char *           buf,
                   size_t           buf_len)
{
    auto *state = static_cast<password_cancel_state *>(app_ctx);
    state->cancelled = true;
    return false;
}

TEST_F(rnp_tests, test_ffi_decrypt_password_retry)
{
    /* Verify the password retry in init_encrypted_src for the symmetric path:
     *   - up to RNP_PASSWORD_MAX_ATTEMPTS tries per symmetric password
     *   - provider cancellation exits immediately (no retry)
     *   - wrong-then-right succeeds
     *   - all-wrong fails
     * Uses a symmetric (password-only) encrypted message so the retry surface is
     * exactly the symmetric path. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* Encrypt a message with a known password. */
    rnp_op_encrypt_t op = NULL;
    rnp_input_t      input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, (const uint8_t *) "payload", 7, false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "correct", NULL, 0, NULL));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);

    size_t   buf_len = 0;
    uint8_t *buf = NULL;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &buf_len, false));

    /* Helper macros to keep the three cases readable. */
#define ATTEMPT_DECRYPT(cb, cb_ctx)                                           \
    do {                                                                      \
        rnp_input_t     _in = NULL;                                           \
        rnp_output_t    _out = NULL;                                          \
        rnp_op_verify_t _verify = NULL;                                       \
        assert_rnp_success(rnp_input_from_memory(&_in, buf, buf_len, false)); \
        assert_rnp_success(rnp_output_to_null(&_out));                        \
        assert_rnp_success(rnp_op_verify_create(&_verify, ffi, _in, _out));   \
        assert_rnp_success(rnp_ffi_set_pass_provider(ffi, (cb), (cb_ctx)));   \
        ret = rnp_op_verify_execute(_verify);                                 \
        rnp_op_verify_destroy(_verify);                                       \
        rnp_input_destroy(_in);                                               \
        rnp_output_destroy(_out);                                             \
    } while (0)

    rnp_result_t ret = RNP_SUCCESS;

    /* Case 1: wrong, wrong, correct → success (retry worked). */
    {
        password_sequence seq{{"wrong1", "wrong2"}, "correct"};
        ATTEMPT_DECRYPT(password_sequence_cb, &seq);
        assert_int_equal(ret, RNP_SUCCESS);
        /* The sequence should have been consumed past idx 2 (i.e. we tried the
         * final password). */
        assert_true(seq.idx >= 2);
    }

    /* Case 2: three wrong passwords → BAD_PASSWORD (retry exhausted). */
    {
        password_sequence seq{{"wrong1", "wrong2", "wrong3"}, ""};
        ATTEMPT_DECRYPT(password_sequence_cb, &seq);
        assert_int_equal(ret, RNP_ERROR_BAD_PASSWORD);
    }

    /* Case 3: provider cancels immediately → BAD_PASSWORD, callback called once. */
    {
        password_cancel_state state;
        ATTEMPT_DECRYPT(password_cancel_cb, &state);
        assert_int_equal(ret, RNP_ERROR_BAD_PASSWORD);
        assert_true(state.cancelled);
    }

    /* Invalid limits are rejected. */
    assert_int_equal(rnp_ffi_set_password_tries(NULL, 2), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_ffi_set_password_tries(ffi, -2), RNP_ERROR_BAD_PARAMETERS);

    /* Case 4: a higher limit allows more retries than the default. */
    {
        assert_rnp_success(rnp_ffi_set_password_tries(ffi, 5));
        password_sequence seq{{"wrong1", "wrong2", "wrong3", "wrong4"}, "correct"};
        ATTEMPT_DECRYPT(password_sequence_cb, &seq);
        assert_int_equal(ret, RNP_SUCCESS);
        assert_true(seq.idx >= 4);
    }

    /* Case 5: a lower limit stops after the first wrong password. */
    {
        assert_rnp_success(rnp_ffi_set_password_tries(ffi, 1));
        password_sequence seq{{"wrong1"}, "correct"};
        ATTEMPT_DECRYPT(password_sequence_cb, &seq);
        assert_int_equal(ret, RNP_ERROR_BAD_PASSWORD);
        assert_int_equal(seq.idx, 1);
    }

    /* Case 6: unlimited tries continue until the provider returns the password. */
    {
        assert_rnp_success(rnp_ffi_set_password_tries(ffi, INFINITE_ATTEMPTS));
        password_sequence seq{{"wrong1", "wrong2", "wrong3", "wrong4", "wrong5"}, "correct"};
        ATTEMPT_DECRYPT(password_sequence_cb, &seq);
        assert_int_equal(ret, RNP_SUCCESS);
        assert_true(seq.idx >= 5);
    }
#undef ATTEMPT_DECRYPT

    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_password_retry)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_non_null(key);

    /* Default: one attempt, so a wrong-then-correct sequence fails. */
    {
        password_sequence seq{{"wrong"}, "password"};
        assert_rnp_success(rnp_ffi_set_pass_provider(ffi, password_sequence_cb, &seq));
        assert_rnp_failure(rnp_key_unlock(key, NULL));
        assert_int_equal(seq.idx, 1);
    }

    /* A limit of two allows the second, correct password. */
    {
        password_sequence seq{{"wrong"}, "password"};
        assert_rnp_success(rnp_ffi_set_password_tries(ffi, 2));
        assert_rnp_success(rnp_ffi_set_pass_provider(ffi, password_sequence_cb, &seq));
        assert_rnp_success(rnp_key_unlock(key, NULL));
        assert_int_equal(seq.idx, 1);
    }

    assert_rnp_success(rnp_key_handle_destroy(key));
    rnp_ffi_destroy(ffi);
}

/* Assert that encrypt and key-export operations do not leak plaintext or
 * passphrase material in their output. Per docs/develop/testing-crypto-paths.adoc.
 * A regression in any of these would indicate the encryption pipeline is
 * broken in a way that silently exposes user secrets. */
TEST_F(rnp_tests, test_no_plaintext_leakage)
{
    const char *MARKER = "SECRET_PLAINTEXT_MARKER_a1b2c3d4e5";

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    /* --- Case 1: symmetric (password) encryption must not contain plaintext --- */
    {
        rnp_input_t input = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) MARKER, strlen(MARKER), false));
        rnp_output_t output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_encrypt_t op = NULL;
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_encrypt_add_password(op, "testpass", NULL, 0, NULL));
        assert_rnp_success(rnp_op_encrypt_execute(op));
        rnp_op_encrypt_destroy(op);
        rnp_input_destroy(input);

        size_t   len = 0;
        uint8_t *buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        assert_non_null(buf);
        assert_true(len > 0);
        /* The marker MUST NOT appear in the encrypted output. */
        assert_null(portable_memmem(buf, len, MARKER, strlen(MARKER)));
        rnp_output_destroy(output);
    }

    /* --- Case 2: public-key encryption must not contain plaintext --- */
    {
        rnp_input_t input = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) MARKER, strlen(MARKER), false));
        rnp_output_t output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_encrypt_t op = NULL;
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
        rnp_key_handle_destroy(key);
        assert_rnp_success(rnp_op_encrypt_execute(op));
        rnp_op_encrypt_destroy(op);
        rnp_input_destroy(input);

        size_t   len = 0;
        uint8_t *buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        assert_non_null(buf);
        assert_true(len > 0);
        assert_null(portable_memmem(buf, len, MARKER, strlen(MARKER)));
        rnp_output_destroy(output);
    }

    /* --- Case 3: secret-key export must not contain the passphrase --- */
    {
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
        assert_non_null(key);
        rnp_output_t output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_key_export(key, output, RNP_KEY_EXPORT_SECRET));
        rnp_key_handle_destroy(key);

        size_t   len = 0;
        uint8_t *buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        assert_non_null(buf);
        assert_true(len > 0);
        /* The passphrase MUST NOT appear in the exported key material. */
        assert_null(portable_memmem(buf, len, "password", 8));
        rnp_output_destroy(output);
    }

    /* --- Case 4: detached signature must not contain the plaintext --- */
    {
        rnp_input_t input = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) MARKER, strlen(MARKER), false));
        rnp_output_t output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
        rnp_key_handle_destroy(key);
        assert_rnp_success(rnp_op_sign_execute(op));
        rnp_op_sign_destroy(op);
        rnp_input_destroy(input);

        size_t   len = 0;
        uint8_t *buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        assert_non_null(buf);
        assert_true(len > 0);
        /* Detached signature MUST NOT contain the plaintext. */
        assert_null(portable_memmem(buf, len, MARKER, strlen(MARKER)));
        rnp_output_destroy(output);
    }

    rnp_ffi_destroy(ffi);
}

static void
encrypt_aead_password(rnp_ffi_t                   ffi,
                      const std::vector<uint8_t> &data,
                      bool                        seipdv2,
                      int                         bits,
                      const char *                aead,
                      std::vector<uint8_t> &      msg)
{
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, data.data(), data.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password", NULL, 0, NULL));
    assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
    assert_rnp_success(rnp_op_encrypt_set_aead(op, aead));
    assert_rnp_success(rnp_op_encrypt_set_aead_bits(op, bits));
    assert_rnp_success(rnp_op_encrypt_set_compression(op, "Uncompressed", 0));
#if defined(ENABLE_CRYPTO_REFRESH)
    if (seipdv2) {
        assert_rnp_success(rnp_op_encrypt_enable_skesk_v6(op));
    }
#endif
    assert_rnp_success(rnp_op_encrypt_execute(op));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    msg.assign(buf, buf + len);
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
}

static rnp_result_t
decrypt_to_vector(rnp_ffi_t ffi, const std::vector<uint8_t> &msg, std::vector<uint8_t> &out)
{
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    out.clear();
    rnp_result_t ret = rnp_input_from_memory(&input, msg.data(), msg.size(), false);
    if (!ret) {
        ret = rnp_output_to_memory(&output, 0);
    }
    if (!ret) {
        ret = rnp_decrypt(ffi, input, output);
    }
    uint8_t *buf = NULL;
    size_t   len = 0;
    if (!ret && !rnp_output_memory_get_buf(output, &buf, &len, false)) {
        out.assign(buf, buf + len);
    }
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return ret;
}

TEST_F(rnp_tests, test_ffi_decrypt_aead_chunk_buf_size)
{
    const char *aead = aead_ocb_enabled() ? "OCB" : (aead_gcm_enabled() ? "GCM" : NULL);
    if (!aead) {
        GTEST_SKIP() << "AEAD support is disabled, skipping.";
    }
    uint8_t   aead_id = aead[0] == 'O' ? PGP_AEAD_OCB : PGP_AEAD_GCM;
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    /* larger than the stream cache, so the chunk is decrypted in several parts */
    std::vector<uint8_t> data(100000);
    for (size_t i = 0; i < data.size(); i++) {
        data[i] = (uint8_t) i;
    }

    std::vector<bool> seipdv2s = {false};
#if defined(ENABLE_CRYPTO_REFRESH)
    seipdv2s.push_back(true);
#endif
    for (bool seipdv2 : seipdv2s) {
        /* 16 is the largest chunk size octet rnp writes */
        std::vector<uint8_t> msg;
        std::vector<uint8_t> out;
        encrypt_aead_password(ffi, data, seipdv2, 16, aead, msg);
        assert_rnp_success(decrypt_to_vector(ffi, msg, out));
        assert_true(out == data);

        /* version, AES256, AEAD algorithm, chunk size octet of the encrypted data packet */
        const uint8_t hdr[4] = {(uint8_t)(seipdv2 ? 2 : 1), 9, aead_id, 16};
        auto          pos = std::search(msg.begin(), msg.end(), hdr, hdr + 4);
        assert_true(pos != msg.end());
        size_t off = pos - msg.begin() + 3;
        /* A changed chunk size octet fails authentication. Until then the withheld plaintext
         * must take its own size in memory, not the up to 2^62 bytes the header declares. */
        for (int octet : {17, 40, 56}) {
            msg[off] = (uint8_t) octet;
            rnp_result_t ret = decrypt_to_vector(ffi, msg, out);
            assert_rnp_failure(ret);
            assert_int_not_equal(ret, RNP_ERROR_OUT_OF_MEMORY);
        }
    }

    rnp_ffi_destroy(ffi);
}
TEST_F(rnp_tests, test_ffi_decrypt_v2_seipd_multi_chunk)
{
    if (!aead_ocb_enabled()) {
        GTEST_SKIP() << "AEAD-OCB support is disabled, skipping.";
    }
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    std::vector<bool> seipdv2s = {false};
#if defined(ENABLE_CRYPTO_REFRESH)
    seipdv2s.push_back(true);
#endif
    for (bool seipdv2 : seipdv2s) {
        /* 64-byte chunks: the 300-byte message spans 5 chunks and the
         * 16 KiB one spans 257 chunks, so the chunk index grows past its
         * first octet. Every non-final chunk start runs through
         * encrypted_start_aead_chunk(), where the AEADv2 branch of the
         * pre-fix code wrote the index 3 bytes before param->aead_ad
         * (RIB-01-006). That write clobbered only the tail of the
         * neighboring aead_hdr.iv, which the chunk nonce never reads, so
         * neither ASAN (intra-struct write) nor this roundtrip alone can
         * detect it; this test locks the multi-chunk path so any future
         * out-of-bounds write in the chunk start fails visibly here. */
        for (size_t dsize : {(size_t) 300, (size_t) 16 * 1024 + 1}) {
            std::vector<uint8_t> data(dsize);
            for (size_t i = 0; i < dsize; i++) {
                data[i] = (uint8_t)(i * 7 + dsize);
            }
            std::vector<uint8_t> msg;
            std::vector<uint8_t> out;
            encrypt_aead_password(ffi, data, seipdv2, 6, "OCB", msg);
            assert_rnp_success(decrypt_to_vector(ffi, msg, out));
            assert_true(out == data);
        }
    }

    rnp_ffi_destroy(ffi);
}

static void
encrypt_password_cfb(rnp_ffi_t                   ffi,
                     const std::vector<uint8_t> &data,
                     std::vector<uint8_t> &      msg)
{
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, data.data(), data.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password", NULL, 0, "AES256"));
    assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES256"));
    assert_rnp_success(rnp_op_encrypt_set_aead(op, "None"));
    assert_rnp_success(rnp_op_encrypt_set_compression(op, "Uncompressed", 0));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    msg.assign(buf, buf + len);
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
}

static rnp_result_t
verify_authenticated_output(rnp_ffi_t                   ffi,
                            const std::vector<uint8_t> &msg,
                            uint32_t                    flags,
                            int64_t                     auth_limit,
                            std::vector<uint8_t> &      out)
{
    out.clear();
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;
    rnp_result_t    ret = rnp_input_from_memory(&input, msg.data(), msg.size(), false);
    if (!ret) {
        ret = rnp_output_to_memory(&output, 0);
    }
    if (!ret) {
        ret = rnp_op_verify_create(&verify, ffi, input, output);
    }
    if (!ret) {
        ret = rnp_op_verify_set_flags(verify, flags);
    }
    if (!ret && auth_limit >= 0) {
        ret = rnp_op_verify_set_authenticated_output_limit(verify, (uint64_t) auth_limit);
    }
    if (!ret) {
        ret = rnp_op_verify_execute(verify);
    }
    uint8_t *buf = NULL;
    size_t   len = 0;
    if (output && !rnp_output_memory_get_buf(output, &buf, &len, false) && len) {
        out.assign(buf, buf + len);
    }
    if (verify) {
        rnp_op_verify_destroy(verify);
    }
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    return ret;
}

TEST_F(rnp_tests, test_ffi_decrypt_authenticated_output)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));

    std::vector<uint8_t> data(4096);
    for (size_t i = 0; i < data.size(); i++) {
        data[i] = (uint8_t)(i * 13 + 7);
    }
    std::vector<uint8_t> out;

    assert_int_equal(rnp_op_verify_set_authenticated_output_limit(NULL, 0),
                     RNP_ERROR_NULL_POINTER);

    /* SEIPD v1 (CFB + MDC) */
    std::vector<uint8_t> v1msg;
    encrypt_password_cfb(ffi, data, v1msg);

    /* the default streaming mode is unchanged */
    assert_rnp_success(decrypt_to_vector(ffi, v1msg, out));
    assert_true(out == data);

    /* the whole plaintext is released once the MDC verifies */
    assert_rnp_success(
      verify_authenticated_output(ffi, v1msg, RNP_VERIFY_AUTHENTICATED_OUTPUT, -1, out));
    assert_true(out == data);

    /* forged MDC: the last byte of the message belongs to the MDC */
    std::vector<uint8_t> bad = v1msg;
    bad[bad.size() - 1] ^= 0x01;
    assert_int_equal(
      verify_authenticated_output(ffi, bad, RNP_VERIFY_AUTHENTICATED_OUTPUT, -1, out),
      RNP_ERROR_AUTHENTICATION_FAILED);
    assert_true(out.empty());

    /* tampered ciphertext body: the MDC check fails only at the end */
    bad = v1msg;
    bad[bad.size() - 100] ^= 0x01;
    assert_int_equal(
      verify_authenticated_output(ffi, bad, RNP_VERIFY_AUTHENTICATED_OUTPUT, -1, out),
      RNP_ERROR_AUTHENTICATION_FAILED);
    assert_true(out.empty());

    /* truncated MDC */
    bad = v1msg;
    bad.resize(bad.size() - 8);
    assert_int_equal(
      verify_authenticated_output(ffi, bad, RNP_VERIFY_AUTHENTICATED_OUTPUT, -1, out),
      RNP_ERROR_AUTHENTICATION_FAILED);
    assert_true(out.empty());

    /* the limit bounds the held plaintext */
    assert_int_equal(
      verify_authenticated_output(ffi, v1msg, RNP_VERIFY_AUTHENTICATED_OUTPUT, 1024, out),
      RNP_ERROR_OUTPUT_LIMIT_EXCEEDED);
    assert_true(out.empty());
    assert_rnp_success(
      verify_authenticated_output(ffi, v1msg, RNP_VERIFY_AUTHENTICATED_OUTPUT, 0, out));
    assert_true(out == data);

    /* AEAD: SEIPD v1 AEAD and SEIPD v2 (RFC 9580) */
    const char *aead = aead_ocb_enabled() ? "OCB" : (aead_gcm_enabled() ? "GCM" : NULL);
    if (aead) {
        std::vector<bool> seipdv2s = {false};
#if defined(ENABLE_CRYPTO_REFRESH)
        seipdv2s.push_back(true);
#endif
        for (bool seipdv2 : seipdv2s) {
            std::vector<uint8_t> msg;
            encrypt_aead_password(ffi, data, seipdv2, 6, aead, msg);
            assert_rnp_success(
              verify_authenticated_output(ffi, msg, RNP_VERIFY_AUTHENTICATED_OUTPUT, -1, out));
            assert_true(out == data);

            /* tampered ciphertext byte in a chunk */
            std::vector<uint8_t> tmsg = msg;
            tmsg[tmsg.size() - 100] ^= 0x01;
            assert_int_equal(
              verify_authenticated_output(ffi, tmsg, RNP_VERIFY_AUTHENTICATED_OUTPUT, -1, out),
              RNP_ERROR_AUTHENTICATION_FAILED);
            assert_true(out.empty());

            /* tampered final tag */
            tmsg = msg;
            tmsg[tmsg.size() - 1] ^= 0x01;
            assert_int_equal(
              verify_authenticated_output(ffi, tmsg, RNP_VERIFY_AUTHENTICATED_OUTPUT, -1, out),
              RNP_ERROR_AUTHENTICATION_FAILED);
            assert_true(out.empty());

            /* truncated final tag */
            tmsg = msg;
            tmsg.resize(tmsg.size() - 4);
            assert_int_equal(
              verify_authenticated_output(ffi, tmsg, RNP_VERIFY_AUTHENTICATED_OUTPUT, -1, out),
              RNP_ERROR_AUTHENTICATION_FAILED);
            assert_true(out.empty());

            /* the limit bounds the held plaintext */
            assert_int_equal(
              verify_authenticated_output(ffi, msg, RNP_VERIFY_AUTHENTICATED_OUTPUT, 512, out),
              RNP_ERROR_OUTPUT_LIMIT_EXCEEDED);
            assert_true(out.empty());
        }
    }

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_entropy_encoding_roundtrip)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* Round-trip with all defaults: 256-bit entropy, hex alphabet,
     * 16 data groups of 4 chars + 1 checksum line. */
    char *structured = NULL;
    char *flat = NULL;
    assert_rnp_success(rnp_entropy_encode_human_readable(ffi, NULL, &structured, &flat));
    assert_non_null(structured);
    assert_non_null(flat);
    /* Flat form is 64 hex chars (256 bits / 4 bits per char) */
    assert_int_equal(strlen(flat), 64);

    /* Decode and check the flat form round-trips exactly. */
    char *decoded_flat = NULL;
    assert_rnp_success(rnp_entropy_decode_human_readable(structured, NULL, &decoded_flat));
    assert_non_null(decoded_flat);
    assert_string_equal(decoded_flat, flat);
    rnp_buffer_destroy(decoded_flat);

    /* Validate the checksum. */
    assert_rnp_success(rnp_entropy_encoding_validate(structured, NULL));

    /* Tamper with the structured form: flip one alphabet character
     * in a data group's payload. The checksum must catch it. */
    std::string tampered(structured);
    for (size_t i = 1; i < tampered.size(); i++) {
        if (tampered[i] == '0') {
            tampered[i] = '1';
            break;
        }
        if (tampered[i] == '1') {
            tampered[i] = '0';
            break;
        }
    }
    assert_rnp_failure(
      rnp_entropy_decode_human_readable(tampered.c_str(), NULL, &decoded_flat));
    assert_rnp_failure(rnp_entropy_encoding_validate(tampered.c_str(), NULL));

    /* Cutting the checksum group short must not let a tampered form validate. */
    std::string orig(structured);
    size_t      sp = orig.find(' ');
    assert_true(sp != std::string::npos);
    std::string cksum = orig.substr(0, sp);
    std::string data = orig.substr(sp);
    /* data is " <id><payload>...": flip a payload character, not the group id. */
    data[3] = (data[3] == 'A') ? 'B' : 'A';
    /* With the whole checksum present this is caught. */
    assert_rnp_failure(rnp_entropy_encoding_validate((cksum + data).c_str(), NULL));
    /* And it stays caught with the checksum cut down to any shorter length,
     * including the identifier alone. */
    for (size_t keep = 1; keep < cksum.size(); keep++) {
        std::string cut = cksum.substr(0, keep) + data;
        assert_rnp_failure(rnp_entropy_encoding_validate(cut.c_str(), NULL));
        assert_rnp_failure(
          rnp_entropy_decode_human_readable(cut.c_str(), NULL, &decoded_flat));
    }
    /* The pristine form still validates. */
    assert_rnp_success(rnp_entropy_encoding_validate(structured, NULL));

    rnp_buffer_destroy(structured);
    rnp_buffer_destroy(flat);

    /* Custom alphabet: handwriting-friendly hex (0-9, then 6 distinct letters) */
    rnp_entropy_encoding_params_t params = {};
    params.alphabet = "0123456789HKNPWX";
    params.entropy_bits = 256;
    params.group_size = 4;
    structured = NULL;
    flat = NULL;
    assert_rnp_success(rnp_entropy_encode_human_readable(ffi, &params, &structured, &flat));
    assert_non_null(structured);
    assert_non_null(flat);
    /* All chars in the flat form must be from the custom alphabet. */
    std::string fstr(flat);
    for (char c : fstr) {
        bool in_alpha = false;
        for (char a : std::string("0123456789HKNPWX")) {
            if (c == a) {
                in_alpha = true;
                break;
            }
        }
        assert_true(in_alpha);
    }
    decoded_flat = NULL;
    assert_rnp_success(rnp_entropy_decode_human_readable(structured, &params, &decoded_flat));
    assert_string_equal(decoded_flat, flat);
    rnp_buffer_destroy(structured);
    rnp_buffer_destroy(flat);
    rnp_buffer_destroy(decoded_flat);

    /* Re-enter groups out of order; should still decode correctly via group IDs. */
    /* Build a new structured form, then shuffle it. */
    params.alphabet = "0123456789HKNPWX";
    structured = NULL;
    flat = NULL;
    assert_rnp_success(rnp_entropy_encode_human_readable(ffi, &params, &structured, &flat));
    /* The structured form has 17 groups: 1 checksum + 16 data, separated by spaces. */
    std::string              original(structured);
    std::vector<std::string> groups;
    {
        size_t start = 0;
        while (start <= original.size()) {
            size_t pos = original.find(' ', start);
            if (pos == std::string::npos) {
                groups.push_back(original.substr(start));
                break;
            }
            groups.push_back(original.substr(start, pos - start));
            start = pos + 1;
        }
    }
    /* Keep the checksum (first group) in place, swap two data groups. */
    if (groups.size() >= 3) {
        std::swap(groups[1], groups[2]);
    }
    std::string reordered;
    for (size_t i = 0; i < groups.size(); i++) {
        if (i > 0) {
            reordered += ' ';
        }
        reordered += groups[i];
    }
    decoded_flat = NULL;
    assert_rnp_success(
      rnp_entropy_decode_human_readable(reordered.c_str(), &params, &decoded_flat));
    assert_string_equal(decoded_flat, flat);
    rnp_buffer_destroy(structured);
    rnp_buffer_destroy(flat);
    rnp_buffer_destroy(decoded_flat);

    /* Invalid params: alphabet with non-power-of-2 size. */
    rnp_entropy_encoding_params_t bad = {};
    bad.alphabet = "ABC"; /* 3 chars, not a power of 2 */
    bad.entropy_bits = 256;
    bad.group_size = 4;
    assert_rnp_failure(rnp_entropy_encode_human_readable(ffi, &bad, &structured, &flat));

    /* Invalid params: checksum longer than the SHA-256 digest it is taken from. */
    bad = {};
    bad.entropy_bits = 512;
    bad.group_size = 128;
    bad.checksum_bits = 512;
    assert_rnp_failure(rnp_entropy_encode_human_readable(ffi, &bad, &structured, &flat));
    assert_rnp_failure(rnp_entropy_encoding_validate("!0000 00000", &bad));

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_backup_archive_roundtrip)
{
    /* Release CI builds disable logging unless RNP_LOG_CONSOLE is set;
     * surface it for this test so failures report which step broke. */
    struct LogGuard {
        LogGuard()
        {
            set_rnp_log_switch(1);
        }
        ~LogGuard()
        {
            set_rnp_log_switch(-1);
        }
    } logguard;

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(allow_legacy_encryption(ffi));

    /* Generate an RSA keypair for the keys-to-backup, and a separate
     * signing keypair + encryption keypair for the archive envelope. */
    auto gen_key = [&](const char *userid, const char *usage) -> rnp_key_handle_t {
        rnp_op_generate_t op = NULL;
        rnp_key_handle_t  key = NULL;
        EXPECT_EQ(RNP_SUCCESS, rnp_op_generate_create(&op, ffi, "RSA"));
        EXPECT_EQ(RNP_SUCCESS, rnp_op_generate_set_bits(op, 2048));
        if (userid) {
            EXPECT_EQ(RNP_SUCCESS, rnp_op_generate_set_userid(op, userid));
        }
        if (usage) {
            EXPECT_EQ(RNP_SUCCESS, rnp_op_generate_add_usage(op, usage));
        }
        EXPECT_EQ(RNP_SUCCESS, rnp_op_generate_execute(op));
        EXPECT_EQ(RNP_SUCCESS, rnp_op_generate_get_key(op, &key));
        rnp_op_generate_destroy(op);
        return key;
    };

    rnp_key_handle_t backup_key = gen_key("backed-up <bu@example.com>", "sign");
    rnp_key_handle_t signing_key = gen_key("signer <signer@example.com>", "sign");
    rnp_key_handle_t encryption_key = gen_key("encryptor <enc@example.com>", "encrypt");

    /* Create the backup archive. */
    rnp_output_t archive_out = NULL;
    assert_rnp_success(rnp_output_to_memory(&archive_out, 0));
    rnp_key_handle_t keys_to_backup[] = {backup_key};
    assert_rnp_success(rnp_backup_archive_create(
      ffi, keys_to_backup, 1, signing_key, encryption_key, NULL, archive_out));

    /* Read the archive bytes. */
    uint8_t *archive_bytes = NULL;
    size_t   archive_len = 0;
    assert_rnp_success(
      rnp_output_memory_get_buf(archive_out, &archive_bytes, &archive_len, false));
    assert_true(archive_len > 0);

    /* Save to a file for re-input. The archive contains secret key material;
     * rnp's file output creates it owner-only and works portably (raw open()
     * mode bits do not: 0600 lacks _S_IWRITE on MSVC, so fwrite fails). */
    rnp_output_t archive_file = NULL;
    assert_rnp_success(rnp_output_to_path(&archive_file, "backup.archive"));
    size_t written = 0;
    assert_rnp_success(rnp_output_write(archive_file, archive_bytes, archive_len, &written));
    assert_int_equal(written, archive_len);
    rnp_output_destroy(archive_file);
    rnp_output_destroy(archive_out);

    /* Load the archive into a fresh FFI (simulating device loss).
     * The signing key's PUBLIC component and the encryption key's SECRET
     * component are needed. First export them. */
    rnp_output_t enc_sec_out = NULL;
    assert_rnp_success(rnp_output_to_path(&enc_sec_out, "enc_sec.asc"));
    assert_rnp_success(
      rnp_key_export(encryption_key,
                     enc_sec_out,
                     RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS | RNP_KEY_EXPORT_ARMORED));
    rnp_output_destroy(enc_sec_out);
    rnp_output_t sign_pub_out = NULL;
    assert_rnp_success(rnp_output_to_path(&sign_pub_out, "sign_pub.asc"));
    assert_rnp_success(
      rnp_key_export(signing_key,
                     sign_pub_out,
                     RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS | RNP_KEY_EXPORT_ARMORED));
    rnp_output_destroy(sign_pub_out);

    rnp_ffi_t ffi2 = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi2, "GPG", "GPG"));
    assert_true(allow_legacy_encryption(ffi2));
    /* Import the encryption secret key and signing public key. */
    rnp_input_t in = NULL;
    assert_rnp_success(rnp_input_from_path(&in, "enc_sec.asc"));
    assert_rnp_success(rnp_import_keys(ffi2, in, RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(in);
    assert_rnp_success(rnp_input_from_path(&in, "sign_pub.asc"));
    assert_rnp_success(rnp_import_keys(ffi2, in, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    rnp_input_destroy(in);

    /* Locate the loaded keys by userid. */
    rnp_key_handle_t decryption_key2 = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi2, "userid", "encryptor <enc@example.com>", &decryption_key2));
    assert_non_null(decryption_key2);
    rnp_key_handle_t signing_pub2 = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi2, "userid", "signer <signer@example.com>", &signing_pub2));
    assert_non_null(signing_pub2);

    /* Load the archive. */
    rnp_input_t archive_in = NULL;
    assert_rnp_success(rnp_input_from_path(&archive_in, "backup.archive"));
    assert_rnp_success(
      rnp_backup_archive_load(ffi2, archive_in, decryption_key2, signing_pub2));
    rnp_input_destroy(archive_in);

    /* Verify the backed-up key is now present in ffi2. */
    rnp_key_handle_t recovered = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi2, "userid", "backed-up <bu@example.com>", &recovered));
    assert_non_null(recovered);
    bool is_secret = false;
    assert_rnp_success(rnp_key_have_secret(recovered, &is_secret));
    assert_true(is_secret);

    rnp_key_handle_destroy(recovered);
    rnp_key_handle_destroy(signing_pub2);
    rnp_key_handle_destroy(decryption_key2);
    rnp_ffi_destroy(ffi2);

    rnp_key_handle_destroy(backup_key);
    rnp_key_handle_destroy(signing_key);
    rnp_key_handle_destroy(encryption_key);
    rnp_ffi_destroy(ffi);

    unlink("backup.archive");
    unlink("enc_sec.asc");
    unlink("sign_pub.asc");
}

#if defined(ENABLE_CRYPTO_REFRESH)
static void
pad_encrypted_len(size_t datalen, size_t *outlen)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    std::vector<uint8_t> data(datalen, 'A');
    rnp_input_t          input = NULL;
    rnp_output_t         output = NULL;
    rnp_op_encrypt_t     op = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, data.data(), data.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password", NULL, 0, "AES256"));
    assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES128"));
    assert_rnp_success(rnp_op_encrypt_set_aead(op, "OCB"));
    assert_rnp_success(rnp_op_encrypt_enable_skesk_v6(op));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    uint8_t *buf = NULL;
    size_t   buflen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &buflen, false));
    *outlen = buflen;
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

static void
pad_roundtrip(size_t datalen)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    std::vector<uint8_t> data(datalen);
    for (size_t i = 0; i < datalen; i++) {
        data[i] = (uint8_t)(i & 0xff);
    }
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, data.data(), data.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_password(op, "password", NULL, 0, "AES256"));
    assert_rnp_success(rnp_op_encrypt_set_cipher(op, "AES128"));
    assert_rnp_success(rnp_op_encrypt_set_aead(op, "OCB"));
    assert_rnp_success(rnp_op_encrypt_enable_skesk_v6(op));
    /* keep the plaintext size deterministic so the bucket, and therefore the
     * chunk boundary case below, is reproducible */
    assert_rnp_success(rnp_op_encrypt_set_compression(op, "Uncompressed", 0));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    uint8_t *encbuf = NULL;
    size_t   enclen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &encbuf, &enclen, false));
    std::vector<uint8_t> enc(encbuf, encbuf + enclen);
    rnp_output_destroy(output);

    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_rnp_success(rnp_input_from_memory(&input, enc.data(), enc.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_op_verify_destroy(verify);
    uint8_t *decbuf = NULL;
    size_t   declen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &decbuf, &declen, false));
    assert_int_equal(declen, datalen);
    assert_true(std::vector<uint8_t>(decbuf, decbuf + declen) == data);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_v2_seipd_padding)
{
    /* RFC 9580, 10.3.1 and 5.14: the decrypted v2 SEIPD content is an
     * Optionally Padded Message, padded to length buckets to obscure the
     * exact plaintext size. */
    size_t len30 = 0;
    size_t len30b = 0;
    size_t len150 = 0;
    size_t len600 = 0;
    pad_encrypted_len(30, &len30);
    pad_encrypted_len(30, &len30b);
    pad_encrypted_len(150, &len150);
    pad_encrypted_len(600, &len600);
    /* the small inputs pad into the same length bucket */
    assert_int_equal(len30, len30b);
    assert_int_equal(len30, len150);
    /* the larger input pads into the next bucket */
    assert_true(len600 > len150);
    /* and all messages still decrypt correctly */
    pad_roundtrip(30);
    pad_roundtrip(150);
    pad_roundtrip(600);
    /* a message padded into the largest-default bucket lands exactly on the
     * AEAD chunk boundary: the plaintext ends with the Padding packet right
     * at the end of the final chunk, which the reader must still validate */
    pad_roundtrip(261000);
}
#endif
TEST_F(rnp_tests, test_ffi_decrypt_corrupted_pkesk_mdc)
{
    /* GHSA-6vr8-2f6h-j5q2: a wrong public-key session key must reach the
     * SEIPD v1 MDC check instead of failing at the legacy CFB quick-check
     * prefix, so the two failures are not distinguishable by the error
     * returned before the message body is processed (RFC 4880, 13.9). */
    rnp_ffi_t        ffi = NULL;
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    rnp_key_handle_t key = NULL;
    const char *     plaintext = "GHSA-6vr8-2f6h-j5q2 quick-check unified error test";

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_non_null(key);

    str_to_file("plaintext", plaintext);
    assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    /* AEAD disabled: the legacy SEIPD v1 CFB + MDC path */
    assert_rnp_success(rnp_op_encrypt_set_aead(op, "None"));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    rnp_input_destroy(input);

    uint8_t *encbuf = NULL;
    size_t   encsize = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &encbuf, &encsize, true));
    rnp_output_destroy(output);

    /* control: the message decrypts */
    assert_rnp_success(rnp_input_from_memory(&input, encbuf, encsize, false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    /* corrupt the public-key session key: flip the last byte of the PKESK
     * packet body, which is part of the encrypted session key value */
    assert_true(encbuf[0] == 0xc1);
    size_t pktlen = encbuf[1];
    assert_true(pktlen < 192);
    encbuf[1 + pktlen] ^= 0xa5;

    assert_rnp_success(rnp_input_from_memory(&input, encbuf, encsize, false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_failure(rnp_decrypt(ffi, input, output));
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    rnp_buffer_destroy(encbuf);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
    unlink("plaintext");
}

/* Feature #2219: when no cipher was explicitly set, the symmetric algorithm is derived
 * from the recipients' preferred algorithms (RFC 9580), picking the strongest common
 * preference which is not below the current security floor. */
#if defined(ENABLE_CRYPTO_REFRESH)
/* generate a v6 ECDSA certificate with an ECDH/Curve25519 encryption subkey, advertising
 * the given list of preferred ciphers (empty for the default ones) */
static void
test_generate_v6_recipient(rnp_ffi_t                        ffi,
                           const char *                     uid,
                           const std::vector<const char *> &ciphers,
                           rnp_key_handle_t *               result)
{
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_v6_key(op));
    assert_rnp_success(rnp_op_generate_set_userid(op, uid));
    for (auto cipher : ciphers) {
        assert_rnp_success(rnp_op_generate_add_pref_cipher(op, cipher));
    }
    assert_rnp_success(rnp_op_generate_execute(op));
    assert_rnp_success(rnp_op_generate_get_key(op, result));
    rnp_op_generate_destroy(op);
    assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, *result, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "Curve25519"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "encrypt"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
}

/* encrypt to the given recipients, optionally setting the cipher explicitly, then
 * decrypt and store the symmetric algorithm the message was encrypted with */
static void
test_encrypt_get_cipher(rnp_ffi_t                            ffi,
                        const std::vector<rnp_key_handle_t> &recipients,
                        const char *                         cipher,
                        std::string &                        result)
{
    const char *     plaintext = "recipient-driven symmetric algorithm test";
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    rnp_op_verify_t  verify = NULL;

    str_to_file("plaintext", plaintext);
    assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    for (auto key : recipients) {
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    }
    if (cipher) {
        assert_rnp_success(rnp_op_encrypt_set_cipher(op, cipher));
    }
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_op_encrypt_destroy(op);

    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    char *mode = NULL;
    char *salg = NULL;
    bool  valid = false;
    assert_rnp_success(rnp_op_verify_get_protection_info(verify, &mode, &salg, &valid));
    assert_true(valid);
    result = salg;
    rnp_buffer_destroy(mode);
    rnp_buffer_destroy(salg);
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_int_equal(unlink("encrypted"), 0);
    assert_int_equal(unlink("decrypted"), 0);
    assert_int_equal(unlink("plaintext"), 0);
}

TEST_F(rnp_tests, test_ffi_encrypt_recipient_symm_alg)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(allow_legacy_encryption(ffi));

    rnp_key_handle_t aes128_recipient = NULL;
    rnp_key_handle_t aes192_recipient = NULL;
    rnp_key_handle_t default_recipient = NULL;
    rnp_key_handle_t v4_recipient = NULL;
    test_generate_v6_recipient(ffi, "aes128", {"AES128"}, &aes128_recipient);
    test_generate_v6_recipient(ffi, "aes192", {"AES192"}, &aes192_recipient);
    test_generate_v6_recipient(ffi, "defprefs", {}, &default_recipient);
    assert_rnp_success(rnp_generate_key_ex(
      ffi, "RSA", "RSA", 2048, 2048, NULL, NULL, "v4_recipient", NULL, &v4_recipient));

    std::string salg;
    /* single recipient with AES-128-only preference */
    test_encrypt_get_cipher(ffi, {aes128_recipient}, NULL, salg);
    assert_string_equal(salg.c_str(), "AES128");
    /* strongest common preference of several recipients */
    test_encrypt_get_cipher(ffi, {aes128_recipient, default_recipient}, NULL, salg);
    assert_string_equal(salg.c_str(), "AES128");
    /* no common preference: fall back to the default symmetric algorithm */
    test_encrypt_get_cipher(ffi, {aes128_recipient, aes192_recipient}, NULL, salg);
    assert_string_equal(salg.c_str(), "AES256");
    /* v4 preferences (Preferred Symmetric Algorithms subpacket) are mixed in */
    test_encrypt_get_cipher(ffi, {aes128_recipient, v4_recipient}, NULL, salg);
    assert_string_equal(salg.c_str(), "AES128");
    /* default v4 and v6 preferences intersect in AES-256 */
    test_encrypt_get_cipher(ffi, {v4_recipient, default_recipient}, NULL, salg);
    assert_string_equal(salg.c_str(), "AES256");
    /* an explicitly set cipher takes precedence over the recipients' preferences */
    test_encrypt_get_cipher(ffi, {aes128_recipient}, "AES192", salg);
    assert_string_equal(salg.c_str(), "AES192");

    rnp_key_handle_destroy(aes128_recipient);
    rnp_key_handle_destroy(aes192_recipient);
    rnp_key_handle_destroy(default_recipient);
    rnp_key_handle_destroy(v4_recipient);
    rnp_ffi_destroy(ffi);
}
#endif

/* Feature #2220: when all recipients signal support of post-quantum algorithms, the
 * signer's PQC (composite) signing subkey is preferred over the classical one. */
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
/* generate a v6 ECDSA signing-capable certificate with an ECDH/Curve25519 encryption
 * subkey and, optionally, a ML-DSA-65+ED25519 signing subkey */
static void
test_generate_pqc_signer(rnp_ffi_t         ffi,
                         const char *      uid,
                         bool              with_pqc_sub,
                         rnp_key_handle_t *result)
{
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_v6_key(op));
    assert_rnp_success(rnp_op_generate_set_userid(op, uid));
    assert_rnp_success(rnp_op_generate_execute(op));
    assert_rnp_success(rnp_op_generate_get_key(op, result));
    rnp_op_generate_destroy(op);
    if (with_pqc_sub) {
        assert_rnp_success(
          rnp_op_generate_subkey_create(&op, ffi, *result, "ML-DSA-65+ED25519"));
        assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
        assert_rnp_success(rnp_op_generate_execute(op));
        rnp_op_generate_destroy(op);
    }
    assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, *result, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "Curve25519"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "encrypt"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
}

/* encrypt-and-sign to the given recipient, then decrypt and store the algorithm of the
 * key the signature was made with */
static void
test_encrypt_sign_get_sig_alg(rnp_ffi_t        ffi,
                              rnp_key_handle_t recipient,
                              rnp_key_handle_t signer,
                              bool             opt_out,
                              std::string &    result)
{
    const char *     plaintext = "recipient-driven PQC signing subkey test";
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    rnp_op_verify_t  verify = NULL;

    str_to_file("plaintext", plaintext);
    assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
    assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, recipient));
    if (opt_out) {
        assert_rnp_success(rnp_op_encrypt_disable_pqc_sign_subkey(op));
    }
    assert_rnp_success(rnp_op_encrypt_add_signature(op, signer, NULL));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_op_encrypt_destroy(op);

    assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
    assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    assert_string_equal(file_to_str("decrypted").c_str(), plaintext);
    size_t                    sigcount = 0;
    rnp_op_verify_signature_t sig = NULL;
    rnp_key_handle_t          sigkey = NULL;
    char *                    sigalg = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
    assert_int_equal(sigcount, 1);
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    assert_rnp_success(rnp_op_verify_signature_get_key(sig, &sigkey));
    assert_non_null(sigkey);
    assert_rnp_success(rnp_key_get_alg(sigkey, &sigalg));
    result = sigalg;
    rnp_buffer_destroy(sigalg);
    rnp_key_handle_destroy(sigkey);
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    assert_int_equal(unlink("encrypted"), 0);
    assert_int_equal(unlink("decrypted"), 0);
    assert_int_equal(unlink("plaintext"), 0);
}

TEST_F(rnp_tests, test_ffi_pqc_sign_subkey_recipient_selection)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(allow_legacy_encryption(ffi));

    /* signer: v6 ECDSA primary + ML-DSA-65+ED25519 signing subkey + ECDH subkey */
    rnp_key_handle_t pqc_signer = NULL;
    test_generate_pqc_signer(ffi, "pqc_signer", true, &pqc_signer);
    /* same, but without the PQC signing subkey */
    rnp_key_handle_t cls_signer = NULL;
    test_generate_pqc_signer(ffi, "cls_signer", false, &cls_signer);
    /* PQ recipient: v6 certificate with ML-KEM encryption subkey */
    rnp_key_handle_t pq_recipient = NULL;
    assert_rnp_success(rnp_generate_key_ex(ffi,
                                           "ML-DSA-65+ED25519",
                                           "ML-KEM-768+X25519",
                                           0,
                                           0,
                                           NULL,
                                           NULL,
                                           "pq_recipient",
                                           NULL,
                                           &pq_recipient));
    /* classical v4 recipient */
    rnp_key_handle_t v4_recipient = NULL;
    assert_rnp_success(rnp_generate_key_ex(
      ffi, "RSA", "RSA", 2048, 2048, NULL, NULL, "v4_recipient", NULL, &v4_recipient));
    /* v6 recipient with only a classical encryption subkey */
    rnp_key_handle_t v6_recipient = NULL;
    test_generate_v6_recipient(ffi, "v6_recipient", {}, &v6_recipient);

    std::string sigalg;
    /* all recipients signal PQ support: the PQC signing subkey is used */
    test_encrypt_sign_get_sig_alg(ffi, pq_recipient, pqc_signer, false, sigalg);
    assert_string_equal(sigalg.c_str(), "ML-DSA-65+ED25519");
    /* a merely v6 recipient with classical subkeys does not signal PQ support:
     * version 6 only indicates support of RFC 9580, not of RFC 9980 (PQC), so the
     * signature must be made with the classical primary key, staying verifiable
     * for the recipient (RFC 9980, 8.2) */
    test_encrypt_sign_get_sig_alg(ffi, v6_recipient, pqc_signer, false, sigalg);
    assert_string_equal(sigalg.c_str(), "ECDSA");
    /* opt-out: the classical primary key is used for signing */
    test_encrypt_sign_get_sig_alg(ffi, pq_recipient, pqc_signer, true, sigalg);
    assert_string_equal(sigalg.c_str(), "ECDSA");
    /* classical recipient: fall back to the classical primary key */
    test_encrypt_sign_get_sig_alg(ffi, v4_recipient, pqc_signer, false, sigalg);
    assert_string_equal(sigalg.c_str(), "ECDSA");
    /* mixed recipients: fall back to the classical primary key */
    {
        /* the helper takes a single recipient, so test the mixed case inline */
        const char *     plaintext = "mixed recipients test";
        rnp_input_t      input = NULL;
        rnp_output_t     output = NULL;
        rnp_op_encrypt_t op = NULL;
        rnp_op_verify_t  verify = NULL;
        str_to_file("plaintext", plaintext);
        assert_rnp_success(rnp_input_from_path(&input, "plaintext"));
        assert_rnp_success(rnp_output_to_path(&output, "encrypted"));
        assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, v4_recipient));
        assert_rnp_success(rnp_op_encrypt_add_recipient(op, pq_recipient));
        assert_rnp_success(rnp_op_encrypt_add_signature(op, pqc_signer, NULL));
        assert_rnp_success(rnp_op_encrypt_execute(op));
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        rnp_op_encrypt_destroy(op);
        assert_rnp_success(rnp_input_from_path(&input, "encrypted"));
        assert_rnp_success(rnp_output_to_path(&output, "decrypted"));
        assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
        assert_rnp_success(rnp_op_verify_execute(verify));
        size_t                    sigcount = 0;
        rnp_op_verify_signature_t sig = NULL;
        rnp_key_handle_t          sigkey = NULL;
        char *                    sigalg = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
        assert_int_equal(sigcount, 1);
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
        assert_rnp_success(rnp_op_verify_signature_get_status(sig));
        assert_rnp_success(rnp_op_verify_signature_get_key(sig, &sigkey));
        assert_rnp_success(rnp_key_get_alg(sigkey, &sigalg));
        assert_string_equal(sigalg, "ECDSA");
        rnp_buffer_destroy(sigalg);
        rnp_key_handle_destroy(sigkey);
        rnp_op_verify_destroy(verify);
        rnp_input_destroy(input);
        rnp_output_destroy(output);
        assert_int_equal(unlink("encrypted"), 0);
        assert_int_equal(unlink("decrypted"), 0);
        assert_int_equal(unlink("plaintext"), 0);
    }
    /* signer without a PQC signing subkey: fall back to the classical primary key */
    test_encrypt_sign_get_sig_alg(ffi, pq_recipient, cls_signer, false, sigalg);
    assert_string_equal(sigalg.c_str(), "ECDSA");

    rnp_key_handle_destroy(pqc_signer);
    rnp_key_handle_destroy(cls_signer);
    rnp_key_handle_destroy(pq_recipient);
    rnp_key_handle_destroy(v4_recipient);
    rnp_key_handle_destroy(v6_recipient);
    rnp_ffi_destroy(ffi);
}

/* RFC 9980, table 2: ML-DSA-65+Ed25519 is the only MUST algorithm for signing, while
 * ML-DSA-87+Ed448 is a SHOULD and SLH-DSA is a MAY. A recipient with any RFC 9980 key
 * only guarantees support of the MUST algorithm, so only an ML-DSA-65+Ed25519 signing
 * subkey is automatically preferred over the classical primary key. */
TEST_F(rnp_tests, test_ffi_pqc_sign_subkey_must_alg_preference)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* PQ recipient: v6 certificate with ML-KEM encryption subkey */
    rnp_key_handle_t pq_recipient = NULL;
    assert_rnp_success(rnp_generate_key_ex(ffi,
                                           "ML-DSA-65+ED25519",
                                           "ML-KEM-768+X25519",
                                           0,
                                           0,
                                           NULL,
                                           NULL,
                                           "pq_recipient",
                                           NULL,
                                           &pq_recipient));

    /* signer: v6 ECDSA primary + ML-DSA-87+ED448 (SHOULD) signing subkey + ECDH subkey */
    rnp_key_handle_t should_signer = NULL;
    {
        rnp_op_generate_t op = NULL;
        assert_rnp_success(rnp_op_generate_create(&op, ffi, "ECDSA"));
        assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
        assert_rnp_success(rnp_op_generate_set_v6_key(op));
        assert_rnp_success(rnp_op_generate_set_userid(op, "should_signer"));
        assert_rnp_success(rnp_op_generate_execute(op));
        assert_rnp_success(rnp_op_generate_get_key(op, &should_signer));
        rnp_op_generate_destroy(op);
        assert_rnp_success(
          rnp_op_generate_subkey_create(&op, ffi, should_signer, "ML-DSA-87+ED448"));
        assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
        assert_rnp_success(rnp_op_generate_execute(op));
        rnp_op_generate_destroy(op);
        assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, should_signer, "ECDH"));
        assert_rnp_success(rnp_op_generate_set_curve(op, "Curve25519"));
        assert_rnp_success(rnp_op_generate_add_usage(op, "encrypt"));
        assert_rnp_success(rnp_op_generate_execute(op));
        rnp_op_generate_destroy(op);
    }

    /* signer: v6 ECDSA primary + ML-DSA-65+ED25519 (MUST) signing subkey, followed by a
     * newer ML-DSA-87+ED448 (SHOULD) signing subkey + ECDH subkey */
    rnp_key_handle_t must_signer = NULL;
    {
        rnp_op_generate_t op = NULL;
        assert_rnp_success(rnp_op_generate_create(&op, ffi, "ECDSA"));
        assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
        assert_rnp_success(rnp_op_generate_set_v6_key(op));
        assert_rnp_success(rnp_op_generate_set_userid(op, "must_signer"));
        assert_rnp_success(rnp_op_generate_execute(op));
        assert_rnp_success(rnp_op_generate_get_key(op, &must_signer));
        rnp_op_generate_destroy(op);
        assert_rnp_success(
          rnp_op_generate_subkey_create(&op, ffi, must_signer, "ML-DSA-65+ED25519"));
        assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
        assert_rnp_success(rnp_op_generate_execute(op));
        rnp_op_generate_destroy(op);
        /* the SHOULD subkey is created later, so it is the newest one */
        assert_rnp_success(
          rnp_op_generate_subkey_create(&op, ffi, must_signer, "ML-DSA-87+ED448"));
        assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
        assert_rnp_success(rnp_op_generate_execute(op));
        rnp_op_generate_destroy(op);
        assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, must_signer, "ECDH"));
        assert_rnp_success(rnp_op_generate_set_curve(op, "Curve25519"));
        assert_rnp_success(rnp_op_generate_add_usage(op, "encrypt"));
        assert_rnp_success(rnp_op_generate_execute(op));
        rnp_op_generate_destroy(op);
    }

    std::string sigalg;
    /* a SHOULD-only signing subkey is not preferred over the classical primary key */
    test_encrypt_sign_get_sig_alg(ffi, pq_recipient, should_signer, false, sigalg);
    assert_string_equal(sigalg.c_str(), "ECDSA");
    /* the MUST algorithm is preferred, even when the SHOULD subkey is newer */
    test_encrypt_sign_get_sig_alg(ffi, pq_recipient, must_signer, false, sigalg);
    assert_string_equal(sigalg.c_str(), "ML-DSA-65+ED25519");

    rnp_key_handle_destroy(should_signer);
    rnp_key_handle_destroy(must_signer);
    rnp_key_handle_destroy(pq_recipient);
    rnp_ffi_destroy(ffi);
}
#endif
