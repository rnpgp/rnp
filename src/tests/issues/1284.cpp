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

#include <fstream>
#include <string>
#include <vector>

#include <rnp/rnp.h>
#include <librepgp/stream-ctx.h>
#include <common/file-utils.h>

#include "key.hpp"
#include "ffi-priv-types.h"
#include "../rnp_tests.h"
#include "../support.h"

static void
write_file_bytes(const std::string &path, const std::vector<uint8_t> &data)
{
    std::ofstream ofs(path, std::ios::binary);
    ofs.write(reinterpret_cast<const char *>(data.data()), data.size());
    ofs.close();
    assert_true(!ofs.fail());
}

/* Test for the issue #1284: primary key stored on the smartcard, i.e. the shadowed
 * private key in the G10 private-keys-v1.d keyring, must be recognized as a secret
 * key stub without the secret material, and must survive the keyring save. */

TEST_F(rnp_tests, issue_1284_g10_shadowed_card_key)
{
    char *home = make_temp_dir();
    /* GPG21-style keyring: KBX pubring + G10 secret keyring */
    write_file_bytes(std::string(home) + "/pubring.kbx",
                     file_to_vec("data/keyrings/3/pubring.kbx"));
    std::string g10dir = std::string(home) + "/private-keys-v1.d";
    assert_int_equal(RNP_MKDIR(g10dir.c_str(), S_IRWXU), 0);
    write_file_bytes(g10dir + "/63E59092E4B1AE9F8E675B2F98AA2B8BD9F4EA59.key",
                     file_to_vec("data/keyrings/3/private-keys-v1.d/"
                                 "63E59092E4B1AE9F8E675B2F98AA2B8BD9F4EA59.key"));
    /* primary key stored on the smartcard */
    auto stub = file_to_vec("data/test_key_edge_cases/card-stub-primary.key");
    write_file_bytes(g10dir + "/7EAB41A2F46257C36F2892696F5A2F0432499AD3.key", stub);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_G10));
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, (std::string(home) + "/pubring.kbx").c_str()));
    assert_rnp_success(rnp_load_keys(ffi, RNP_KEYSTORE_KBX, input, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_input_from_path(&input, g10dir.c_str()));
    assert_rnp_success(rnp_load_keys(ffi, RNP_KEYSTORE_G10, input, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_input_destroy(input);

    /* shadowed primary key is recognized as the secret key stub */
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "4BE147BB22DF1E60", &key));
    assert_non_null(key);
    bool secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    bool locked = false;
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_true(locked);
    char *type = NULL;
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "GPG-Smartcard");
    rnp_buffer_destroy(type);
    /* it cannot be unlocked since the secret material is on the token */
    assert_rnp_failure(rnp_key_unlock(key, "password"));

    /* the subkey is a regular protected secret key */
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "A49BAE05C16E8BC8", &sub));
    assert_non_null(sub);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    assert_true(locked);
    type = NULL;
    assert_rnp_success(rnp_key_get_protection_type(sub, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);

    /* saving the G10 key store back must keep the stub file byte-identical */
    assert_rnp_success(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_G10));
    input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, (std::string(home) + "/pubring.kbx").c_str()));
    assert_rnp_success(rnp_load_keys(ffi, RNP_KEYSTORE_KBX, input, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_input_from_path(&input, g10dir.c_str()));
    assert_rnp_success(rnp_load_keys(ffi, RNP_KEYSTORE_G10, input, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_input_destroy(input);
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_path(&output, g10dir.c_str()));
    assert_rnp_success(
      rnp_save_keys(ffi, RNP_KEYSTORE_G10, output, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_output_destroy(output);
    rnp_ffi_destroy(ffi);

    assert_true(file_to_vec(g10dir + "/7EAB41A2F46257C36F2892696F5A2F0432499AD3.key") == stub);
    /* the regular secret subkey file must survive the save as well */
    assert_true(
      file_to_vec(g10dir + "/63E59092E4B1AE9F8E675B2F98AA2B8BD9F4EA59.key") ==
      file_to_vec(
        "data/keyrings/3/private-keys-v1.d/63E59092E4B1AE9F8E675B2F98AA2B8BD9F4EA59.key"));

    clean_temp_dir(home);
    free(home);
}
