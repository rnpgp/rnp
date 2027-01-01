/*
 * Copyright (c) 2022-2023 [Ribose Inc](https://www.ribose.com).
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

#include <rnp/rnp.h>
#include "rnp_tests.h"
#include <algorithm>
#include "support.h"
#include <librepgp/stream-ctx.h>
#include "key.hpp"
#include "ffi-priv-types.h"
#include "rekey/rnp_key_store.h"
#include <librepgp/stream-common.h>
#include "str-utils.h"
#include <cstdio>
#include <fstream>
#include <sstream>
#ifndef _WIN32
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static void
check_key_properties(rnp_key_handle_t key,
                     bool             primary_expected,
                     bool             have_public_expected,
                     bool             have_secret_expected)
{
    bool isprimary = !primary_expected;
    assert_rnp_success(rnp_key_is_primary(key, &isprimary));
    assert_true(isprimary == primary_expected);
    bool issub = primary_expected;
    assert_rnp_success(rnp_key_is_sub(key, &issub));
    assert_true(issub == !primary_expected);
    bool have_public = !have_public_expected;
    assert_rnp_success(rnp_key_have_public(key, &have_public));
    assert_true(have_public == have_public_expected);
    bool have_secret = !have_secret_expected;
    assert_rnp_success(rnp_key_have_secret(key, &have_secret));
    assert_true(have_secret == have_secret_expected);
}

TEST_F(rnp_tests, test_ffi_keygen_json_pair)
{
    rnp_ffi_t ffi = NULL;
    char *    results = NULL;
    size_t    count = 0;

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));

    // load our JSON
    auto json = file_to_str("data/test_ffi_json/generate-pair.json");

    // the protection password is explicit: a protection object without "password" is
    // rejected even when a password provider is configured
    {
        std::string no_password = json;
        size_t      pos = no_password.find("\"password\": \"abc\",");
        assert_true(pos != std::string::npos);
        no_password.erase(pos, strlen("\"password\": \"abc\","));
        assert_rnp_success(
          rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "abc"));
        assert_int_equal(rnp_generate_key_json(ffi, no_password.c_str(), &results),
                         RNP_ERROR_BAD_PARAMETERS);
        assert_null(results);
        assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
    }

    // negative Argon2 parameters in the protection object must be rejected
    for (const char *param : {"argon2_t", "argon2_p", "argon2_m_kib"}) {
        std::string bad = json;
        bad.insert(bad.find("\"iterations\""), std::string("\"") + param + "\" : -1, ");
        assert_rnp_failure(rnp_generate_key_json(ffi, bad.c_str(), &results));
        assert_null(results);
    }

    // generate the keys: the explicit password in the JSON is sufficient, no provider needed
    assert_rnp_success(rnp_generate_key_json(ffi, json.c_str(), &results));
    assert_non_null(results);

    // parse the results JSON
    nlohmann::ordered_json parsed_results = nlohmann::ordered_json::parse(results);
    assert_true(!parsed_results.is_null());
    rnp_buffer_destroy(results);
    results = NULL;
    // get a handle for the primary
    rnp_key_handle_t primary = NULL;
    {
        nlohmann::ordered_json *jsokey = nullptr;
        assert_int_equal(true,
                         (parsed_results.contains("primary") ?
                            (jsokey = &parsed_results["primary"], true) :
                            false));
        assert_true(!jsokey->is_null());
        nlohmann::ordered_json jsogrip;
        assert_int_equal(
          true, (jsokey->contains("grip") ? (jsogrip = (*jsokey)["grip"], true) : false));
        assert_true(!jsogrip.is_null());
        const char *grip = jsogrip.get_ref<const std::string &>().c_str();
        assert_non_null(grip);
        assert_rnp_success(rnp_locate_key(ffi, "grip", grip, &primary));
        assert_non_null(primary);
    }
    // get a handle for the sub
    rnp_key_handle_t sub = NULL;
    {
        nlohmann::ordered_json *jsokey = nullptr;
        assert_int_equal(
          true,
          (parsed_results.contains("sub") ? (jsokey = &parsed_results["sub"], true) : false));
        assert_true(!jsokey->is_null());
        nlohmann::ordered_json jsogrip;
        assert_int_equal(
          true, (jsokey->contains("grip") ? (jsogrip = (*jsokey)["grip"], true) : false));
        assert_true(!jsogrip.is_null());
        const char *grip = jsogrip.get_ref<const std::string &>().c_str();
        assert_non_null(grip);
        assert_rnp_success(rnp_locate_key(ffi, "grip", grip, &sub));
        assert_non_null(sub);
    }
    // cleanup
    /* json_object_put removed: parsed_results */

    // check the key counts
    assert_rnp_failure(rnp_get_public_key_count(NULL, &count));
    assert_rnp_failure(rnp_get_public_key_count(ffi, NULL));
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(2, count);
    assert_rnp_failure(rnp_get_secret_key_count(NULL, &count));
    assert_rnp_failure(rnp_get_secret_key_count(ffi, NULL));
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(2, count);

    // check some key properties
    check_key_properties(primary, true, true, true);
    check_key_properties(sub, false, true, true);

    // check sub bit length
    uint32_t length = 0;
    assert_rnp_success(rnp_key_get_bits(sub, &length));
    assert_int_equal(1024, length);

    // the primary key is protected with the explicit JSON password, the subkey is not
    bool is_protected = false;
    assert_rnp_success(rnp_key_is_protected(primary, &is_protected));
    assert_true(is_protected);
    assert_rnp_success(rnp_key_is_protected(sub, &is_protected));
    assert_false(is_protected);
    assert_rnp_failure(rnp_key_unlock(primary, "wrong"));
    assert_rnp_success(rnp_key_unlock(primary, "abc"));

    // cleanup
    rnp_key_handle_destroy(primary);
    rnp_key_handle_destroy(sub);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_keygen_json_pair_dsa_elg)
{
    rnp_ffi_t ffi = NULL;
    char *    results = NULL;
    size_t    count = 0;

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "abc"));

    // load our JSON
    auto json = file_to_str("data/test_ffi_json/generate-pair-dsa-elg.json");

    // generate the keys
    assert_rnp_success(rnp_generate_key_json(ffi, json.c_str(), &results));
    assert_non_null(results);

    // parse the results JSON
    nlohmann::ordered_json parsed_results = nlohmann::ordered_json::parse(results);
    assert_true(!parsed_results.is_null());
    rnp_buffer_destroy(results);
    results = NULL;
    // get a handle for the primary
    rnp_key_handle_t primary = NULL;
    {
        nlohmann::ordered_json *jsokey = nullptr;
        assert_int_equal(true,
                         (parsed_results.contains("primary") ?
                            (jsokey = &parsed_results["primary"], true) :
                            false));
        assert_true(!jsokey->is_null());
        nlohmann::ordered_json jsogrip;
        assert_int_equal(
          true, (jsokey->contains("grip") ? (jsogrip = (*jsokey)["grip"], true) : false));
        assert_true(!jsogrip.is_null());
        const char *grip = jsogrip.get_ref<const std::string &>().c_str();
        assert_non_null(grip);
        assert_rnp_success(rnp_locate_key(ffi, "grip", grip, &primary));
        assert_non_null(primary);
    }
    // get a handle for the sub
    rnp_key_handle_t sub = NULL;
    {
        nlohmann::ordered_json *jsokey = nullptr;
        assert_int_equal(
          true,
          (parsed_results.contains("sub") ? (jsokey = &parsed_results["sub"], true) : false));
        assert_true(!jsokey->is_null());
        nlohmann::ordered_json jsogrip;
        assert_int_equal(
          true, (jsokey->contains("grip") ? (jsogrip = (*jsokey)["grip"], true) : false));
        assert_true(!jsogrip.is_null());
        const char *grip = jsogrip.get_ref<const std::string &>().c_str();
        assert_non_null(grip);
        assert_rnp_success(rnp_locate_key(ffi, "grip", grip, &sub));
        assert_non_null(sub);
    }
    // cleanup
    /* json_object_put removed: parsed_results */

    // check the key counts
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(2, count);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(2, count);

    // check some key properties
    check_key_properties(primary, true, true, true);
    check_key_properties(sub, false, true, true);

    // check bit lengths
    uint32_t length = 0;
    assert_rnp_success(rnp_key_get_bits(primary, &length));
    assert_int_equal(length, 1024);
    assert_rnp_success(rnp_key_get_bits(sub, &length));
    assert_int_equal(length, 1536);

    // cleanup
    rnp_key_handle_destroy(primary);
    rnp_key_handle_destroy(sub);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_keygen_json_primary)
{
    rnp_ffi_t ffi = NULL;
    char *    results = NULL;
    size_t    count = 0;

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, unused_getpasscb, NULL));

    // load our JSON
    auto json = file_to_str("data/test_ffi_json/generate-primary.json");

    // generate the keys
    assert_rnp_success(rnp_generate_key_json(ffi, json.c_str(), &results));
    assert_non_null(results);

    // parse the results JSON
    nlohmann::ordered_json parsed_results = nlohmann::ordered_json::parse(results);
    assert_true(!parsed_results.is_null());
    rnp_buffer_destroy(results);
    results = NULL;
    // get a handle for the primary
    rnp_key_handle_t primary = NULL;
    {
        nlohmann::ordered_json *jsokey = nullptr;
        assert_int_equal(true,
                         (parsed_results.contains("primary") ?
                            (jsokey = &parsed_results["primary"], true) :
                            false));
        assert_true(!jsokey->is_null());
        nlohmann::ordered_json jsogrip;
        assert_int_equal(
          true, (jsokey->contains("grip") ? (jsogrip = (*jsokey)["grip"], true) : false));
        assert_true(!jsogrip.is_null());
        const char *grip = jsogrip.get_ref<const std::string &>().c_str();
        assert_non_null(grip);
        assert_rnp_success(rnp_locate_key(ffi, "grip", grip, &primary));
        assert_non_null(primary);
    }
    // cleanup
    /* json_object_put removed: parsed_results */
    parsed_results = NULL;

    // check the key counts
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(1, count);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(1, count);

    // check some key properties
    check_key_properties(primary, true, true, true);

    // cleanup
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}

/* This test generates a primary key, and then a subkey (separately).
 */
TEST_F(rnp_tests, test_ffi_keygen_json_sub)
{
    char *    results = NULL;
    size_t    count = 0;
    rnp_ffi_t ffi = NULL;

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, unused_getpasscb, NULL));

    // generate our primary key
    auto json = file_to_str("data/test_ffi_json/generate-primary.json");
    assert_rnp_success(rnp_generate_key_json(ffi, json.c_str(), &results));
    // check key counts
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(1, count);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(1, count);

    // parse the results JSON
    nlohmann::ordered_json parsed_results = nlohmann::ordered_json::parse(results);
    assert_true(!parsed_results.is_null());
    rnp_buffer_destroy(results);
    results = NULL;
    // get a handle+grip for the primary
    rnp_key_handle_t primary = NULL;
    char *           primary_grip = NULL;
    {
        nlohmann::ordered_json *jsokey = nullptr;
        assert_int_equal(true,
                         (parsed_results.contains("primary") ?
                            (jsokey = &parsed_results["primary"], true) :
                            false));
        assert_true(!jsokey->is_null());
        nlohmann::ordered_json jsogrip;
        assert_int_equal(
          true, (jsokey->contains("grip") ? (jsogrip = (*jsokey)["grip"], true) : false));
        assert_true(!jsogrip.is_null());
        primary_grip = strdup(jsogrip.get_ref<const std::string &>().c_str());
        assert_non_null(primary_grip);
        assert_rnp_success(rnp_locate_key(ffi, "grip", primary_grip, &primary));
        assert_non_null(primary);
    }
    // cleanup
    /* json_object_put removed: parsed_results */
    parsed_results = NULL;

    // load our JSON template
    json = file_to_str("data/test_ffi_json/generate-sub.json");
    // modify our JSON
    {
        // parse
        nlohmann::ordered_json jso = nlohmann::ordered_json::parse(json.c_str());
        assert_true(!jso.is_null());
        // find the relevant fields
        nlohmann::ordered_json *jsosub = nullptr;
        nlohmann::ordered_json *jsoprimary = nullptr;
        assert_true((jso.contains("sub") ? (jsosub = &jso["sub"], true) : false));
        assert_true(!jsosub->is_null());
        assert_true(
          (jsosub->contains("primary") ? (jsoprimary = &(*jsosub)["primary"], true) : false));
        assert_true(!jsoprimary->is_null());
        // replace the placeholder grip with the correct one
        jsoprimary->erase("grip");
        (*jsoprimary)["grip"] = primary_grip;
        assert_int_equal(1, jsoprimary->size());
        json = jso.dump(4);
        assert_false(json.empty());
        /* json_object_put removed: jso */
    }
    // cleanup
    rnp_buffer_destroy(primary_grip);
    primary_grip = NULL;

    // generate the subkey
    assert_rnp_success(rnp_generate_key_json(ffi, json.c_str(), &results));
    assert_non_null(results);

    // parse the results JSON
    parsed_results = nlohmann::ordered_json::parse(results);
    assert_true(!parsed_results.is_null());
    rnp_buffer_destroy(results);
    results = NULL;
    // get a handle for the sub
    rnp_key_handle_t sub = NULL;
    {
        nlohmann::ordered_json *jsokey = nullptr;
        assert_int_equal(
          true,
          (parsed_results.contains("sub") ? (jsokey = &parsed_results["sub"], true) : false));
        assert_true(!jsokey->is_null());
        nlohmann::ordered_json jsogrip;
        assert_int_equal(
          true, (jsokey->contains("grip") ? (jsogrip = (*jsokey)["grip"], true) : false));
        assert_true(!jsogrip.is_null());
        const char *grip = jsogrip.get_ref<const std::string &>().c_str();
        assert_non_null(grip);
        assert_rnp_success(rnp_locate_key(ffi, "grip", grip, &sub));
        assert_non_null(sub);
    }
    // cleanup
    /* json_object_put removed: parsed_results */
    parsed_results = NULL;

    // check the key counts
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(2, count);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(2, count);

    // check some key properties
    check_key_properties(primary, true, true, true);
    check_key_properties(sub, false, true, true);

    // check sub bit length
    uint32_t length = 0;
    assert_rnp_success(rnp_key_get_bits(sub, &length));
    assert_int_equal(length, 1024);

    // cleanup
    rnp_key_handle_destroy(primary);
    rnp_key_handle_destroy(sub);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_keygen_json_edge_cases)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* Attempt to generate with invalid parameters */
    std::string json = "";
    char *      results = NULL;
    assert_rnp_failure(rnp_generate_key_json(NULL, json.c_str(), &results));
    assert_rnp_failure(rnp_generate_key_json(ffi, NULL, &results));
    assert_rnp_failure(rnp_generate_key_json(ffi, "{ something, wrong }", &results));
    assert_rnp_failure(rnp_generate_key_json(ffi, "{ }", &results));
    assert_rnp_failure(
      rnp_generate_key_json(ffi, "{ \"primary\": { }, \"wrong\": {} }", &results));
    assert_rnp_failure(
      rnp_generate_key_json(ffi, "{ \"primary\": { }, \"PRIMARY\": { } }", &results));
    /* Duplicate keys are merged into the single object */
    assert_rnp_success(
      rnp_generate_key_json(ffi, "{ \"primary\": { }, \"primary\": { } }", &results));
    rnp_buffer_destroy(results);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    /* Generate key with an empty description */
    assert_rnp_success(rnp_generate_key_json(ffi, "{ \"priMary\": {} }", &results));
    assert_non_null(results);
    rnp_buffer_destroy(results);
    size_t count = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(count, 1);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    /* Generate with wrong preferences */
    json = file_to_str("data/test_ffi_json/generate-eddsa-wrong-prefs.json");
    assert_rnp_failure(rnp_generate_key_json(ffi, json.c_str(), &results));
    /* Generate with wrong PK algorithm */
    json = file_to_str("data/test_ffi_json/generate-bad-pk-alg.json");
    results = NULL;
    assert_rnp_failure(rnp_generate_key_json(ffi, json.c_str(), &results));
    assert_null(results);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(count, 0);
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(count, 0);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_keygen_json_expiration)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* Primary key and subkey expiration must be taken from the JSON */
    char *results = NULL;
    assert_rnp_success(
      rnp_generate_key_json(ffi,
                            "{ \"primary\": { \"type\": \"EDDSA\", \"userid\": \"exp\", "
                            "\"expiration\": 3600 }, \"sub\": { \"type\": \"ECDH\", "
                            "\"curve\": \"Curve25519\", \"expiration\": 7200 } }",
                            &results));
    rnp_buffer_destroy(results);
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "exp", &key));
    assert_non_null(key);
    uint32_t expiry = 0;
    assert_rnp_success(rnp_key_get_expiration(key, &expiry));
    assert_int_equal(expiry, 3600);
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    assert_non_null(sub);
    assert_rnp_success(rnp_key_get_expiration(sub, &expiry));
    assert_int_equal(expiry, 7200);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));

    /* Zero expiration means that key never expires */
    results = NULL;
    assert_rnp_success(rnp_generate_key_json(
      ffi,
      "{ \"primary\": { \"type\": \"EDDSA\", \"userid\": \"noexp\", \"expiration\": 0 } }",
      &results));
    rnp_buffer_destroy(results);
    assert_rnp_success(rnp_locate_key(ffi, "userid", "noexp", &key));
    assert_non_null(key);
    expiry = 1;
    assert_rnp_success(rnp_key_get_expiration(key, &expiry));
    assert_int_equal(expiry, 0);
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));

    /* Expiration which doesn't fit 32 bits must be rejected */
    results = NULL;
    assert_rnp_failure(rnp_generate_key_json(
      ffi, "{ \"primary\": { \"type\": \"EDDSA\", \"expiration\": 4294967296 } }", &results));
    assert_null(results);
    size_t count = 0;
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(count, 0);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_generate_misc)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_failure(rnp_ffi_set_key_provider(NULL, unused_getkeycb, NULL));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));

    /* make sure we do not leak key handle and do not access NULL */
    assert_rnp_success(rnp_generate_key_rsa(ffi, 1024, 1024, "rsa", NULL, NULL));

    /* make sure we do not leak password on failed key generation */
    rnp_key_handle_t key = NULL;
    assert_rnp_failure(rnp_generate_key_rsa(ffi, 768, 2048, "rsa_768", "password", &key));
    assert_rnp_failure(rnp_generate_key_rsa(ffi, 1024, 768, "rsa_768", "password", &key));

    /* make sure we behave correctly and do not leak data on wrong parameters to _generate_ex
     * function */
    assert_rnp_failure(rnp_generate_key_ex(
      ffi, "RSA", "RSA", 1024, 1024, "Curve", NULL, "userid", "password", &key));
    assert_rnp_failure(rnp_generate_key_ex(
      ffi, "RSA", "RSA", 1024, 1024, "Curve", NULL, NULL, "password", &key));
    assert_rnp_failure(rnp_generate_key_ex(
      ffi, "RSA", "RSA", 1024, 768, NULL, "Curve", NULL, "password", &key));
    assert_rnp_failure(rnp_generate_key_ex(
      ffi, "ECDSA", "ECDH", 1024, 0, "Unknown", "Curve", NULL, NULL, &key));
    assert_rnp_failure(rnp_generate_key_ex(
      ffi, "ECDSA", "ECDH", 0, 1024, "Unknown", "Curve", NULL, "password", &key));

    /* generate RSA-RSA key without password */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "abc"));
    assert_rnp_success(rnp_generate_key_rsa(ffi, 1024, 1024, "rsa_1024", NULL, &key));
    assert_non_null(key);
    bool locked = false;
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_false(locked);
    /* check key and subkey flags */
    bool flag = false;
    assert_rnp_success(rnp_key_allows_usage(key, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "certify", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "encrypt", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "authenticate", &flag));
    assert_false(flag);
    uint32_t expiration = 0;
    assert_rnp_success(rnp_key_get_expiration(key, &expiration));
    assert_int_equal(expiration, 2 * 365 * 24 * 60 * 60);
    uint32_t creation = 0;
    assert_rnp_success(rnp_key_get_creation(key, &creation));
    uint32_t till = 0;
    assert_rnp_success(rnp_key_valid_till(key, &till));
    assert_int_equal(till, creation + expiration);
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    expiration = 0;
    assert_rnp_success(rnp_key_get_expiration(subkey, &expiration));
    assert_int_equal(expiration, 2 * 365 * 24 * 60 * 60);
    creation = 0;
    assert_rnp_success(rnp_key_get_creation(key, &creation));
    till = 0;
    assert_rnp_success(rnp_key_valid_till(key, &till));
    assert_int_equal(till, creation + expiration);
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_key_handle_destroy(subkey));
    /* generate encrypted RSA-RSA key */
    assert_rnp_success(rnp_generate_key_rsa(ffi, 1024, 1024, "rsa_1024", "123", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_true(locked);
    /* make sure it can be unlocked with correct password */
    assert_rnp_success(rnp_key_unlock(key, "123"));
    /* do the same for subkey */
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_key_is_locked(subkey, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_unlock(subkey, "123"));
    /* cleanup */
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_key_handle_destroy(subkey));
    /* generate encrypted RSA key (primary only) */
    key = NULL;
    assert_rnp_success(
      rnp_generate_key_ex(ffi, "RSA", NULL, 1024, 0, NULL, NULL, "rsa_1024", "123", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_true(locked);
    bool prot = false;
    assert_rnp_success(rnp_key_is_protected(key, &prot));
    assert_true(prot);
    /* cleanup */
    rnp_key_handle_destroy(key);
    /* generate key with signing subkey using rnp_generate_key_ex() */
    key = NULL;
    subkey = NULL;
    flag = false;
    assert_rnp_success(rnp_generate_key_ex(
      ffi, "ECDSA", "ECDSA", 0, 0, "secp256k1", "NIST P-256", "ex_sign", NULL, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_false(flag);
    rnp_key_handle_destroy(subkey);
    rnp_key_handle_destroy(key);

    /* generate key with signing subkey */
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "secp256k1"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "ecdsa_ecdsa"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "certify"));
    assert_rnp_success(rnp_op_generate_set_expiration(op, 0));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));
    rnp_op_generate_destroy(op);
    char *keyid = NULL;
    assert_rnp_success(rnp_key_get_keyid(primary, &keyid));

    rnp_op_generate_t subop = NULL;
    assert_rnp_failure(rnp_op_generate_subkey_create(NULL, ffi, primary, "ECDSA"));
    assert_rnp_failure(rnp_op_generate_subkey_create(&subop, NULL, primary, "ECDSA"));
    assert_rnp_failure(rnp_op_generate_subkey_create(&subop, ffi, NULL, "ECDSA"));
    assert_rnp_failure(rnp_op_generate_subkey_create(&subop, ffi, primary, NULL));
    assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, primary, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(subop, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_add_usage(subop, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(subop, "certify"));
    assert_rnp_success(rnp_op_generate_set_expiration(subop, 0));
    assert_rnp_success(rnp_op_generate_execute(subop));
    assert_rnp_success(rnp_op_generate_get_key(subop, &subkey));
    rnp_op_generate_destroy(subop);
    char *subid = NULL;
    assert_rnp_success(rnp_key_get_keyid(subkey, &subid));

    rnp_output_t output = NULL;
    rnp_output_to_memory(&output, 0);
    assert_rnp_failure(rnp_key_export(NULL, output, RNP_KEY_EXPORT_PUBLIC));
    assert_rnp_failure(rnp_key_export(primary, NULL, RNP_KEY_EXPORT_PUBLIC));
    assert_rnp_failure(rnp_key_export(primary, output, 0));
    assert_rnp_failure(
      rnp_key_export(primary, output, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SECRET));
    assert_rnp_failure(rnp_key_export(primary, output, 0x77));

    assert_rnp_success(
      rnp_key_export(primary,
                     output,
                     RNP_KEY_EXPORT_ARMORED | RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS));
    rnp_key_handle_destroy(primary);
    rnp_key_handle_destroy(subkey);
    uint8_t *buf = NULL;
    size_t   len = 0;
    rnp_output_memory_get_buf(output, &buf, &len, false);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(import_pub_keys(ffi, buf, len));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", keyid, &primary));
    assert_non_null(primary);
    assert_true(primary->pub->valid());
    bool valid = false;
    assert_rnp_failure(rnp_key_is_valid(primary, NULL));
    assert_rnp_failure(rnp_key_is_valid(NULL, &valid));
    assert_rnp_success(rnp_key_is_valid(primary, &valid));
    assert_true(valid);
    till = 0;
    assert_rnp_failure(rnp_key_valid_till(primary, NULL));
    assert_rnp_failure(rnp_key_valid_till(NULL, &till));
    assert_rnp_success(rnp_key_valid_till(primary, &till));
    assert_int_equal(till, 0xffffffff);
    uint64_t till64 = 0;
    assert_rnp_failure(rnp_key_valid_till64(primary, NULL));
    assert_rnp_failure(rnp_key_valid_till64(NULL, &till64));
    assert_rnp_success(rnp_key_valid_till64(primary, &till64));
    assert_int_equal(till64, UINT64_MAX);
    rnp_key_handle_destroy(primary);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", subid, &subkey));
    assert_non_null(subkey);
    assert_true(subkey->pub->valid());
    valid = false;
    assert_rnp_success(rnp_key_is_valid(subkey, &valid));
    assert_true(valid);
    till = 0;
    assert_rnp_success(rnp_key_valid_till(subkey, &till));
    assert_int_equal(till, 0xffffffff);
    assert_rnp_success(rnp_key_valid_till64(subkey, &till64));
    assert_int_equal(till64, UINT64_MAX);
    rnp_key_handle_destroy(subkey);
    rnp_buffer_destroy(keyid);
    rnp_buffer_destroy(subid);
    rnp_output_destroy(output);

    /* cleanup */
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_sec_key_offline_operations)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* generate subkey for offline secret key */
    assert_true(import_all_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-1-subs.pgp"));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    rnp_op_generate_t subop = NULL;
    assert_rnp_failure(rnp_op_generate_subkey_create(&subop, ffi, primary, "ECDSA"));
    /* unlock/unprotect offline secret key */
    assert_rnp_failure(rnp_key_unlock(primary, "password"));
    assert_rnp_failure(rnp_key_unprotect(primary, "password"));
    /* add userid */
    assert_int_equal(rnp_key_add_uid(primary, "new_uid", "SHA256", 2147317200, 0x00, false),
                     RNP_ERROR_NO_SUITABLE_KEY);
    rnp_key_handle_destroy(primary);
    /* generate subkey for offline secret key on card */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(import_all_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-2-card.pgp"));
    primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    subop = NULL;
    assert_rnp_failure(rnp_op_generate_subkey_create(&subop, ffi, primary, "ECDSA"));
    rnp_key_handle_destroy(primary);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_generate_rsa)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    /* make sure we fail to generate too small and too large keys/subkeys */
    rnp_key_handle_t key = NULL;
    assert_rnp_failure(rnp_generate_key_rsa(ffi, 768, 2048, "rsa_768", NULL, &key));
    assert_rnp_failure(rnp_generate_key_rsa(ffi, 1024, 768, "rsa_768", NULL, &key));
    assert_rnp_failure(rnp_generate_key_rsa(ffi, 20480, 1024, "rsa_20480", NULL, &key));
    assert_rnp_failure(rnp_generate_key_rsa(ffi, 1024, 20480, "rsa_20480", NULL, &key));
    /* generate RSA-RSA key */
    assert_rnp_success(rnp_generate_key_rsa(ffi, 1024, 2048, "rsa_1024", NULL, &key));
    assert_non_null(key);
    /* check properties of the generated key */
    bool boolres = false;
    assert_rnp_success(rnp_key_is_primary(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_public(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(key, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(key, &boolres));
    assert_false(boolres);
    /* algorithm */
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(key, &alg));
    assert_int_equal(strcasecmp(alg, "RSA"), 0);
    rnp_buffer_destroy(alg);
    /* key bits */
    uint32_t bits = 0;
    assert_rnp_failure(rnp_key_get_bits(key, NULL));
    assert_rnp_success(rnp_key_get_bits(key, &bits));
    assert_int_equal(bits, 1024);
    assert_rnp_failure(rnp_key_get_dsa_qbits(key, &bits));
    /* key flags */
    bool flag = false;
    assert_rnp_success(rnp_key_allows_usage(key, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "certify", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "encrypt", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "authenticate", &flag));
    assert_false(flag);
    /* curve - must fail */
    char *curve = NULL;
    assert_rnp_failure(rnp_key_get_curve(key, NULL));
    assert_rnp_failure(rnp_key_get_curve(key, &curve));
    assert_null(curve);
    /* user ids */
    size_t uids = 0;
    char * uid = NULL;
    assert_rnp_success(rnp_key_get_uid_count(key, &uids));
    assert_int_equal(uids, 1);
    assert_rnp_failure(rnp_key_get_uid_at(key, 1, &uid));
    assert_null(uid);
    assert_rnp_failure(rnp_key_get_uid_at(NULL, 0, &uid));
    assert_rnp_failure(rnp_key_get_uid_at(key, 0, NULL));
    assert_rnp_success(rnp_key_get_uid_at(key, 0, &uid));
    assert_string_equal(uid, "rsa_1024");
    rnp_buffer_destroy(uid);
    /* subkey */
    size_t subkeys = 0;
    assert_rnp_failure(rnp_key_get_subkey_count(key, NULL));
    assert_rnp_success(rnp_key_get_subkey_count(key, &subkeys));
    assert_int_equal(subkeys, 1);
    rnp_key_handle_t subkey = NULL;
    assert_rnp_failure(rnp_key_get_subkey_at(key, 1, &subkey));
    assert_rnp_failure(rnp_key_get_subkey_at(key, 0, NULL));
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &subkey));
    /* check properties of the generated subkey */
    assert_rnp_success(rnp_key_is_primary(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_have_public(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(subkey, &boolres));
    assert_false(boolres);
    /* algorithm */
    assert_rnp_success(rnp_key_get_alg(subkey, &alg));
    assert_int_equal(strcasecmp(alg, "RSA"), 0);
    rnp_buffer_destroy(alg);
    /* key bits */
    assert_rnp_success(rnp_key_get_bits(subkey, &bits));
    assert_int_equal(bits, 2048);
    /* subkey flags */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    /* cleanup */
    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* generate RSA key without the subkey */
    assert_rnp_success(rnp_generate_key_rsa(ffi, 1024, 0, "rsa_1024", NULL, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_get_subkey_count(key, &subkeys));
    assert_int_equal(subkeys, 0);
    /* cleanup */
    assert_rnp_success(rnp_key_handle_destroy(key));
    /* generate RSA keypair with default sizes */
    assert_rnp_success(rnp_generate_key_ex(
      ffi, RNP_ALGNAME_RSA, RNP_ALGNAME_RSA, 0, 0, NULL, NULL, "rsa_default", NULL, &key));
    assert_rnp_success(rnp_key_get_bits(key, &bits));
    assert_int_equal(bits, 3072);
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &subkey));
    assert_rnp_success(rnp_key_get_bits(subkey, &bits));
    assert_int_equal(bits, 3072);
    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_key_generate_dsa)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    /* try to generate keys with invalid sizes */
    rnp_key_handle_t key = NULL;
    assert_rnp_failure(rnp_generate_key_dsa_eg(ffi, 768, 2048, "dsa_768", NULL, &key));
    assert_rnp_failure(rnp_generate_key_dsa_eg(ffi, 1024, 768, "dsa_768", NULL, &key));
    assert_rnp_failure(rnp_generate_key_dsa_eg(ffi, 4096, 1024, "dsa_20480", NULL, &key));
    assert_rnp_failure(rnp_generate_key_dsa_eg(ffi, 1024, 20480, "dsa_20480", NULL, &key));
    /* generate DSA-ElGamal keypair */
    assert_rnp_success(rnp_generate_key_dsa_eg(ffi, 1024, 1024, "dsa_1024", NULL, &key));
    assert_non_null(key);
    /* check properties of the generated key */
    bool boolres = false;
    assert_rnp_success(rnp_key_is_primary(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_public(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(key, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(key, &boolres));
    assert_false(boolres);
    /* algorithm */
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(key, &alg));
    assert_int_equal(strcasecmp(alg, "DSA"), 0);
    rnp_buffer_destroy(alg);
    /* key bits */
    uint32_t bits = 0;
    assert_rnp_success(rnp_key_get_bits(key, &bits));
    assert_int_equal(bits, 1024);
    assert_rnp_success(rnp_key_get_dsa_qbits(key, &bits));
    assert_int_equal(bits, 160);
    /* key flags */
    bool flag = false;
    assert_rnp_success(rnp_key_allows_usage(key, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "certify", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "encrypt", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "authenticate", &flag));
    assert_false(flag);
    /* user ids */
    size_t uids = 0;
    char * uid = NULL;
    assert_rnp_success(rnp_key_get_uid_count(key, &uids));
    assert_int_equal(uids, 1);
    assert_rnp_success(rnp_key_get_uid_at(key, 0, &uid));
    assert_string_equal(uid, "dsa_1024");
    rnp_buffer_destroy(uid);
    /* subkey */
    size_t subkeys = 0;
    assert_rnp_success(rnp_key_get_subkey_count(key, &subkeys));
    assert_int_equal(subkeys, 1);
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &subkey));
    /* check properties of the generated subkey */
    assert_rnp_success(rnp_key_is_primary(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_have_public(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(subkey, &boolres));
    assert_false(boolres);
    /* algorithm */
    assert_rnp_success(rnp_key_get_alg(subkey, &alg));
    assert_int_equal(strcasecmp(alg, "ELGAMAL"), 0);
    rnp_buffer_destroy(alg);
    /* key bits */
    assert_rnp_success(rnp_key_get_bits(subkey, &bits));
    assert_int_equal(bits, 1024);
    /* subkey flags */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    /* cleanup */
    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* generate DSA key without the subkey */
    assert_rnp_success(rnp_generate_key_dsa_eg(ffi, 1024, 0, "dsa_1024", NULL, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_get_subkey_count(key, &subkeys));
    assert_int_equal(subkeys, 0);
    /* make sure we fail to generate 4096-bit DSA key */
    assert_rnp_failure(rnp_generate_key_dsa_eg(ffi, 4096, 0, "dsa_4096", NULL, &key));
    /* cleanup */
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_key_generate_ecdsa)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    /* try to generate key with invalid curve */
    rnp_key_handle_t key = NULL;
    assert_rnp_failure(rnp_generate_key_ec(ffi, "curve_wrong", "wrong", NULL, &key));
    assert_null(key);
    /* generate secp256k1 key */
    assert_rnp_success(rnp_generate_key_ec(ffi, "secp256k1", "ec_256k1", NULL, &key));
    assert_non_null(key);
    /* check properties of the generated key */
    bool boolres = false;
    assert_rnp_success(rnp_key_is_primary(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_public(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(key, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(key, &boolres));
    assert_false(boolres);
    /* algorithm */
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(key, &alg));
    assert_int_equal(strcasecmp(alg, "ECDSA"), 0);
    rnp_buffer_destroy(alg);
    /* key bits */
    uint32_t bits = 0;
    assert_rnp_success(rnp_key_get_bits(key, &bits));
    assert_int_equal(bits, 256);
    assert_rnp_failure(rnp_key_get_dsa_qbits(key, &bits));
    /* curve */
    char *curve = NULL;
    assert_rnp_failure(rnp_key_get_curve(key, NULL));
    assert_rnp_success(rnp_key_get_curve(key, &curve));
    assert_int_equal(strcasecmp(curve, "secp256k1"), 0);
    rnp_buffer_destroy(curve);
    /* key flags */
    bool flag = false;
    assert_rnp_success(rnp_key_allows_usage(key, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "certify", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "encrypt", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "authenticate", &flag));
    assert_false(flag);
    /* user ids */
    size_t uids = 0;
    char * uid = NULL;
    assert_rnp_success(rnp_key_get_uid_count(key, &uids));
    assert_int_equal(uids, 1);
    assert_rnp_success(rnp_key_get_uid_at(key, 0, &uid));
    assert_string_equal(uid, "ec_256k1");
    rnp_buffer_destroy(uid);
    /* subkey */
    size_t subkeys = 0;
    assert_rnp_success(rnp_key_get_subkey_count(key, &subkeys));
    assert_int_equal(subkeys, 1);
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &subkey));
    /* check properties of the generated subkey */
    assert_rnp_success(rnp_key_is_primary(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_have_public(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(subkey, &boolres));
    assert_false(boolres);
    /* algorithm */
    assert_rnp_success(rnp_key_get_alg(subkey, &alg));
    assert_int_equal(strcasecmp(alg, "ECDH"), 0);
    rnp_buffer_destroy(alg);
    /* bits */
    assert_rnp_success(rnp_key_get_bits(subkey, &bits));
    assert_int_equal(bits, 256);
    /* curve */
    curve = NULL;
    assert_rnp_success(rnp_key_get_curve(subkey, &curve));
    assert_int_equal(strcasecmp(curve, "secp256k1"), 0);
    rnp_buffer_destroy(curve);
    /* subkey flags */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);

    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_key_generate_eddsa)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    /* generate key with subkey */
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_generate_key_25519(ffi, "eddsa_25519", NULL, &key));
    assert_non_null(key);
    /* check properties of the generated key */
    bool boolres = false;
    assert_rnp_success(rnp_key_is_primary(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_public(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(key, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(key, &boolres));
    assert_false(boolres);
    /* algorithm */
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(key, &alg));
    assert_int_equal(strcasecmp(alg, "EDDSA"), 0);
    rnp_buffer_destroy(alg);
    /* key bits */
    uint32_t bits = 0;
    assert_rnp_success(rnp_key_get_bits(key, &bits));
    assert_int_equal(bits, 255);
    /* curve */
    char *curve = NULL;
    assert_rnp_success(rnp_key_get_curve(key, &curve));
    assert_int_equal(strcasecmp(curve, "ed25519"), 0);
    rnp_buffer_destroy(curve);
    /* key flags */
    bool flag = false;
    assert_rnp_success(rnp_key_allows_usage(key, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "certify", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "encrypt", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "authenticate", &flag));
    assert_false(flag);
    /* user ids */
    size_t uids = 0;
    char * uid = NULL;
    assert_rnp_success(rnp_key_get_uid_count(key, &uids));
    assert_int_equal(uids, 1);
    assert_rnp_success(rnp_key_get_uid_at(key, 0, &uid));
    assert_string_equal(uid, "eddsa_25519");
    rnp_buffer_destroy(uid);
    /* subkey */
    size_t subkeys = 0;
    assert_rnp_success(rnp_key_get_subkey_count(key, &subkeys));
    assert_int_equal(subkeys, 1);
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &subkey));
    /* check properties of the generated subkey */
    assert_rnp_success(rnp_key_is_primary(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_have_public(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(subkey, &boolres));
    assert_false(boolres);
    /* algorithm */
    assert_rnp_success(rnp_key_get_alg(subkey, &alg));
    assert_int_equal(strcasecmp(alg, "ECDH"), 0);
    rnp_buffer_destroy(alg);
    /* key bits */
    assert_rnp_success(rnp_key_get_bits(subkey, &bits));
    assert_int_equal(bits, 255);
    /* curve */
    curve = NULL;
    assert_rnp_success(rnp_key_get_curve(subkey, &curve));
    assert_int_equal(strcasecmp(curve, "Curve25519"), 0);
    rnp_buffer_destroy(curve);
    /* subkey flags */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);

    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_key_generate_sm2)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));

    /* generate sm2 key */
    rnp_key_handle_t key = NULL;
    if (!sm2_enabled()) {
        assert_rnp_failure(rnp_generate_key_sm2(ffi, "sm2", NULL, &key));
        assert_rnp_success(rnp_ffi_destroy(ffi));
        return;
    }
    assert_rnp_success(rnp_generate_key_sm2(ffi, "sm2", NULL, &key));
    assert_non_null(key);
    /* check properties of the generated key */
    bool boolres = false;
    assert_rnp_success(rnp_key_is_primary(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_public(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(key, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(key, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(key, &boolres));
    assert_false(boolres);
    /* algorithm */
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(key, &alg));
    assert_int_equal(strcasecmp(alg, "SM2"), 0);
    rnp_buffer_destroy(alg);
    /* key bits */
    uint32_t bits = 0;
    assert_rnp_success(rnp_key_get_bits(key, &bits));
    assert_int_equal(bits, 256);
    /* curve */
    char *curve = NULL;
    assert_rnp_success(rnp_key_get_curve(key, &curve));
    assert_int_equal(strcasecmp(curve, "SM2 P-256"), 0);
    rnp_buffer_destroy(curve);
    /* key flags */
    bool flag = false;
    assert_rnp_success(rnp_key_allows_usage(key, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "certify", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "encrypt", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "authenticate", &flag));
    assert_false(flag);
    /* user ids */
    size_t uids = 0;
    char * uid = NULL;
    assert_rnp_success(rnp_key_get_uid_count(key, &uids));
    assert_int_equal(uids, 1);
    assert_rnp_success(rnp_key_get_uid_at(key, 0, &uid));
    assert_string_equal(uid, "sm2");
    rnp_buffer_destroy(uid);
    /* subkey */
    size_t subkeys = 0;
    assert_rnp_success(rnp_key_get_subkey_count(key, &subkeys));
    assert_int_equal(subkeys, 1);
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &subkey));
    /* check properties of the generated subkey */
    assert_rnp_success(rnp_key_is_primary(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_have_public(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_have_secret(subkey, &boolres));
    assert_true(boolres);
    assert_rnp_success(rnp_key_is_protected(subkey, &boolres));
    assert_false(boolres);
    assert_rnp_success(rnp_key_is_locked(subkey, &boolres));
    assert_false(boolres);
    /* algorithm */
    assert_rnp_success(rnp_key_get_alg(subkey, &alg));
    assert_int_equal(strcasecmp(alg, "SM2"), 0);
    rnp_buffer_destroy(alg);
    /* key bits */
    assert_rnp_success(rnp_key_get_bits(subkey, &bits));
    assert_int_equal(bits, 256);
    /* curve */
    curve = NULL;
    assert_rnp_success(rnp_key_get_curve(subkey, &curve));
    assert_int_equal(strcasecmp(curve, "SM2 P-256"), 0);
    rnp_buffer_destroy(curve);
    /* subkey flags */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);

    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_key_generate_ex)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "123"));

    /* Generate RSA key with misc options set */
    rnp_op_generate_t keygen = NULL;
    assert_rnp_success(rnp_op_generate_create(&keygen, ffi, "RSA"));
    assert_rnp_failure(rnp_op_generate_set_bits(NULL, 1024));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_failure(rnp_op_generate_set_dsa_qbits(keygen, 256));
    /* key usage */
    assert_rnp_success(rnp_op_generate_clear_usage(keygen));
    assert_rnp_failure(rnp_op_generate_add_usage(keygen, "usage"));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "encrypt"));
    /* preferred ciphers */
    assert_rnp_success(rnp_op_generate_clear_pref_ciphers(keygen));
    assert_rnp_failure(rnp_op_generate_add_pref_cipher(keygen, "unknown"));
    assert_true(!rnp_op_generate_add_pref_cipher(keygen, "BLOWFISH") == blowfish_enabled());
    assert_rnp_success(rnp_op_generate_clear_pref_ciphers(keygen));
    assert_rnp_success(rnp_op_generate_add_pref_cipher(keygen, "CAMELLIA256"));
    assert_rnp_success(rnp_op_generate_add_pref_cipher(keygen, "AES256"));
    /* preferred compression algorithms */
    assert_rnp_success(rnp_op_generate_clear_pref_compression(keygen));
    assert_rnp_failure(rnp_op_generate_add_pref_compression(keygen, "unknown"));
    assert_rnp_success(rnp_op_generate_add_pref_compression(keygen, "zlib"));
    assert_rnp_success(rnp_op_generate_clear_pref_compression(keygen));
    assert_rnp_success(rnp_op_generate_add_pref_compression(keygen, "zip"));
    assert_rnp_success(rnp_op_generate_add_pref_compression(keygen, "zlib"));
    /* preferred hash algorithms */
    assert_rnp_success(rnp_op_generate_clear_pref_hashes(keygen));
    assert_rnp_failure(rnp_op_generate_add_pref_hash(keygen, "unknown"));
    assert_rnp_success(rnp_op_generate_add_pref_hash(keygen, "SHA1"));
    assert_rnp_success(rnp_op_generate_clear_pref_hashes(keygen));
    assert_rnp_success(rnp_op_generate_add_pref_hash(keygen, "SHA512"));
    assert_rnp_success(rnp_op_generate_add_pref_hash(keygen, "SHA256"));
    /* key expiration */
    assert_rnp_success(rnp_op_generate_set_expiration(keygen, 60 * 60 * 24 * 100));
    assert_rnp_success(rnp_op_generate_set_expiration(keygen, 60 * 60 * 24 * 300));
    /* preferred key server */
    assert_rnp_success(rnp_op_generate_set_pref_keyserver(keygen, NULL));
    assert_rnp_success(rnp_op_generate_set_pref_keyserver(keygen, "hkp://first.server/"));
    assert_rnp_success(rnp_op_generate_set_pref_keyserver(keygen, "hkp://second.server/"));
    /* user id */
    assert_rnp_failure(rnp_op_generate_set_userid(keygen, NULL));
    assert_rnp_success(rnp_op_generate_set_userid(keygen, "userid_cleared"));
    assert_rnp_success(rnp_op_generate_set_userid(keygen, "userid"));
    /* protection */
    assert_rnp_failure(rnp_op_generate_set_protection_cipher(keygen, NULL));
    assert_rnp_failure(rnp_op_generate_set_protection_cipher(keygen, "unknown"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES256"));
    assert_rnp_failure(rnp_op_generate_set_protection_hash(keygen, NULL));
    assert_rnp_failure(rnp_op_generate_set_protection_hash(keygen, "unknown"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA256"));
    assert_rnp_success(rnp_op_generate_set_protection_iterations(keygen, 65536));
    assert_rnp_failure(rnp_op_generate_set_protection_mode(keygen, NULL));
    assert_rnp_failure(rnp_op_generate_set_protection_mode(keygen, "unknown"));
    assert_rnp_success(rnp_op_generate_set_protection_mode(keygen, "cfb"));
    /* now execute keygen operation */
    assert_rnp_success(rnp_op_generate_set_protection_password(keygen, "123"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* now check key usage */
    bool flag = false;
    assert_rnp_success(rnp_key_allows_usage(key, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(key, "authenticate", &flag));
    assert_false(flag);
    /* check key creation and expiration */
    uint32_t create = 0;
    assert_rnp_success(rnp_key_get_creation(key, &create));
    assert_true((create != 0) && (create <= time(NULL)));
    uint32_t expiry = 0;
    assert_rnp_success(rnp_key_get_expiration(key, &expiry));
    assert_true(expiry == 60 * 60 * 24 * 300);
    uint32_t till = 0;
    assert_rnp_success(rnp_key_valid_till(key, &till));
    assert_int_equal(till, create + expiry);
    /* check whether key is encrypted */
    assert_rnp_success(rnp_key_is_protected(key, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_is_locked(key, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_unlock(key, "123"));
    assert_rnp_success(rnp_key_is_locked(key, &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_lock(key));

    /* generate DSA subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "DSA"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1536));
    assert_rnp_success(rnp_op_generate_set_dsa_qbits(keygen, 224));
    /* key flags */
    assert_rnp_failure(rnp_op_generate_add_usage(keygen, "encrypt"));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "certify"));
    /* these should not work for subkey */
    assert_rnp_failure(rnp_op_generate_clear_pref_ciphers(keygen));
    assert_rnp_failure(rnp_op_generate_add_pref_cipher(keygen, "AES256"));
    assert_rnp_failure(rnp_op_generate_clear_pref_compression(keygen));
    assert_rnp_failure(rnp_op_generate_add_pref_compression(keygen, "zlib"));
    assert_rnp_failure(rnp_op_generate_clear_pref_hashes(keygen));
    assert_rnp_failure(rnp_op_generate_add_pref_hash(keygen, "unknown"));
    assert_rnp_failure(rnp_op_generate_set_pref_keyserver(keygen, "hkp://first.server/"));
    assert_rnp_failure(rnp_op_generate_set_userid(keygen, "userid"));
    /* key expiration */
    assert_rnp_success(rnp_op_generate_set_expiration(keygen, 60 * 60 * 24 * 300));
    /* key protection */
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES256"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA256"));
    assert_rnp_success(rnp_op_generate_set_protection_iterations(keygen, 65536));
    assert_rnp_success(rnp_op_generate_set_protection_password(keygen, "123"));
    /* now generate the subkey */
    assert_rnp_success(rnp_op_generate_execute(keygen));
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* now check subkey usage */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    /* check subkey creation and expiration */
    create = 0;
    assert_rnp_success(rnp_key_get_creation(subkey, &create));
    assert_true((create != 0) && (create <= time(NULL)));
    expiry = 0;
    assert_rnp_success(rnp_key_get_expiration(subkey, &expiry));
    assert_true(expiry == 60 * 60 * 24 * 300);
    /* check whether subkey is encrypted */
    assert_rnp_success(rnp_key_is_protected(subkey, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_is_locked(subkey, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_unlock(subkey, "123"));
    assert_rnp_success(rnp_key_is_locked(subkey, &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_lock(subkey));
    /* destroy key handle */
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* generate RSA sign/encrypt subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "encrypt"));
    assert_rnp_success(rnp_op_generate_set_expiration(keygen, 0));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    /* set bits for iterations instead of exact iterations number */
    assert_rnp_success(rnp_op_generate_set_protection_iterations(keygen, 12));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* now check subkey usage */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    /* check whether subkey is encrypted - it should not */
    assert_rnp_success(rnp_key_is_protected(subkey, &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* generate ElGamal subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ELGAMAL"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_failure(rnp_op_generate_add_usage(keygen, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "encrypt"));
    assert_rnp_success(rnp_op_generate_set_expiration(keygen, 0));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* now check subkey usage */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* generate ECDSA subkeys for each curve */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    assert_rnp_failure(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_failure(rnp_op_generate_set_dsa_qbits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "sign"));
    assert_rnp_failure(rnp_op_generate_add_usage(keygen, "encrypt"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* now check subkey usage */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "NIST P-384"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "NIST P-521"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    if (brainpool_enabled()) {
        assert_rnp_success(rnp_op_generate_set_curve(keygen, "brainpoolP256r1"));
        assert_rnp_success(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_op_generate_destroy(keygen));
        assert_rnp_success(rnp_key_handle_destroy(subkey));
    } else {
        assert_rnp_failure(rnp_op_generate_set_curve(keygen, "brainpoolP256r1"));
        assert_rnp_failure(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_destroy(keygen));
    }

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    if (brainpool_enabled()) {
        assert_rnp_success(rnp_op_generate_set_curve(keygen, "brainpoolP384r1"));
        assert_rnp_success(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_op_generate_destroy(keygen));
        assert_rnp_success(rnp_key_handle_destroy(subkey));
    } else {
        assert_rnp_failure(rnp_op_generate_set_curve(keygen, "brainpoolP384r1"));
        assert_rnp_failure(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_destroy(keygen));
    }

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    if (brainpool_enabled()) {
        assert_rnp_success(rnp_op_generate_set_curve(keygen, "brainpoolP512r1"));
        assert_rnp_success(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_op_generate_destroy(keygen));
        assert_rnp_success(rnp_key_handle_destroy(subkey));
    } else {
        assert_rnp_failure(rnp_op_generate_set_curve(keygen, "brainpoolP512r1"));
        assert_rnp_failure(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_destroy(keygen));
    }

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "secp256k1"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* These curves will not work with ECDSA*/
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "Ed25519"));
    assert_rnp_failure(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_destroy(keygen));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "Curve25519"));
    assert_rnp_failure(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_destroy(keygen));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDSA"));
    if (!sm2_enabled()) {
        assert_rnp_failure(rnp_op_generate_set_curve(keygen, "SM2 P-256"));
    } else {
        assert_rnp_success(rnp_op_generate_set_curve(keygen, "SM2 P-256"));
        assert_rnp_failure(rnp_op_generate_execute(keygen));
    }
    assert_rnp_success(rnp_op_generate_destroy(keygen));

    /* Add EDDSA subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "EDDSA"));
    assert_rnp_failure(rnp_op_generate_set_curve(keygen, "secp256k1"));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "sign"));
    assert_rnp_failure(rnp_op_generate_add_usage(keygen, "encrypt"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* now check subkey usage */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* Add ECDH subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "NIST P-256"));
    assert_rnp_failure(rnp_op_generate_add_usage(keygen, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "encrypt"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* now check subkey usage */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* Add ECDH x25519 subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "Curve25519"));
    assert_rnp_failure(rnp_op_generate_add_usage(keygen, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(keygen, "encrypt"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* now check subkey usage */
    assert_rnp_success(rnp_key_allows_usage(subkey, "sign", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "certify", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "encrypt", &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_allows_usage(subkey, "authenticate", &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* Add SM2 subkey */
    if (!sm2_enabled()) {
        keygen = NULL;
        assert_rnp_failure(rnp_op_generate_subkey_create(&keygen, ffi, key, "SM2"));
    } else {
        assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "SM2"));
        assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "AES128"));
        assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "SHA1"));
        assert_rnp_success(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_key_handle_destroy(subkey));
    }
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_key_generate_expiry_32bit)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "123"));

    /* Generate RSA key with creation + expiration > 32 bit */
    rnp_op_generate_t keygen = NULL;
    assert_rnp_success(rnp_op_generate_create(&keygen, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    /* key expiration */
    assert_rnp_success(rnp_op_generate_set_expiration(keygen, UINT32_MAX));
    /* now execute keygen operation */
    assert_rnp_success(rnp_op_generate_set_protection_password(keygen, "123"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* check key creation and expiration */
    uint32_t create = 0;
    assert_rnp_success(rnp_key_get_creation(key, &create));
    assert_true((create != 0) && (create <= time(NULL)));
    uint32_t expiry = 0;
    assert_rnp_success(rnp_key_get_expiration(key, &expiry));
    assert_true(expiry == UINT32_MAX);
    uint32_t till = 0;
    assert_rnp_success(rnp_key_valid_till(key, &till));
    assert_int_equal(till, UINT32_MAX - 1);
    uint64_t till64 = 0;
    assert_rnp_success(rnp_key_valid_till64(key, &till64));
    assert_int_equal(till64, (uint64_t) create + expiry);
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* Load key with creation + expiration == UINT32_MAX */
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/key-create-expiry-32bit.asc"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "60eac9ddf0d9ac9f", &key));
    /* check key creation and expiration */
    create = 0;
    assert_rnp_success(rnp_key_get_creation(key, &create));
    assert_int_equal(create, 1619611313);
    expiry = 0;
    assert_rnp_success(rnp_key_get_expiration(key, &expiry));
    assert_true(expiry == UINT32_MAX - create);
    till = 0;
    assert_rnp_success(rnp_key_valid_till(key, &till));
    assert_int_equal(till, UINT32_MAX - 1);
    till64 = 0;
    assert_rnp_success(rnp_key_valid_till64(key, &till64));
    assert_int_equal(till64, UINT32_MAX);
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_key_generate_algnamecase)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "123"));

    /* Generate RSA key with misc options set */
    rnp_op_generate_t keygen = NULL;
    assert_rnp_success(rnp_op_generate_create(&keygen, ffi, "rsa"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_op_generate_destroy(keygen));

    /* generate DSA subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "dsa"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1536));
    /* now generate the subkey */
    assert_rnp_success(rnp_op_generate_execute(keygen));
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* destroy key handle */
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* generate ElGamal subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "elgamal"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* generate ECDSA subkeys for each curve */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    assert_rnp_failure(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "NIST P-384"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "NIST P-521"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    if (brainpool_enabled()) {
        assert_rnp_success(rnp_op_generate_set_curve(keygen, "brainpoolP256r1"));
        assert_rnp_success(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_op_generate_destroy(keygen));
        assert_rnp_success(rnp_key_handle_destroy(subkey));
    } else {
        assert_rnp_failure(rnp_op_generate_set_curve(keygen, "brainpoolP256r1"));
        assert_rnp_failure(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_destroy(keygen));
    }

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    if (brainpool_enabled()) {
        assert_rnp_success(rnp_op_generate_set_curve(keygen, "brainpoolP384r1"));
        assert_rnp_success(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_op_generate_destroy(keygen));
        assert_rnp_success(rnp_key_handle_destroy(subkey));
    } else {
        assert_rnp_failure(rnp_op_generate_set_curve(keygen, "brainpoolP384r1"));
        assert_rnp_failure(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_destroy(keygen));
    }

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    if (brainpool_enabled()) {
        assert_rnp_success(rnp_op_generate_set_curve(keygen, "brainpoolP512r1"));
        assert_rnp_success(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_op_generate_destroy(keygen));
        assert_rnp_success(rnp_key_handle_destroy(subkey));
    } else {
        assert_rnp_failure(rnp_op_generate_set_curve(keygen, "brainpoolP512r1"));
        assert_rnp_failure(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_destroy(keygen));
    }

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "secp256k1"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* These curves will not work with ECDSA */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "Ed25519"));
    assert_rnp_failure(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_destroy(keygen));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "Curve25519"));
    assert_rnp_failure(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_destroy(keygen));

    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdsa"));
    if (!sm2_enabled()) {
        assert_rnp_failure(rnp_op_generate_set_curve(keygen, "SM2 P-256"));
    } else {
        assert_rnp_success(rnp_op_generate_set_curve(keygen, "SM2 P-256"));
        assert_rnp_failure(rnp_op_generate_execute(keygen));
    }
    assert_rnp_success(rnp_op_generate_destroy(keygen));

    /* Add EDDSA subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "eddsa"));
    assert_rnp_failure(rnp_op_generate_set_curve(keygen, "secp256k1"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* Add ECDH subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdh"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* Add ECDH x25519 subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "ecdh"));
    assert_rnp_success(rnp_op_generate_set_curve(keygen, "Curve25519"));
    assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
    assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(subkey));

    /* Add SM2 subkey */
    if (!sm2_enabled()) {
        keygen = NULL;
        assert_rnp_failure(rnp_op_generate_subkey_create(&keygen, ffi, key, "sm2"));
    } else {
        assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "sm2"));
        assert_rnp_success(rnp_op_generate_set_protection_cipher(keygen, "aes128"));
        assert_rnp_success(rnp_op_generate_set_protection_hash(keygen, "sha1"));
        assert_rnp_success(rnp_op_generate_execute(keygen));
        assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_key_handle_destroy(subkey));
    }
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_key_generate_protection)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "123"));

    /* Generate key and subkey without protection */
    rnp_op_generate_t keygen = NULL;
    assert_rnp_success(rnp_op_generate_create(&keygen, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* check whether key is encrypted */
    bool flag = true;
    assert_rnp_success(rnp_key_is_protected(key, &flag));
    assert_false(flag);
    /* generate subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    rnp_key_handle_t subkey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_is_protected(subkey, &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* Generate RSA key with password */
    assert_rnp_success(rnp_op_generate_create(&keygen, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_set_protection_password(keygen, "password"));
    /* The deprecated provider request is unsupported, and the explicit password still
     * takes precedence when the operation is executed. */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    assert_int_equal(rnp_op_generate_set_request_password(keygen, true),
                     RNP_ERROR_NOT_SUPPORTED);
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    assert_rnp_success(rnp_op_generate_execute(keygen));
    key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* check whether key is encrypted */
    assert_rnp_success(rnp_key_is_protected(key, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_is_locked(key, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_unlock(key, "password"));
    assert_rnp_success(rnp_key_is_locked(key, &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_lock(key));
    /* generate subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_set_protection_password(keygen, "password"));
    /* this should fail since primary key is locked */
    assert_rnp_failure(rnp_op_generate_execute(keygen));
    assert_rnp_success(rnp_key_unlock(key, "password"));
    /* now it should work */
    assert_rnp_success(rnp_op_generate_execute(keygen));
    subkey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_is_protected(subkey, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_is_locked(subkey, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_unlock(subkey, "password"));
    assert_rnp_success(rnp_key_is_locked(subkey, &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* Generate RSA key via the deprecated password provider request: rejected, never
     * silently generating an unprotected key. */
    assert_rnp_success(rnp_op_generate_create(&keygen, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    assert_int_equal(rnp_op_generate_set_request_password(keygen, true),
                     RNP_ERROR_NOT_SUPPORTED);
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    assert_int_equal(rnp_op_generate_execute(keygen), RNP_ERROR_NOT_SUPPORTED);
    key = NULL;
    assert_rnp_failure(rnp_op_generate_get_key(keygen, &key));
    assert_null(key);
    /* setting an explicit password clears the unsupported request and succeeds */
    assert_rnp_success(rnp_op_generate_set_protection_password(keygen, "123"));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &key));
    assert_non_null(key);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    /* check whether key is encrypted */
    assert_rnp_success(rnp_key_is_protected(key, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_is_locked(key, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_unlock(key, "123"));
    assert_rnp_success(rnp_key_is_locked(key, &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_lock(key));
    /* generate subkey */
    assert_rnp_success(rnp_op_generate_subkey_create(&keygen, ffi, key, "RSA"));
    assert_rnp_success(rnp_op_generate_set_bits(keygen, 1024));
    assert_rnp_success(rnp_op_generate_set_protection_password(keygen, "123"));
    /* this should succeed since password for primary key is returned via provider */
    assert_rnp_success(rnp_op_generate_execute(keygen));
    subkey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &subkey));
    assert_non_null(subkey);
    assert_rnp_success(rnp_op_generate_destroy(keygen));
    assert_rnp_success(rnp_key_is_protected(subkey, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_is_locked(subkey, &flag));
    assert_true(flag);
    assert_rnp_success(rnp_key_unlock(subkey, "123"));
    assert_rnp_success(rnp_key_is_locked(subkey, &flag));
    assert_false(flag);
    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_keygen_json_sub_pass_required)
{
    char *    results = NULL;
    size_t    count = 0;
    rnp_ffi_t ffi = NULL;

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, unused_getpasscb, NULL));

    // generate our primary key
    auto json = file_to_str("data/test_ffi_json/generate-primary.json");
    assert_rnp_success(rnp_generate_key_json(ffi, json.c_str(), &results));
    assert_non_null(results);
    // check key counts
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(1, count);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(1, count);

    // parse the results JSON
    nlohmann::ordered_json parsed_results = nlohmann::ordered_json::parse(results);
    assert_true(!parsed_results.is_null());
    rnp_buffer_destroy(results);
    results = NULL;
    // get a handle+grip for the primary
    rnp_key_handle_t primary = NULL;
    char *           primary_grip = NULL;
    {
        nlohmann::ordered_json *jsokey = nullptr;
        assert_int_equal(true,
                         (parsed_results.contains("primary") ?
                            (jsokey = &parsed_results["primary"], true) :
                            false));
        assert_true(!jsokey->is_null());
        nlohmann::ordered_json jsogrip;
        assert_int_equal(
          true, (jsokey->contains("grip") ? (jsogrip = (*jsokey)["grip"], true) : false));
        assert_true(!jsogrip.is_null());
        primary_grip = strdup(jsogrip.get_ref<const std::string &>().c_str());
        assert_non_null(primary_grip);
        assert_rnp_success(rnp_locate_key(ffi, "grip", primary_grip, &primary));
        assert_non_null(primary);
    }
    // cleanup
    /* json_object_put removed: parsed_results */
    parsed_results = NULL;

    // protect+lock the primary key
    assert_rnp_success(rnp_key_protect(primary, "pass123", NULL, NULL, NULL, 0));
    assert_rnp_success(rnp_key_lock(primary));
    rnp_key_handle_destroy(primary);
    primary = NULL;

    // load our JSON template
    json = file_to_str("data/test_ffi_json/generate-sub.json");
    // modify our JSON
    {
        // parse
        nlohmann::ordered_json jso = nlohmann::ordered_json::parse(json.c_str());
        assert_true(!jso.is_null());
        // find the relevant fields
        nlohmann::ordered_json *jsosub = nullptr;
        nlohmann::ordered_json *jsoprimary = nullptr;
        assert_true((jso.contains("sub") ? (jsosub = &jso["sub"], true) : false));
        assert_true(!jsosub->is_null());
        assert_true(
          (jsosub->contains("primary") ? (jsoprimary = &(*jsosub)["primary"], true) : false));
        assert_true(!jsoprimary->is_null());
        // replace the placeholder grip with the correct one
        jsoprimary->erase("grip");
        (*jsoprimary)["grip"] = primary_grip;
        assert_int_equal(1, jsoprimary->size());
        json = jso.dump(4);
        assert_false(json.empty());
        /* json_object_put removed: jso */
    }
    // cleanup
    rnp_buffer_destroy(primary_grip);
    primary_grip = NULL;

    // generate the subkey (no ffi_string_password_provider, should fail)
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, NULL, NULL));
    assert_rnp_failure(rnp_generate_key_json(ffi, json.c_str(), &results));

    // generate the subkey (wrong pass, should fail)
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "wrong"));
    assert_rnp_failure(rnp_generate_key_json(ffi, json.c_str(), &results));

    // generate the subkey
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "pass123"));
    assert_rnp_success(rnp_generate_key_json(ffi, json.c_str(), &results));
    assert_non_null(results);

    // parse the results JSON
    parsed_results = nlohmann::ordered_json::parse(results);
    assert_true(!parsed_results.is_null());
    rnp_buffer_destroy(results);
    results = NULL;
    // get a handle for the sub
    rnp_key_handle_t sub = NULL;
    {
        nlohmann::ordered_json *jsokey = nullptr;
        assert_int_equal(
          true,
          (parsed_results.contains("sub") ? (jsokey = &parsed_results["sub"], true) : false));
        assert_true(!jsokey->is_null());
        nlohmann::ordered_json jsogrip;
        assert_int_equal(
          true, (jsokey->contains("grip") ? (jsogrip = (*jsokey)["grip"], true) : false));
        assert_true(!jsogrip.is_null());
        const char *grip = jsogrip.get_ref<const std::string &>().c_str();
        assert_non_null(grip);
        assert_rnp_success(rnp_locate_key(ffi, "grip", grip, &sub));
        assert_non_null(sub);
    }
    // cleanup
    /* json_object_put removed: parsed_results */
    parsed_results = NULL;

    // check the key counts
    assert_int_equal(RNP_SUCCESS, rnp_get_public_key_count(ffi, &count));
    assert_int_equal(2, count);
    assert_int_equal(RNP_SUCCESS, rnp_get_secret_key_count(ffi, &count));
    assert_int_equal(2, count);

    // check some key properties
    check_key_properties(sub, false, true, true);

    // cleanup
    rnp_key_handle_destroy(primary);
    rnp_key_handle_destroy(sub);
    rnp_ffi_destroy(ffi);
}

/** get the value of a (potentially nested) field in a json object
 *
 *  Note that this does not support JSON arrays, only objects.
 *
 *  @param jso the json object to search within. This should be an object, not a string,
 *         array, etc.
 *  @param field the field to retrieve. The format is "first.second.third".
 *  @return a pointer to the located json object, or NULL
 **/
static nlohmann::ordered_json
get_json_obj(nlohmann::ordered_json jso, const char *field)
{
    const char *start = field;
    char        buf[32];

    while (start && *start) {
        const char *end = strchr(start, '.');
        size_t      len = end ? (end - start) : strlen(start);
        if (len >= sizeof(buf)) {
            return nlohmann::ordered_json();
        }
        memcpy(buf, start, len);
        buf[len] = '\0';

        if (!(jso.contains(buf) ? (jso = jso[buf], true) : false)) {
            return nlohmann::ordered_json();
        }

        start = end ? end + 1 : NULL;
    };
    return jso;
}

/* This test loads a keyring and converts the keys to JSON,
 * then validates some properties.
 *
 * We could just do a simple strcmp, but that would depend
 * on the JSON library sorting the keys consistently, across versions,
 * etc.
 */
TEST_F(rnp_tests, test_ffi_key_to_json)
{
    rnp_ffi_t              ffi = NULL;
    char *                 pub_format = NULL;
    char *                 pub_path = NULL;
    char *                 sec_format = NULL;
    char *                 sec_path = NULL;
    rnp_key_handle_t       key = NULL;
    char *                 json = NULL;
    nlohmann::ordered_json jso;

    // detect the formats+paths
    assert_rnp_success(rnp_detect_homedir_info(
      "data/keyrings/5", &pub_format, &pub_path, &sec_format, &sec_path));
    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, pub_format, sec_format));
    // load our keyrings
    assert_true(load_keys_gpg(ffi, pub_path, sec_path));
    // free formats+paths
    rnp_buffer_destroy(pub_format);
    pub_format = NULL;
    rnp_buffer_destroy(pub_path);
    pub_path = NULL;
    rnp_buffer_destroy(sec_format);
    sec_format = NULL;
    rnp_buffer_destroy(sec_path);
    sec_path = NULL;

    // locate key (primary)
    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0E33FD46FF10F19C", &key));
    assert_non_null(key);
    // convert to JSON
    json = NULL;
    assert_rnp_success(rnp_key_to_json(key, 0xff, &json));
    assert_non_null(json);
    // parse it back in
    jso = nlohmann::ordered_json::parse(json);
    assert_true(!jso.is_null());
    // validate some properties
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "type").get_ref<const std::string &>().c_str(), "ECDSA"));
    assert_int_equal(get_json_obj(jso, "length").get<int>(), 256);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "curve").get_ref<const std::string &>().c_str(), "NIST P-256"));
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "keyid").get_ref<const std::string &>().c_str(), "0E33FD46FF10F19C"));
    assert_true(
      rnp::str_case_eq(get_json_obj(jso, "fingerprint").get_ref<const std::string &>().c_str(),
                       "B6B5E497A177551ECB8862200E33FD46FF10F19C"));
    assert_true(
      rnp::str_case_eq(get_json_obj(jso, "grip").get_ref<const std::string &>().c_str(),
                       "20A48B3C61525DCDF8B3B9D82C6BBCF4D8BFB5E5"));
    assert_int_equal(get_json_obj(jso, "revoked").get<bool>(), false);
    assert_int_equal(get_json_obj(jso, "creation time").get<int64_t>(), 1511313500);
    assert_int_equal(get_json_obj(jso, "expiration").get<int64_t>(), 0);
    // usage
    assert_int_equal(get_json_obj(jso, "usage").size(), 2);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "usage").at(0).get_ref<const std::string &>().c_str(), "sign"));
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "usage").at(1).get_ref<const std::string &>().c_str(), "certify"));
    // primary key grip
    assert_true(get_json_obj(jso, "primary key grip").is_null());
    // subkey grips
    assert_int_equal(get_json_obj(jso, "subkey grips").size(), 1);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "subkey grips").at(0).get_ref<const std::string &>().c_str(),
      "FFFA72FC225214DC712D0127172EE13E88AF93B4"));
    // public key
    assert_int_equal(get_json_obj(jso, "public key.present").get<bool>(), true);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "public key.mpis.point").get_ref<const std::string &>().c_str(),
      "04B0C6F2F585C1EEDF805C4492CB683839D5EAE6246420780F063D558"
      "A33F607876BE6F818A665722F8204653CC4DCFAD4F4765521AC8A6E9F"
      "793CEBAE8600BEEF"));
    // secret key
    assert_int_equal(get_json_obj(jso, "secret key.present").get<bool>(), true);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "secret key.mpis.x").get_ref<const std::string &>().c_str(),
      "46DE93CA439735F36B9CF228F10D8586DA824D88BBF4E24566D5312D061802C8"));
    assert_int_equal(get_json_obj(jso, "secret key.locked").get<bool>(), false);
    assert_int_equal(get_json_obj(jso, "secret key.protected").get<bool>(), false);
    // userids
    assert_int_equal(get_json_obj(jso, "userids").size(), 1);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "userids").at(0).get_ref<const std::string &>().c_str(), "test0"));
    // signatures
    assert_int_equal(get_json_obj(jso, "signatures").size(), 1);
    nlohmann::ordered_json jsosig = get_json_obj(jso, "signatures").at(0);
    assert_int_equal(get_json_obj(jsosig, "userid").get<int>(), 0);
    // TODO: other properties of signature
    // cleanup
    /* json_object_put removed: jso */
    rnp_key_handle_destroy(key);
    key = NULL;
    rnp_buffer_destroy(json);
    json = NULL;

    // locate key (sub)
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "074131BC8D16C5C9", &key));
    assert_non_null(key);
    // convert to JSON
    assert_rnp_success(rnp_key_to_json(key, 0xff, &json));
    assert_non_null(json);
    // parse it back in
    jso = nlohmann::ordered_json::parse(json);
    assert_true(!jso.is_null());
    // validate some properties
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "type").get_ref<const std::string &>().c_str(), "ECDH"));
    assert_int_equal(get_json_obj(jso, "length").get<int>(), 256);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "curve").get_ref<const std::string &>().c_str(), "NIST P-256"));
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "keyid").get_ref<const std::string &>().c_str(), "074131BC8D16C5C9"));
    assert_true(
      rnp::str_case_eq(get_json_obj(jso, "fingerprint").get_ref<const std::string &>().c_str(),
                       "481E6A41B10ECD71A477DB02074131BC8D16C5C9"));
    // ECDH-specific
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "kdf hash").get_ref<const std::string &>().c_str(), "SHA256"));
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "key wrap cipher").get_ref<const std::string &>().c_str(), "AES128"));
    assert_true(
      rnp::str_case_eq(get_json_obj(jso, "grip").get_ref<const std::string &>().c_str(),
                       "FFFA72FC225214DC712D0127172EE13E88AF93B4"));
    assert_int_equal(get_json_obj(jso, "revoked").get<bool>(), false);
    assert_int_equal(get_json_obj(jso, "creation time").get<int64_t>(), 1511313500);
    assert_int_equal(get_json_obj(jso, "expiration").get<int64_t>(), 0);
    // usage
    assert_int_equal(get_json_obj(jso, "usage").size(), 1);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "usage").at(0).get_ref<const std::string &>().c_str(), "encrypt"));
    // primary key grip
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "primary key grip").get_ref<const std::string &>().c_str(),
      "20A48B3C61525DCDF8B3B9D82C6BBCF4D8BFB5E5"));
    // subkey grips
    assert_true(get_json_obj(jso, "subkey grips").is_null());
    // public key
    assert_int_equal(get_json_obj(jso, "public key.present").get<bool>(), true);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "public key.mpis.point").get_ref<const std::string &>().c_str(),
      "04E2746BA4D180011B17A6909EABDBF2F3733674FBE00B20A3B857C2597233651544150B"
      "896BCE7DCDF47C49FC1E12D5AD86384D26336A48A18845940A3F65F502"));
    // secret key
    assert_int_equal(get_json_obj(jso, "secret key.present").get<bool>(), true);
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "secret key.mpis.x").get_ref<const std::string &>().c_str(),
      "DF8BEB7272117AD7AFE2B7E882453113059787FBC785C82F78624EE7EF2117FB"));
    assert_int_equal(get_json_obj(jso, "secret key.locked").get<bool>(), false);
    assert_int_equal(get_json_obj(jso, "secret key.protected").get<bool>(), false);
    // userids
    assert_true(get_json_obj(jso, "userids").is_null());
    // signatures
    assert_int_equal(get_json_obj(jso, "signatures").size(), 1);
    jsosig = get_json_obj(jso, "signatures").at(0);
    assert_true(get_json_obj(jsosig, "userid").is_null());
    // TODO: other properties of signature
    // cleanup
    /* json_object_put removed: jso */
    rnp_key_handle_destroy(key);
    rnp_buffer_destroy(json);

    // cleanup
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_iter)
{
    rnp_ffi_t ffi = NULL;
    char *    pub_format = NULL;
    char *    pub_path = NULL;
    char *    sec_format = NULL;
    char *    sec_path = NULL;

    // detect the formats+paths
    assert_rnp_success(rnp_detect_homedir_info(
      "data/keyrings/1", &pub_format, &pub_path, &sec_format, &sec_path));
    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, pub_format, sec_format));

    // test invalid identifier type
    {
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_failure(rnp_identifier_iterator_create(ffi, &it, "keyidz"));
        assert_null(it);
    }

    // test empty rings
    // keyid
    {
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "keyid"));
        assert_non_null(it);
        const char *ident = NULL;
        assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
        assert_null(ident);
        assert_rnp_success(rnp_identifier_iterator_destroy(it));
    }
    // grip
    {
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "grip"));
        assert_non_null(it);
        const char *ident = NULL;
        assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
        assert_null(ident);
        assert_rnp_success(rnp_identifier_iterator_destroy(it));
    }
    // userid
    {
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "userid"));
        assert_non_null(it);
        const char *ident = NULL;
        assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
        assert_null(ident);
        assert_rnp_success(rnp_identifier_iterator_destroy(it));
    }
    // fingerprint
    {
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "fingerprint"));
        assert_non_null(it);
        const char *ident = NULL;
        assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
        assert_null(ident);
        assert_rnp_success(rnp_identifier_iterator_destroy(it));
    }

    // load our keyrings
    assert_true(load_keys_gpg(ffi, pub_path, sec_path));
    // free formats+paths
    rnp_buffer_destroy(pub_format);
    pub_format = NULL;
    rnp_buffer_destroy(pub_path);
    pub_path = NULL;
    rnp_buffer_destroy(sec_format);
    sec_format = NULL;
    rnp_buffer_destroy(sec_path);
    sec_path = NULL;

    // keyid
    {
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "keyid"));
        assert_non_null(it);
        {
            static const char *expected[] = {"7BC6709B15C23A4A",
                                             "1ED63EE56FADC34D",
                                             "1D7E8A5393C997A8",
                                             "8A05B89FAD5ADED1",
                                             "2FCADF05FFA501BB",
                                             "54505A936A4A970E",
                                             "326EF111425D14A5"};
            size_t             i = 0;
            const char *       ident = NULL;
            do {
                ident = NULL;
                assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
                if (ident) {
                    assert_true(rnp::str_case_eq(expected[i], ident));
                    i++;
                }
            } while (ident);
            assert_int_equal(i, ARRAY_SIZE(expected));
        }
        assert_rnp_success(rnp_identifier_iterator_destroy(it));
    }

    // grip
    {
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "grip"));
        assert_non_null(it);
        {
            static const char *expected[] = {"66D6A0800A3FACDE0C0EB60B16B3669ED380FDFA",
                                             "D9839D61EDAF0B3974E0A4A341D6E95F3479B9B7",
                                             "B1CC352FEF9A6BD4E885B5351840EF9306D635F0",
                                             "E7C8860B70DC727BED6DB64C633683B41221BB40",
                                             "B2A7F6C34AA2C15484783E9380671869A977A187",
                                             "43C01D6D96BE98C3C87FE0F175870ED92DE7BE45",
                                             "8082FE753013923972632550838A5F13D81F43B9"};
            size_t             i = 0;
            const char *       ident = NULL;
            do {
                ident = NULL;
                assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
                if (ident) {
                    assert_true(rnp::str_case_eq(expected[i], ident));
                    i++;
                }
            } while (ident);
            assert_int_equal(i, ARRAY_SIZE(expected));
        }
        assert_rnp_success(rnp_identifier_iterator_destroy(it));
    }

    // userid
    {
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "userid"));
        assert_non_null(it);
        {
            static const char *expected[] = {
              "key0-uid0", "key0-uid1", "key0-uid2", "key1-uid0", "key1-uid2", "key1-uid1"};
            size_t      i = 0;
            const char *ident = NULL;
            do {
                ident = NULL;
                assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
                if (ident) {
                    assert_true(rnp::str_case_eq(expected[i], ident));
                    i++;
                }
            } while (ident);
            assert_int_equal(i, ARRAY_SIZE(expected));
        }
        assert_rnp_success(rnp_identifier_iterator_destroy(it));
    }

    // fingerprint
    {
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "fingerprint"));
        assert_non_null(it);
        {
            static const char *expected[] = {"E95A3CBF583AA80A2CCC53AA7BC6709B15C23A4A",
                                             "E332B27CAF4742A11BAA677F1ED63EE56FADC34D",
                                             "C5B15209940A7816A7AF3FB51D7E8A5393C997A8",
                                             "5CD46D2A0BD0B8CFE0B130AE8A05B89FAD5ADED1",
                                             "BE1C4AB951F4C2F6B604C7F82FCADF05FFA501BB",
                                             "A3E94DE61A8CB229413D348E54505A936A4A970E",
                                             "57F8ED6E5C197DB63C60FFAF326EF111425D14A5"};
            size_t             i = 0;
            const char *       ident = NULL;
            do {
                ident = NULL;
                assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
                if (ident) {
                    assert_true(rnp::str_case_eq(expected[i], ident));
                    i++;
                }
            } while (ident);
            assert_int_equal(i, ARRAY_SIZE(expected));
        }
        assert_rnp_success(rnp_identifier_iterator_destroy(it));
    }

    // cleanup
    rnp_ffi_destroy(ffi);
}

void
check_loaded_keys(const char *                    format,
                  bool                            armored,
                  uint8_t *                       buf,
                  size_t                          buf_len,
                  const char *                    id_type,
                  const std::vector<std::string> &expected_ids,
                  bool                            secret)
{
    rnp_ffi_t                 ffi = NULL;
    rnp_input_t               input = NULL;
    rnp_identifier_iterator_t it = NULL;
    const char *              identifier = NULL;

    if (armored) {
        assert_memory_equal("-----", buf, 5);
    } else {
        assert_memory_not_equal("-----", buf, 5);
    }

    // setup FFI
    assert_rnp_success(rnp_ffi_create(&ffi, format, format));

    // load our keyrings
    assert_rnp_success(rnp_input_from_memory(&input, buf, buf_len, true));
    assert_rnp_success(rnp_load_keys(
      ffi, format, input, secret ? RNP_LOAD_SAVE_SECRET_KEYS : RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(input);
    input = NULL;

    std::vector<std::string> ids;
    assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, id_type));
    do {
        identifier = NULL;
        assert_rnp_success(rnp_identifier_iterator_next(it, &identifier));
        if (identifier) {
            rnp_key_handle_t key = NULL;
            bool             expected_secret = secret;
            bool             expected_public = !secret;
            bool             result;
            assert_rnp_success(rnp_locate_key(ffi, id_type, identifier, &key));
            assert_non_null(key);
            assert_rnp_success(rnp_key_have_secret(key, &result));
            assert_int_equal(result, expected_secret);
            assert_rnp_success(rnp_key_have_public(key, &result));
            assert_int_equal(result, expected_public);
            assert_rnp_success(rnp_key_handle_destroy(key));
            ids.push_back(identifier);
        }
    } while (identifier);
    assert_true(ids == expected_ids);
    rnp_identifier_iterator_destroy(it);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_export)
{
    rnp_ffi_t        ffi = NULL;
    rnp_output_t     output = NULL;
    rnp_key_handle_t key = NULL;
    uint8_t *        buf = NULL;
    size_t           buf_len = 0;

    // setup FFI
    test_ffi_init(&ffi);

    // primary pub only
    {
        // locate key
        key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "2FCADF05FFA501BB", &key));
        assert_non_null(key);

        // create output
        output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_non_null(output);

        // export
        assert_rnp_success(rnp_key_export(key, output, RNP_KEY_EXPORT_PUBLIC));

        // get output
        buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &buf_len, false));
        assert_non_null(buf);

        // check results
        check_loaded_keys("GPG", false, buf, buf_len, "keyid", {"2FCADF05FFA501BB"}, false);

        // cleanup
        rnp_output_destroy(output);
        rnp_key_handle_destroy(key);
    }

    // primary sec only (armored)
    {
        // locate key
        key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "2FCADF05FFA501BB", &key));
        assert_non_null(key);

        // create output
        output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_non_null(output);

        // export
        assert_rnp_success(
          rnp_key_export(key, output, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_ARMORED));

        // get output
        buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &buf_len, false));
        assert_non_null(buf);

        // check results
        check_loaded_keys("GPG", true, buf, buf_len, "keyid", {"2FCADF05FFA501BB"}, true);

        // cleanup
        rnp_output_destroy(output);
        rnp_key_handle_destroy(key);
    }

    // primary pub and subs
    {
        // locate key
        key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "2FCADF05FFA501BB", &key));
        assert_non_null(key);

        // create output
        output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_non_null(output);

        // export
        assert_rnp_success(
          rnp_key_export(key, output, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS));

        // get output
        buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &buf_len, false));
        assert_non_null(buf);

        // check results
        check_loaded_keys("GPG",
                          false,
                          buf,
                          buf_len,
                          "keyid",
                          {"2FCADF05FFA501BB", "54505A936A4A970E", "326EF111425D14A5"},
                          false);

        // cleanup
        rnp_output_destroy(output);
        rnp_key_handle_destroy(key);
    }

    // primary sec and subs (armored)
    {
        // locate key
        key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "2FCADF05FFA501BB", &key));
        assert_non_null(key);

        // create output
        output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_non_null(output);

        // export
        assert_rnp_success(rnp_key_export(key,
                                          output,
                                          RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS |
                                            RNP_KEY_EXPORT_ARMORED));

        // get output
        buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &buf_len, false));
        assert_non_null(buf);

        // check results
        check_loaded_keys("GPG",
                          true,
                          buf,
                          buf_len,
                          "keyid",
                          {"2FCADF05FFA501BB", "54505A936A4A970E", "326EF111425D14A5"},
                          true);

        // cleanup
        rnp_output_destroy(output);
        rnp_key_handle_destroy(key);
    }

    // primary pub + secret subs (RNP_KEY_EXPORT_PUBLIC_PRIMARY)
    {
        // locate key
        key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "2FCADF05FFA501BB", &key));
        assert_non_null(key);

        // create output
        output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_non_null(output);

        // the flag requires secret export
        assert_int_equal(
          rnp_key_export(key, output, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_PUBLIC_PRIMARY),
          RNP_ERROR_BAD_PARAMETERS);

        // export
        assert_rnp_success(rnp_key_export(key,
                                          output,
                                          RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS |
                                            RNP_KEY_EXPORT_PUBLIC_PRIMARY));

        // get output
        buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &buf_len, false));
        assert_non_null(buf);

        // load into a fresh FFI and check that only the subkeys carry secret material
        rnp_ffi_t   ffi2 = NULL;
        rnp_input_t input = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi2, "GPG", "GPG"));
        assert_rnp_success(rnp_input_from_memory(&input, buf, buf_len, true));
        assert_rnp_success(rnp_load_keys(
          ffi2, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS));
        rnp_input_destroy(input);

        bool             have_secret = true;
        rnp_key_handle_t subkey = NULL;
        assert_rnp_success(rnp_locate_key(ffi2, "keyid", "2FCADF05FFA501BB", &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_key_have_secret(subkey, &have_secret));
        assert_false(have_secret);
        assert_rnp_success(rnp_key_handle_destroy(subkey));

        assert_rnp_success(rnp_locate_key(ffi2, "keyid", "54505A936A4A970E", &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_key_have_secret(subkey, &have_secret));
        assert_true(have_secret);
        assert_rnp_success(rnp_key_handle_destroy(subkey));

        assert_rnp_success(rnp_locate_key(ffi2, "keyid", "326EF111425D14A5", &subkey));
        assert_non_null(subkey);
        assert_rnp_success(rnp_key_have_secret(subkey, &have_secret));
        assert_true(have_secret);
        assert_rnp_success(rnp_key_handle_destroy(subkey));
        rnp_ffi_destroy(ffi2);

        // cleanup
        rnp_output_destroy(output);
        rnp_key_handle_destroy(key);
    }

    // sub pub
    {
        // locate key
        key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "54505A936A4A970E", &key));
        assert_non_null(key);

        // create output
        output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_non_null(output);

        // export
        assert_rnp_success(
          rnp_key_export(key, output, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_ARMORED));

        // get output
        buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &buf_len, false));
        assert_non_null(buf);

        // check results
        check_loaded_keys(
          "GPG", true, buf, buf_len, "keyid", {"2FCADF05FFA501BB", "54505A936A4A970E"}, false);

        // cleanup
        rnp_output_destroy(output);
        rnp_key_handle_destroy(key);
    }

    // sub sec
    {
        // locate key
        key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "keyid", "54505A936A4A970E", &key));
        assert_non_null(key);

        // create output
        output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_non_null(output);

        // export
        assert_rnp_success(
          rnp_key_export(key, output, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_ARMORED));

        // get output
        buf = NULL;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &buf_len, false));
        assert_non_null(buf);

        // check results
        check_loaded_keys(
          "GPG", true, buf, buf_len, "keyid", {"2FCADF05FFA501BB", "54505A936A4A970E"}, true);

        // cleanup
        rnp_output_destroy(output);
        rnp_key_handle_destroy(key);
    }

    // cleanup
    rnp_ffi_destroy(ffi);
}

static bool
check_import_keys_ex(rnp_ffi_t               ffi,
                     nlohmann::ordered_json *jso,
                     uint32_t                flags,
                     rnp_input_t             input,
                     size_t                  rescount,
                     size_t                  pubcount,
                     size_t                  seccount)
{
    bool                   res = false;
    char *                 keys = NULL;
    size_t                 keycount = 0;
    nlohmann::ordered_json keyarr;
    *jso = nlohmann::ordered_json();

    if (rnp_import_keys(ffi, input, flags, &keys)) {
        goto done;
    }
    if (rnp_get_public_key_count(ffi, &keycount) || (keycount != pubcount)) {
        goto done;
    }
    if (rnp_get_secret_key_count(ffi, &keycount) || (keycount != seccount)) {
        goto done;
    }
    if (!keys) {
        goto done;
    }

    *jso = nlohmann::ordered_json::parse(keys);
    if (!jso) {
        goto done;
    }
    if (!jso->is_object()) {
        goto done;
    }
    if (!(jso->contains("keys") ? (keyarr = (*jso)["keys"], true) : false)) {
        goto done;
    }
    if (!keyarr.is_array()) {
        goto done;
    }
    if ((size_t) keyarr.size() != rescount) {
        goto done;
    }
    res = true;
done:
    if (!res) {
        (void) (*jso); /* removed */
        *jso = NULL;
    }
    rnp_buffer_destroy(keys);
    return res;
}

static bool
check_import_keys(rnp_ffi_t               ffi,
                  nlohmann::ordered_json *jso,
                  const char *            keypath,
                  size_t                  rescount,
                  size_t                  pubcount,
                  size_t                  seccount)
{
    rnp_input_t input = NULL;

    if (rnp_input_from_path(&input, keypath)) {
        return false;
    }
    bool res = check_import_keys_ex(ffi,
                                    jso,
                                    RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS,
                                    input,
                                    rescount,
                                    pubcount,
                                    seccount);
    rnp_input_destroy(input);
    return res;
}

static bool
check_key_status(
  nlohmann::ordered_json jso, size_t idx, const char *pub, const char *sec, const char *fp)
{
    if (jso.is_null()) {
        return false;
    }
    if (!jso.is_object()) {
        return false;
    }
    nlohmann::ordered_json keys;
    if (!(jso.contains("keys") ? (keys = jso["keys"], true) : false)) {
        return false;
    }
    if (!keys.is_array()) {
        return false;
    }
    nlohmann::ordered_json key = keys.at(idx);
    if (!key.is_object()) {
        return false;
    }
    nlohmann::ordered_json fld;
    if (!(key.contains("public") ? (fld = key["public"], true) : false)) {
        return false;
    }
    if (strcmp(fld.get_ref<const std::string &>().c_str(), pub) != 0) {
        return false;
    }
    if (!(key.contains("secret") ? (fld = key["secret"], true) : false)) {
        return false;
    }
    if (strcmp(fld.get_ref<const std::string &>().c_str(), sec) != 0) {
        return false;
    }
    if (!(key.contains("fingerprint") ? (fld = key["fingerprint"], true) : false)) {
        return false;
    }
    if (strcmp(fld.get_ref<const std::string &>().c_str(), fp) != 0) {
        return false;
    }
    return true;
}

TEST_F(rnp_tests, test_ffi_keys_import)
{
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    // some edge cases
    assert_rnp_success(rnp_input_from_path(&input, "data/test_stream_key_merge/key-both.asc"));
    assert_rnp_failure(rnp_import_keys(NULL, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    assert_rnp_failure(rnp_import_keys(ffi, NULL, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    assert_rnp_failure(rnp_import_keys(ffi, input, 0, NULL));
    assert_rnp_failure(rnp_import_keys(ffi, input, 0x31, NULL));
    // load just public keys
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    rnp_input_destroy(input);
    size_t keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 3);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    // load just secret keys from pubkey file
    assert_true(import_sec_keys(ffi, "data/test_stream_key_merge/key-pub.asc"));
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);
    // load both public and secret keys by specifying just secret (it will create pub part)
    assert_true(import_sec_keys(ffi, "data/test_stream_key_merge/key-sec.asc"));
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 3);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
    assert_int_equal(keycount, 3);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    // import just a public key without subkeys
    nlohmann::ordered_json jso;
    assert_true(check_import_keys(
      ffi, &jso, "data/test_stream_key_merge/key-pub-just-key.pgp", 1, 1, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "090bd712a1166be572252c3c9747d2a6b3a63124"));
    /* json_object_put removed: jso */
    // import just subkey 1
    assert_true(check_import_keys(
      ffi, &jso, "data/test_stream_key_merge/key-pub-just-subkey-1.pgp", 1, 2, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "51b45a4c74917272e4e34180af1114a47f5f5b28"));
    /* json_object_put removed: jso */
    // import just subkey 2 without sigs
    assert_true(check_import_keys(
      ffi, &jso, "data/test_stream_key_merge/key-pub-just-subkey-2-no-sigs.pgp", 1, 3, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "5fe514a54816e1b331686c2c16cd16f267ccdd4f"));
    /* json_object_put removed: jso */
    // import subkey 2 with sigs
    assert_true(check_import_keys(
      ffi, &jso, "data/test_stream_key_merge/key-pub-just-subkey-2.pgp", 1, 3, 0));
    assert_true(
      check_key_status(jso, 0, "updated", "none", "5fe514a54816e1b331686c2c16cd16f267ccdd4f"));
    /* json_object_put removed: jso */
    // import first uid
    assert_true(
      check_import_keys(ffi, &jso, "data/test_stream_key_merge/key-pub-uid-1.pgp", 1, 3, 0));
    assert_true(
      check_key_status(jso, 0, "updated", "none", "090bd712a1166be572252c3c9747d2a6b3a63124"));
    /* json_object_put removed: jso */
    // import the whole key
    assert_true(
      check_import_keys(ffi, &jso, "data/test_stream_key_merge/key-pub.pgp", 3, 3, 0));
    assert_true(
      check_key_status(jso, 0, "updated", "none", "090bd712a1166be572252c3c9747d2a6b3a63124"));
    assert_true(check_key_status(
      jso, 1, "unchanged", "none", "51b45a4c74917272e4e34180af1114a47f5f5b28"));
    assert_true(check_key_status(
      jso, 2, "unchanged", "none", "5fe514a54816e1b331686c2c16cd16f267ccdd4f"));
    /* json_object_put removed: jso */
    // import the first secret subkey
    assert_true(check_import_keys(
      ffi, &jso, "data/test_stream_key_merge/key-sec-just-subkey-1.pgp", 1, 3, 1));
    assert_true(check_key_status(
      jso, 0, "unchanged", "new", "51b45a4c74917272e4e34180af1114a47f5f5b28"));
    /* json_object_put removed: jso */
    // import the second secret subkey
    assert_true(check_import_keys(
      ffi, &jso, "data/test_stream_key_merge/key-sec-just-subkey-2-no-sigs.pgp", 1, 3, 2));
    assert_true(check_key_status(
      jso, 0, "unchanged", "new", "5fe514a54816e1b331686c2c16cd16f267ccdd4f"));
    /* json_object_put removed: jso */
    // import the whole secret key
    assert_true(
      check_import_keys(ffi, &jso, "data/test_stream_key_merge/key-sec.pgp", 3, 3, 3));
    assert_true(check_key_status(
      jso, 0, "unchanged", "new", "090bd712a1166be572252c3c9747d2a6b3a63124"));
    assert_true(check_key_status(
      jso, 1, "unchanged", "unchanged", "51b45a4c74917272e4e34180af1114a47f5f5b28"));
    assert_true(check_key_status(
      jso, 2, "unchanged", "unchanged", "5fe514a54816e1b331686c2c16cd16f267ccdd4f"));
    /* json_object_put removed: jso */
    // cleanup
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_elgamal4096)
{
    rnp_ffi_t ffi = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* load public key */
    nlohmann::ordered_json jso;
    assert_true(
      check_import_keys(ffi, &jso, "data/test_key_edge_cases/key-eg-4096-pub.pgp", 2, 2, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "6541db10cdfcdba89db2dffea8f0408eb3369d8e"));
    assert_true(
      check_key_status(jso, 1, "new", "none", "c402a09b74acd0c11efc0527a3d630b457a0b15b"));
    /* json_object_put removed: jso */
    /* load secret key */
    assert_true(
      check_import_keys(ffi, &jso, "data/test_key_edge_cases/key-eg-4096-sec.pgp", 2, 2, 2));
    assert_true(check_key_status(
      jso, 0, "unchanged", "new", "6541db10cdfcdba89db2dffea8f0408eb3369d8e"));
    assert_true(check_key_status(
      jso, 1, "unchanged", "new", "c402a09b74acd0c11efc0527a3d630b457a0b15b"));
    /* json_object_put removed: jso */
    // cleanup
    rnp_ffi_destroy(ffi);
}

namespace {
struct TestPacket {
    int                  tag{0};
    size_t               offset{0};
    std::vector<uint8_t> raw;
    std::vector<uint8_t> body;
};

std::vector<TestPacket>
parse_test_packets(const std::vector<uint8_t> &data)
{
    std::vector<TestPacket> res;
    size_t                  pos = 0;
    while (pos < data.size()) {
        size_t  start = pos;
        uint8_t h = data[pos];
        if (!(h & 0x80)) {
            return res;
        }
        int    tag = 0;
        size_t len = 0;
        size_t hdr = 0;
        if (h & 0x40) {
            tag = h & 0x3f;
            if (pos + 2 > data.size()) {
                return res;
            }
            uint8_t l = data[pos + 1];
            if (l < 192) {
                len = l;
                hdr = 2;
            } else if (l < 224) {
                if (pos + 3 > data.size()) {
                    return res;
                }
                len = ((size_t)(l - 192) << 8) + data[pos + 2] + 192;
                hdr = 3;
            } else if (l < 255) {
                return res;
            } else {
                if (pos + 6 > data.size()) {
                    return res;
                }
                len = ((size_t) data[pos + 2] << 24) | ((size_t) data[pos + 3] << 16) |
                      ((size_t) data[pos + 4] << 8) | (size_t) data[pos + 5];
                hdr = 6;
            }
        } else {
            tag = (h >> 2) & 0x0f;
            switch (h & 3) {
            case 0:
                if (pos + 2 > data.size()) {
                    return res;
                }
                len = data[pos + 1];
                hdr = 2;
                break;
            case 1:
                if (pos + 3 > data.size()) {
                    return res;
                }
                len = ((size_t) data[pos + 1] << 8) | data[pos + 2];
                hdr = 3;
                break;
            case 2:
                if (pos + 5 > data.size()) {
                    return res;
                }
                len = ((size_t) data[pos + 1] << 24) | ((size_t) data[pos + 2] << 16) |
                      ((size_t) data[pos + 3] << 8) | (size_t) data[pos + 4];
                hdr = 5;
                break;
            default:
                return res;
            }
        }
        if (pos + hdr + len > data.size()) {
            return res;
        }
        TestPacket pkt;
        pkt.tag = tag;
        pkt.offset = start;
        pkt.raw.assign(data.begin() + start, data.begin() + pos + hdr + len);
        pkt.body.assign(data.begin() + pos + hdr, data.begin() + pos + hdr + len);
        res.push_back(std::move(pkt));
        pos += hdr + len;
    }
    return res;
}

const TestPacket *
packet_at(const std::vector<TestPacket> &pkts, size_t offset)
{
    for (const auto &pkt : pkts) {
        if (pkt.offset == offset) {
            return &pkt;
        }
    }
    return nullptr;
}

bool
contains_bytes(const std::vector<uint8_t> &haystack, const std::vector<uint8_t> &needle)
{
    return !needle.empty() &&
           (std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end()) !=
            haystack.end());
}

std::vector<uint8_t>
save_keyring(rnp_ffi_t ffi, uint32_t flags)
{
    rnp_output_t output = NULL;
    if (rnp_output_to_memory(&output, 0)) {
        return {};
    }
    if (rnp_save_keys(ffi, "GPG", output, flags)) {
        rnp_output_destroy(output);
        return {};
    }
    size_t   len = 0;
    uint8_t *buf = NULL;
    if (rnp_output_memory_get_buf(output, &buf, &len, false)) {
        rnp_output_destroy(output);
        return {};
    }
    std::vector<uint8_t> res(buf, buf + len);
    rnp_output_destroy(output);
    return res;
}

/* Re-encode all key, user ID and signature packet headers in non-canonical forms:
 * old-format two-octet length for keys, old-format one-octet length for user IDs and
 * new-format four-octet length for signatures, keeping the packet bodies unchanged. */
std::vector<uint8_t>
rewrite_noncanonical_headers(const std::vector<uint8_t> &data)
{
    std::vector<uint8_t> out;
    for (const auto &pkt : parse_test_packets(data)) {
        size_t len = pkt.body.size();
        if ((pkt.tag == 5) || (pkt.tag == 6) || (pkt.tag == 7) || (pkt.tag == 14)) {
            if (len > 0xffff) {
                return {};
            }
            out.push_back((uint8_t)(0x80 | (pkt.tag << 2) | 1));
            out.push_back((uint8_t)(len >> 8));
            out.push_back((uint8_t) len);
        } else if ((pkt.tag == 13) || (pkt.tag == 17)) {
            if (len > 0xff) {
                return {};
            }
            out.push_back((uint8_t)(0x80 | (pkt.tag << 2)));
            out.push_back((uint8_t) len);
        } else if (pkt.tag == 2) {
            out.push_back((uint8_t)(0xc0 | pkt.tag));
            out.push_back(0xff);
            out.push_back((uint8_t)(len >> 24));
            out.push_back((uint8_t)(len >> 16));
            out.push_back((uint8_t)(len >> 8));
            out.push_back((uint8_t) len);
        } else {
            out.insert(out.end(), pkt.raw.begin(), pkt.raw.end());
            continue;
        }
        out.insert(out.end(), pkt.body.begin(), pkt.body.end());
    }
    return out;
}
} // namespace

TEST_F(rnp_tests, test_ffi_malformed_keys_import)
{
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* import keys with bad key0-uid0 certification, first without flag */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/pubring-malf-cert.pgp"));
    assert_rnp_failure(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    rnp_input_destroy(input);
    size_t keycount = 255;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);
    /* now try with RNP_LOAD_SAVE_PERMISSIVE */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/pubring-malf-cert.pgp"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 7);
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_non_null(key);
    size_t uidcount = 255;
    assert_rnp_success(rnp_key_get_uid_count(key, &uidcount));
    assert_int_equal(uidcount, 3);
    size_t subcount = 255;
    assert_rnp_success(rnp_key_get_subkey_count(key, &subcount));
    assert_int_equal(subcount, 3);
    /* the malformed version 8 certification packet is preserved on export */
    {
        auto src = file_to_vec("data/test_key_edge_cases/pubring-malf-cert.pgp");
        auto pkts = parse_test_packets(src);
        auto badsig = packet_at(pkts, 154);
        assert_non_null(badsig);
        assert_int_equal(badsig->tag, PGP_PKT_SIGNATURE);
        auto exported = export_key(key);
        assert_true(contains_bytes(exported, badsig->raw));
        /* re-importing and exporting again keeps it byte-for-byte identical */
        rnp_ffi_t        ffi2 = NULL;
        rnp_input_t      input2 = NULL;
        rnp_key_handle_t key2 = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi2, "GPG", "GPG"));
        assert_rnp_success(
          rnp_input_from_memory(&input2, exported.data(), exported.size(), false));
        assert_rnp_success(rnp_import_keys(
          ffi2, input2, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
        assert_rnp_success(rnp_input_destroy(input2));
        assert_rnp_success(rnp_locate_key(ffi2, "keyid", "7bc6709b15c23a4a", &key2));
        assert_non_null(key2);
        auto exported2 = export_key(key2);
        assert_true(exported2 == exported);
        assert_rnp_success(rnp_key_handle_destroy(key2));
        rnp_ffi_destroy(ffi2);
    }
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "2fcadf05ffa501bb", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* import keys with bad key0-sub0 binding */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/pubring-malf-key0-sub0-bind.pgp"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 7);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_non_null(key);
    uidcount = 255;
    assert_rnp_success(rnp_key_get_uid_count(key, &uidcount));
    assert_int_equal(uidcount, 3);
    subcount = 255;
    assert_rnp_success(rnp_key_get_subkey_count(key, &subcount));
    assert_int_equal(subcount, 3);
    /* the malformed subkey binding signature packet is preserved on export */
    {
        auto src = file_to_vec("data/test_key_edge_cases/pubring-malf-key0-sub0-bind.pgp");
        auto pkts = parse_test_packets(src);
        auto badsig = packet_at(pkts, 892);
        assert_non_null(badsig);
        assert_int_equal(badsig->tag, PGP_PKT_SIGNATURE);
        auto exported = export_key(key);
        assert_true(contains_bytes(exported, badsig->raw));
    }
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "2fcadf05ffa501bb", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* import keys with bad key0-sub0 packet */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/pubring-malf-key0-sub0.pgp"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 6);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_non_null(key);
    uidcount = 255;
    assert_rnp_success(rnp_key_get_uid_count(key, &uidcount));
    assert_int_equal(uidcount, 3);
    subcount = 255;
    assert_rnp_success(rnp_key_get_subkey_count(key, &subcount));
    assert_int_equal(subcount, 2);
    /* the malformed subkey packet and its following signature are preserved on export */
    {
        auto src = file_to_vec("data/test_key_edge_cases/pubring-malf-key0-sub0.pgp");
        auto pkts = parse_test_packets(src);
        auto badsub = packet_at(pkts, 749);
        auto badsig = packet_at(pkts, 892);
        assert_non_null(badsub);
        assert_non_null(badsig);
        assert_int_equal(badsub->tag, PGP_PKT_PUBLIC_SUBKEY);
        auto exported = export_key(key);
        assert_true(contains_bytes(exported, badsub->raw));
        assert_true(contains_bytes(exported, badsig->raw));
    }
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "2fcadf05ffa501bb", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* import keys with bad key0 packet */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/pubring-malf-key0.pgp"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 3);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_null(key);
    /* the malformed primary key packet is preserved when saving the keyring */
    {
        auto src = file_to_vec("data/test_key_edge_cases/pubring-malf-key0.pgp");
        auto pkts = parse_test_packets(src);
        auto badkey = packet_at(pkts, 0);
        auto baduid = packet_at(pkts, 143);
        assert_non_null(badkey);
        assert_non_null(baduid);
        assert_int_equal(badkey->tag, PGP_PKT_PUBLIC_KEY);
        auto saved = save_keyring(ffi, RNP_LOAD_SAVE_PUBLIC_KEYS);
        assert_false(saved.empty());
        assert_true(contains_bytes(saved, badkey->raw));
        assert_true(contains_bytes(saved, baduid->raw));
    }
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "2fcadf05ffa501bb", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* import secret keys with bad key1 packet - public should be added as well */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/secring-malf-key1.pgp"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_SECRET_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 7);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
    assert_int_equal(keycount, 4);

    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_non_null(key);
    bool secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "326ef111425d14a5", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_false(secret);
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* import secret keys with bad key0 packet */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/secring-malf-key0.pgp"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_SECRET_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 7);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
    assert_int_equal(keycount, 7);

    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid2", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "326ef111425d14a5", &key));
    assert_non_null(key);
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    assert_rnp_success(rnp_key_handle_destroy(key));

    /* import unprotected secret key with wrong crc */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_false(
      import_sec_keys(ffi, "data/test_key_edge_cases/key-25519-tweaked-wrong-crc.asc"));
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);

    /* cleanup */
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_raw_packet_roundtrip)
{
    rnp_ffi_t ffi = NULL;

    /* export a public key with a user ID, signatures and a subkey */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/alice-pub.asc"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "Alice <alice@rnp>", &key));
    assert_non_null(key);
    auto orig = export_key(key);
    assert_false(orig.empty());
    auto reheadered = rewrite_noncanonical_headers(orig);
    assert_false(reheadered.empty());
    assert_true(reheadered != orig);
    assert_rnp_success(rnp_key_handle_destroy(key));
    rnp_ffi_destroy(ffi);

    /* import the re-headered packets and export: the original packet bytes, including
     * their non-canonical headers, must be written back unchanged */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, reheadered.data(), reheadered.size(), false));
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "Alice <alice@rnp>", &key));
    assert_non_null(key);
    auto exported = export_key(key);
    assert_int_equal(exported.size(), reheadered.size());
    assert_true(exported == reheadered);
    assert_rnp_success(rnp_key_handle_destroy(key));
    rnp_ffi_destroy(ffi);

    /* secret key packets are preserved the same way */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_sec_keys(ffi, "data/test_key_edge_cases/key-eg-4096-sec.pgp"));
    assert_rnp_success(
      rnp_locate_key(ffi, "fingerprint", "6541db10cdfcdba89db2dffea8f0408eb3369d8e", &key));
    assert_non_null(key);
    auto origsec = export_key(key, false, true);
    assert_false(origsec.empty());
    auto rehsec = rewrite_noncanonical_headers(origsec);
    assert_false(rehsec.empty());
    assert_true(rehsec != origsec);
    assert_rnp_success(rnp_key_handle_destroy(key));
    rnp_ffi_destroy(ffi);

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_sec_keys(ffi, rehsec.data(), rehsec.size()));
    assert_rnp_success(
      rnp_locate_key(ffi, "fingerprint", "6541db10cdfcdba89db2dffea8f0408eb3369d8e", &key));
    assert_non_null(key);
    auto expsec = export_key(key, false, true);
    assert_int_equal(expsec.size(), rehsec.size());
    assert_true(expsec == rehsec);
    assert_rnp_success(rnp_key_handle_destroy(key));
    rnp_ffi_destroy(ffi);

    /* an unknown-algorithm subkey is skipped on import but its raw packet is preserved */
    std::vector<uint8_t> unknown_subkey;
    {
        pgp_packet_body_t body(PGP_PKT_PUBLIC_SUBKEY);
        body.add_byte(4);
        body.add_uint32(0x5f3f2e10);
        body.add_byte(100);
        body.add(std::vector<uint8_t>(400, 0xab));
        rnp::MemoryDest dst;
        body.write(dst.dst(), true);
        unknown_subkey = dst.to_vector();
    }
    /* a large malformed signature following the unknown subkey is preserved as well,
     * exercising the raw fast path for a sizeable packet */
    std::vector<uint8_t> large_sig;
    {
        pgp_packet_body_t body(PGP_PKT_SIGNATURE);
        body.add_byte(8);
        body.add(std::vector<uint8_t>(512 * 1024, 0x5a));
        rnp::MemoryDest dst;
        body.write(dst.dst(), true);
        large_sig = dst.to_vector();
    }
    auto with_unknown = reheadered;
    with_unknown.insert(with_unknown.end(), unknown_subkey.begin(), unknown_subkey.end());
    with_unknown.insert(with_unknown.end(), large_sig.begin(), large_sig.end());
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, with_unknown.data(), with_unknown.size()));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "Alice <alice@rnp>", &key));
    assert_non_null(key);
    auto exported_unknown = export_key(key);
    assert_true(contains_bytes(exported_unknown, unknown_subkey));
    assert_true(contains_bytes(exported_unknown, large_sig));
    assert_rnp_success(rnp_key_handle_destroy(key));
    rnp_ffi_destroy(ffi);

    /* the keyring cache must preserve the raw packets as well */
    const std::string ring = "raw-packet-roundtrip-ring.gpg";
    {
        std::ofstream out(ring, std::ios::binary | std::ios::trunc);
        assert_true(out.good());
        out.write(reinterpret_cast<const char *>(reheadered.data()), reheadered.size());
        assert_true(out.good());
    }
    std::remove((ring + ".cache").c_str());
    for (int pass = 0; pass < 2; pass++) {
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        assert_rnp_success(rnp_input_from_path(&input, ring.c_str()));
        assert_rnp_success(rnp_load_keys(ffi, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_locate_key(ffi, "userid", "Alice <alice@rnp>", &key));
        assert_non_null(key);
        auto loaded = export_key(key);
        assert_true(loaded == reheadered);
        assert_rnp_success(rnp_key_handle_destroy(key));
        /* writing the key store keeps the raw packets as well */
        auto saved = save_keyring(ffi, RNP_LOAD_SAVE_PUBLIC_KEYS);
        assert_true(saved == reheadered);
        rnp_ffi_destroy(ffi);
        if (!pass) {
            /* the second pass must be served by the cache */
            std::ifstream cache(ring + ".cache", std::ios::binary);
            assert_true(cache.good());
        }
    }
    std::remove(ring.c_str());
    std::remove((ring + ".cache").c_str());
}

TEST_F(rnp_tests, test_ffi_import_keys_error_report)
{
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;
    char *      results = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/pubring-malf-cert.pgp"));
    assert_rnp_success(rnp_import_keys(
      ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, &results));
    rnp_input_destroy(input);
    assert_non_null(results);
    auto jso = nlohmann::ordered_json::parse(results);
    rnp_buffer_destroy(results);
    assert_true(jso.contains("errors"));
    assert_true(jso["errors"].is_array());
    assert_false(jso["errors"].empty());
    bool found_signature_error = false;
    for (const auto &err : jso["errors"]) {
        assert_true(err.is_object());
        assert_true(err.contains("offset"));
        assert_true(err["offset"].is_number_unsigned());
        assert_true(err.contains("tag"));
        assert_true(err["tag"].is_number_integer());
        assert_true(err.contains("type"));
        assert_true(err["type"].is_string());
        assert_true(err.contains("error"));
        assert_true(err["error"].is_string());
        if (err["tag"] == PGP_PKT_SIGNATURE) {
            found_signature_error = true;
            assert_string_equal(err["error"].get<std::string>().c_str(), "Bad format");
            assert_true(err.contains("fingerprint"));
            assert_true(err["fingerprint"].is_string());
            assert_string_equal(err["fingerprint"].get<std::string>().c_str(),
                                "e95a3cbf583aa80a2ccc53aa7bc6709b15c23a4a");
        }
    }
    assert_true(found_signature_error);

    /* a clean import has an empty errors array */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/key-empty-uid.pgp"));
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, &results));
    rnp_input_destroy(input);
    assert_non_null(results);
    jso = nlohmann::ordered_json::parse(results);
    rnp_buffer_destroy(results);
    assert_true(jso.contains("errors"));
    assert_true(jso["errors"].is_array());
    assert_true(jso["errors"].empty());
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_import_non_key_permissive)
{
    /* Regression test for #2736: RNP_LOAD_SAVE_PERMISSIVE must not loop forever on input
     * which does not start with a key packet. */
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;
    const char *data = "hello";

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) data, strlen(data), false));
    assert_int_equal(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL),
                     RNP_ERROR_BAD_STATE);
    rnp_input_destroy(input);

    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) data, strlen(data), false));
    assert_int_equal(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL),
      RNP_ERROR_BAD_STATE);
    rnp_input_destroy(input);

    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) data, strlen(data), false));
    assert_int_equal(
      rnp_load_keys(
        ffi, RNP_KEYSTORE_GPG, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE),
      RNP_ERROR_BAD_FORMAT);
    rnp_input_destroy(input);

    /* a valid key followed by non-key data still fails */
    std::string keydata =
      file_to_str("data/test_stream_key_load/ecc-25519-pub.asc") + "garbage";
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) keydata.data(), keydata.size(), false));
    assert_rnp_failure(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
    rnp_input_destroy(input);

    /* single-key import path also rejects non-key input */
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) data, strlen(data), false));
    assert_rnp_failure(rnp_import_keys(ffi,
                                       input,
                                       RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE |
                                         RNP_LOAD_SAVE_SINGLE,
                                       NULL));
    rnp_input_destroy(input);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_experimental_packet_import)
{
    /* Regression test for https://github.com/rnpgp/rnp/issues/2379:
     * A key with a trailing experimental packet (tag 60-63) must be importable.
     * Since RFC 9580, section 4.3, these are non-critical, so an unknown packet
     * of those types is ignored in default mode as well, see issue #2561. */
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_input_from_path(
      &input, "data/test_stream_key_load/pubkey-with-experimental-pkt.asc"));
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    rnp_input_destroy(input);
    size_t keycount = 255;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 2);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_noncritical_packet_import)
{
    /* Regression test for https://github.com/rnpgp/rnp/issues/2561:
     * RFC 9580, 4.3: packets with type IDs 40-63 are non-critical, so an unknown
     * packet of those types must be ignored wherever it is encountered. Padding
     * packets (section 5.14) must be ignored as well.
     *
     * The fixtures carry a type-41 packet: type 40 is the persistent symmetric
     * key packet when ENABLE_PERSISTENT_SYMMETRIC_KEYS is on, so it would be
     * parsed instead of ignored (see the psk tests). 41 is equally non-critical
     * and unknown in every build. */
    auto import_noncritical = [](const char *file) {
        rnp_ffi_t   ffi = NULL;
        rnp_input_t input = NULL;
        size_t      keycount = 0;

        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        std::string path = std::string("data/test_stream_key_load/") + file;
        assert_rnp_success(rnp_input_from_path(&input, path.c_str()));
        assert_rnp_success(rnp_import_keys(
          ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL));
        rnp_input_destroy(input);
        assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
        assert_int_equal(keycount, 2);
        assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
        assert_int_equal(keycount, 2);
        rnp_ffi_destroy(ffi);
    };

    import_noncritical("key-v4-trailing-noncritical.asc");
    import_noncritical("key-v4-leading-noncritical.asc");
    import_noncritical("key-v4-mid-noncritical.asc");
    import_noncritical("key-v4-trailing-padding.asc");
#if defined(ENABLE_CRYPTO_REFRESH)
    /* The keys from the issue itself are version 6, which requires the
     * crypto-refresh build to be parsed. */
    import_noncritical("key-v6-trailing-noncritical.asc");
    import_noncritical("key-v6-leading-noncritical.asc");
    import_noncritical("key-v6-mid-noncritical.asc");
    import_noncritical("key-v6-trailing-padding.asc");
#endif

    /* Unknown critical packets still invalidate the whole sequence */
    for (auto file : {"key-v4-critical.asc", "key-v4-leading-critical.asc"}) {
        rnp_ffi_t   ffi = NULL;
        rnp_input_t input = NULL;
        size_t      keycount = 255;

        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        std::string path = std::string("data/test_stream_key_load/") + file;
        assert_rnp_success(rnp_input_from_path(&input, path.c_str()));
        assert_rnp_failure(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
        rnp_input_destroy(input);
        /* permissive mode must not rescue an unknown critical packet either */
        assert_rnp_success(rnp_input_from_path(&input, path.c_str()));
        assert_rnp_failure(rnp_import_keys(
          ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
        rnp_input_destroy(input);
        assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
        assert_int_equal(keycount, 0);
        rnp_ffi_destroy(ffi);
    }
}

#if defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_v6_sig_subpackets)
{
    rnp_ffi_t ffi = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, unused_getpasscb, NULL));

    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "EDDSA"));
    assert_rnp_success(rnp_op_generate_set_v6_key(op));
    assert_rnp_success(rnp_op_generate_set_userid(op, "test"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "certify"));
    assert_rnp_success(rnp_op_generate_set_expiration(op, 0));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));

    assert_true(primary->pub->get_sig(0).sig.has_subpkt(
      PGP_SIG_SUBPKT_ISSUER_FPR, false)); // MUST NOT have issuer key id extension
    assert_false(primary->pub->get_sig(0).sig.has_subpkt(
      PGP_SIG_SUBPKT_ISSUER_KEY_ID, false)); // SHOULD have issuer fingerprint

    rnp_key_handle_destroy(primary);
    rnp_op_generate_destroy(op);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_v6_primary_add_subkey_version)
{
    /* RFC 9580, 10.1.1: every subkey of a version 6 primary key must be a
     * version 6 subkey. A subkey added to an existing v6 primary (without
     * an explicit version request) must inherit the primary's version. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_key_provider(ffi, unused_getkeycb, NULL));
    assert_rnp_success(rnp_ffi_set_pass_provider(ffi, unused_getpasscb, NULL));

    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "EDDSA"));
    assert_rnp_success(rnp_op_generate_set_v6_key(op));
    assert_rnp_success(rnp_op_generate_set_userid(op, "test"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
    assert_rnp_success(rnp_op_generate_add_usage(op, "certify"));
    assert_rnp_success(rnp_op_generate_set_expiration(op, 0));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));
    uint32_t version = 0;
    assert_rnp_success(rnp_key_get_version(primary, &version));
    assert_int_equal(version, PGP_V6);

    rnp_op_generate_t subop = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, primary, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(subop, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_add_usage(subop, "encrypt"));
    assert_rnp_success(rnp_op_generate_set_expiration(subop, 0));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_op_generate_get_key(subop, &sub));
    assert_rnp_success(rnp_key_get_version(sub, &version));
    assert_int_equal(version, PGP_V6);

    rnp_key_handle_destroy(sub);
    rnp_op_generate_destroy(subop);
    rnp_key_handle_destroy(primary);
    rnp_op_generate_destroy(op);
    rnp_ffi_destroy(ffi);
}

#if defined(ENABLE_PQC)
static void
check_export_reload_keys(rnp_key_handle_t primary,
                         uint32_t         expected_version,
                         size_t           expected_count,
                         bool             secret,
                         const char *     passphrase,
                         const char *     sign_grip)
{
    rnp_output_t output = NULL;
    uint8_t *    buf = NULL;
    size_t       len = 0;
    uint32_t     export_flags =
      (secret ? RNP_KEY_EXPORT_SECRET : RNP_KEY_EXPORT_PUBLIC) | RNP_KEY_EXPORT_SUBKEYS;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_key_export(primary, output, export_flags));
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    assert_true(len > 0);

    rnp_ffi_t   reload_ffi = NULL;
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_ffi_create(&reload_ffi, "GPG", "GPG"));
    if (passphrase) {
        assert_rnp_success(rnp_ffi_set_pass_provider(
          reload_ffi, ffi_string_password_provider, (void *) passphrase));
    }
    assert_rnp_success(rnp_input_from_memory(&input, buf, len, false));
    uint32_t load_flags = secret ? (RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS) :
                                   RNP_LOAD_SAVE_PUBLIC_KEYS;
    assert_rnp_success(rnp_load_keys(reload_ffi, "GPG", input, load_flags));
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    size_t pubcount = 0;
    size_t seccount = 0;
    assert_rnp_success(rnp_get_public_key_count(reload_ffi, &pubcount));
    assert_rnp_success(rnp_get_secret_key_count(reload_ffi, &seccount));
    assert_int_equal(pubcount, expected_count);
    assert_int_equal(seccount, secret ? expected_count : 0);

    rnp_identifier_iterator_t it = NULL;
    const char *              grip = NULL;
    size_t                    seen = 0;
    assert_rnp_success(rnp_identifier_iterator_create(reload_ffi, &it, "grip"));
    while (rnp_identifier_iterator_next(it, &grip) == RNP_SUCCESS && grip) {
        rnp_key_handle_t kh = NULL;
        uint32_t         ver = 0;
        bool             valid = false;
        assert_rnp_success(rnp_locate_key(reload_ffi, "grip", grip, &kh));
        assert_non_null(kh);
        assert_rnp_success(rnp_key_get_version(kh, &ver));
        assert_int_equal(ver, expected_version);
        assert_rnp_success(rnp_key_is_valid(kh, &valid));
        assert_true(valid);
        rnp_key_handle_destroy(kh);
        seen++;
    }
    rnp_identifier_iterator_destroy(it);
    assert_int_equal(seen, expected_count);

    if (secret && sign_grip) {
        rnp_key_handle_t signer = NULL;
        assert_rnp_success(rnp_locate_key(reload_ffi, "grip", sign_grip, &signer));
        assert_non_null(signer);
        const char *  msg = "issue 2613 roundtrip";
        rnp_input_t   msg_in = NULL;
        rnp_output_t  sig_out = NULL;
        rnp_op_sign_t sign_op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&msg_in, (const uint8_t *) msg, strlen(msg), false));
        assert_rnp_success(rnp_output_to_memory(&sig_out, 0));
        assert_rnp_success(rnp_op_sign_detached_create(&sign_op, reload_ffi, msg_in, sig_out));
        assert_rnp_success(rnp_op_sign_add_signature(sign_op, signer, NULL));
        assert_rnp_success(rnp_op_sign_execute(sign_op));
        rnp_op_sign_destroy(sign_op);
        rnp_input_destroy(msg_in);

        uint8_t *sig_buf = NULL;
        size_t   sig_len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(sig_out, &sig_buf, &sig_len, false));

        rnp_input_t     ver_msg = NULL;
        rnp_input_t     ver_sig = NULL;
        rnp_op_verify_t ver_op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&ver_msg, (const uint8_t *) msg, strlen(msg), false));
        assert_rnp_success(rnp_input_from_memory(&ver_sig, sig_buf, sig_len, false));
        assert_rnp_success(
          rnp_op_verify_detached_create(&ver_op, reload_ffi, ver_msg, ver_sig));
        assert_rnp_success(rnp_op_verify_execute(ver_op));
        rnp_op_verify_signature_t vsig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_at(ver_op, 0, &vsig));
        assert_rnp_success(rnp_op_verify_signature_get_status(vsig));
        rnp_op_verify_destroy(ver_op);
        rnp_input_destroy(ver_sig);
        rnp_input_destroy(ver_msg);
        rnp_output_destroy(sig_out);
        rnp_key_handle_destroy(signer);
    }

    rnp_ffi_destroy(reload_ffi);
}

TEST_F(rnp_tests, test_ffi_pqc_keygen_version_roundtrip)
{
    /* RFC 9980 §3.5: all PQ(/T) algorithms except ML-KEM-768+X25519 require v6
     * keys, and RFC 9580 §10.1.1/10.1.3 require subkeys to match their primary
     * key's version. Regression test for rnpgp/rnp#2613. */

    /* Variant A: classical primary + composite v6-only subkey in one JSON, plus a
     * second classical subkey added separately -> all promoted/inherited to v6. */
    {
        rnp_ffi_t ffi = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

        const char *json = "{"
                           "  \"primary\": {"
                           "    \"type\": \"EDDSA\","
                           "    \"userid\": \"Test A <a@example.com>\","
                           "    \"usage\": [\"certify\"]"
                           "  },"
                           "  \"sub\": {"
                           "    \"type\": \"ML-DSA-65+ED25519\","
                           "    \"usage\": [\"sign\"]"
                           "  }"
                           "}";
        char *results = NULL;
        assert_rnp_success(rnp_generate_key_json(ffi, json, &results));
        auto parsed = nlohmann::ordered_json::parse(results);
        rnp_buffer_destroy(results);
        std::string prim_grip = parsed["primary"]["grip"].get<std::string>();
        std::string pqc_sub_grip = parsed["sub"]["grip"].get<std::string>();

        rnp_key_handle_t primary = NULL;
        rnp_key_handle_t pqc_sub = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "grip", prim_grip.c_str(), &primary));
        assert_rnp_success(rnp_locate_key(ffi, "grip", pqc_sub_grip.c_str(), &pqc_sub));
        char *prim_fp = NULL;
        assert_rnp_success(rnp_key_get_fprint(primary, &prim_fp));
        assert_non_null(prim_fp);

        /* Add a classical subkey to the now-v6 primary via sub-only JSON using
         * its v6 fingerprint (issue #2613 variant B). */
        std::string sub_json = "{"
                               "  \"sub\": {"
                               "    \"primary\": {\"fingerprint\": \"" +
                               std::string(prim_fp) +
                               "\"},"
                               "    \"type\": \"EDDSA\","
                               "    \"usage\": [\"sign\"]"
                               "  }"
                               "}";
        rnp_buffer_destroy(prim_fp);
        results = NULL;
        assert_rnp_success(rnp_generate_key_json(ffi, sub_json.c_str(), &results));
        rnp_buffer_destroy(results);

        uint32_t ver = 0;
        assert_rnp_success(rnp_key_get_version(primary, &ver));
        assert_int_equal(ver, PGP_V6);
        assert_rnp_success(rnp_key_get_version(pqc_sub, &ver));
        assert_int_equal(ver, PGP_V6);

        check_export_reload_keys(primary, PGP_V6, 3, false, NULL, NULL);
        check_export_reload_keys(primary, PGP_V6, 3, true, NULL, pqc_sub_grip.c_str());

        /* Protect with low-memory Argon2 and verify secret export+reload+sign */
        rnp_protection_params_t params = {};
        params.s2k_type = "Argon2";
        params.cipher = "AES256";
        params.aead_alg = "OCB";
        params.argon2_t = 1;
        params.argon2_p = 1;
        params.argon2_m_kib = 8192;
        assert_rnp_success(rnp_key_protect_ex(primary, "testpass", &params));
        assert_rnp_success(rnp_key_protect_ex(pqc_sub, "testpass", &params));
        check_export_reload_keys(primary, PGP_V6, 3, true, "testpass", pqc_sub_grip.c_str());

        rnp_key_handle_destroy(pqc_sub);
        rnp_key_handle_destroy(primary);
        rnp_ffi_destroy(ffi);
    }

    /* Variant B: v6-only PQC primary first, then classical subkey via JSON. */
    {
        rnp_ffi_t ffi = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

        const char *prim_json = "{"
                                "  \"primary\": {"
                                "    \"type\": \"ML-DSA-65+ED25519\","
                                "    \"userid\": \"Test B <b@example.com>\","
                                "    \"usage\": [\"certify\", \"sign\"]"
                                "  }"
                                "}";
        char *results = NULL;
        assert_rnp_success(rnp_generate_key_json(ffi, prim_json, &results));
        auto parsed = nlohmann::ordered_json::parse(results);
        rnp_buffer_destroy(results);
        std::string prim_grip = parsed["primary"]["grip"].get<std::string>();

        std::string sub_json = "{"
                               "  \"sub\": {"
                               "    \"primary\": {\"grip\": \"" +
                               prim_grip +
                               "\"},"
                               "    \"type\": \"EDDSA\","
                               "    \"usage\": [\"sign\"]"
                               "  }"
                               "}";
        results = NULL;
        assert_rnp_success(rnp_generate_key_json(ffi, sub_json.c_str(), &results));
        auto sub_parsed = nlohmann::ordered_json::parse(results);
        rnp_buffer_destroy(results);
        std::string sub_grip = sub_parsed["sub"]["grip"].get<std::string>();

        rnp_key_handle_t primary = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "grip", prim_grip.c_str(), &primary));
        check_export_reload_keys(primary, PGP_V6, 2, false, NULL, NULL);
        check_export_reload_keys(primary, PGP_V6, 2, true, NULL, sub_grip.c_str());

        rnp_key_handle_destroy(primary);
        rnp_ffi_destroy(ffi);
    }

    /* Classical-only JSON and ML-KEM-768+X25519 subkey stay v4 per RFC 9980 §3.5. */
    {
        rnp_ffi_t ffi = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

        const char *json_v4_pqc = "{"
                                  "  \"primary\": {"
                                  "    \"type\": \"EDDSA\","
                                  "    \"userid\": \"Test V4 <v4@example.com>\","
                                  "    \"usage\": [\"certify\", \"sign\"]"
                                  "  },"
                                  "  \"sub\": {"
                                  "    \"type\": \"ML-KEM-768+X25519\","
                                  "    \"usage\": [\"encrypt\"]"
                                  "  }"
                                  "}";
        char *results = NULL;
        assert_rnp_success(rnp_generate_key_json(ffi, json_v4_pqc, &results));
        auto parsed = nlohmann::ordered_json::parse(results);
        rnp_buffer_destroy(results);
        std::string prim_grip = parsed["primary"]["grip"].get<std::string>();

        rnp_key_handle_t primary = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "grip", prim_grip.c_str(), &primary));
        check_export_reload_keys(primary, PGP_V4, 2, false, NULL, NULL);
        check_export_reload_keys(primary, PGP_V4, 2, true, NULL, prim_grip.c_str());

        /* Attaching a v6-only PQC subkey to an existing v4 primary must fail */
        std::string bad_sub_json = "{"
                                   "  \"sub\": {"
                                   "    \"primary\": {\"grip\": \"" +
                                   prim_grip +
                                   "\"},"
                                   "    \"type\": \"ML-DSA-65+ED25519\","
                                   "    \"usage\": [\"sign\"]"
                                   "  }"
                                   "}";
        results = NULL;
        assert_rnp_failure(rnp_generate_key_json(ffi, bad_sub_json.c_str(), &results));
        assert_null(results);

        rnp_op_generate_t subop = NULL;
        assert_rnp_success(
          rnp_op_generate_subkey_create(&subop, ffi, primary, "ML-DSA-65+ED25519"));
        assert_rnp_success(rnp_op_generate_add_usage(subop, "sign"));
        assert_rnp_failure(rnp_op_generate_execute(subop));
        /* Even forcing v6 on the subkey op must fail because the primary is v4 */
        assert_rnp_success(rnp_op_generate_set_v6_key(subop));
        assert_rnp_failure(rnp_op_generate_execute(subop));
        rnp_op_generate_destroy(subop);

        rnp_key_handle_destroy(primary);
        rnp_ffi_destroy(ffi);
    }

    /* rnp_generate_key_ex with classical primary + v6-only PQC subkey promotes to v6. */
    {
        rnp_ffi_t        ffi = NULL;
        rnp_key_handle_t primary = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        assert_rnp_success(rnp_generate_key_ex(ffi,
                                               "EDDSA",
                                               "ML-DSA-65+ED25519",
                                               0,
                                               0,
                                               NULL,
                                               NULL,
                                               "Test Ex <ex@example.com>",
                                               NULL,
                                               &primary));
        check_export_reload_keys(primary, PGP_V6, 2, false, NULL, NULL);
        check_export_reload_keys(primary, PGP_V6, 2, true, NULL, NULL);
        rnp_key_handle_destroy(primary);
        rnp_ffi_destroy(ffi);
    }
}

TEST_F(rnp_tests, test_ffi_pqc_op_generate_subkey_certify_only)
{
    /* Regression test for rnpgp/rnp#2614: a certify-only v6 primary key must be
     * able to bind PQC signing and encryption subkeys via rnp_op_generate_subkey_create(). */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ED25519"));
    assert_rnp_success(rnp_op_generate_set_v6_key(op));
    assert_rnp_success(rnp_op_generate_clear_usage(op));
    assert_rnp_success(rnp_op_generate_add_usage(op, "certify"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "Certify Only <cert@example.com>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));
    assert_non_null(primary);
    rnp_op_generate_destroy(op);

    /* Add an ML-DSA-65+ED25519 signing subkey via the op_generate FFI path. */
    rnp_op_generate_t subop = NULL;
    assert_rnp_success(
      rnp_op_generate_subkey_create(&subop, ffi, primary, "ML-DSA-65+ED25519"));
    assert_rnp_success(rnp_op_generate_clear_usage(subop));
    assert_rnp_success(rnp_op_generate_add_usage(subop, "sign"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_key_handle_t sign_sub = NULL;
    assert_rnp_success(rnp_op_generate_get_key(subop, &sign_sub));
    assert_non_null(sign_sub);
    rnp_op_generate_destroy(subop);

    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(sign_sub, &alg));
    assert_string_equal(alg, "ML-DSA-65+ED25519");
    rnp_buffer_destroy(alg);
    char *sign_grip = NULL;
    assert_rnp_success(rnp_key_get_grip(sign_sub, &sign_grip));
    assert_non_null(sign_grip);
    char *sign_fp = NULL;
    assert_rnp_success(rnp_key_get_fprint(sign_sub, &sign_fp));
    assert_non_null(sign_fp);
    assert_int_equal(strlen(sign_fp), 64);
    rnp_buffer_destroy(sign_fp);

    /* Add an ML-KEM-768+X25519 encryption subkey to the same certify-only primary. */
    subop = NULL;
    assert_rnp_success(
      rnp_op_generate_subkey_create(&subop, ffi, primary, "ML-KEM-768+X25519"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_key_handle_t enc_sub = NULL;
    assert_rnp_success(rnp_op_generate_get_key(subop, &enc_sub));
    assert_non_null(enc_sub);
    rnp_op_generate_destroy(subop);

    /* Add an SLH-DSA-SHAKE-128f signing subkey as well. */
    subop = NULL;
    assert_rnp_success(
      rnp_op_generate_subkey_create(&subop, ffi, primary, "SLH-DSA-SHAKE-128f"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_op_generate_destroy(subop);

    /* Export, reload, and sign/verify with the composite subkey. */
    check_export_reload_keys(primary, PGP_V6, 4, false, NULL, NULL);
    check_export_reload_keys(primary, PGP_V6, 4, true, NULL, sign_grip);

    /* Also confirm rnp_op_generate_create works directly for RFC 9980 signing algs. */
    rnp_op_generate_t pqc_prim_op = NULL;
    assert_rnp_success(rnp_op_generate_create(&pqc_prim_op, ffi, "ML-DSA-65+ED25519"));
    assert_rnp_success(rnp_op_generate_clear_usage(pqc_prim_op));
    assert_rnp_success(rnp_op_generate_add_usage(pqc_prim_op, "certify"));
    assert_rnp_success(
      rnp_op_generate_set_userid(pqc_prim_op, "PQC Primary <pqc@example.com>"));
    assert_rnp_success(rnp_op_generate_execute(pqc_prim_op));
    rnp_key_handle_t pqc_prim = NULL;
    assert_rnp_success(rnp_op_generate_get_key(pqc_prim_op, &pqc_prim));
    assert_non_null(pqc_prim);
    rnp_op_generate_destroy(pqc_prim_op);

    rnp_op_generate_t pqc_sub_op = NULL;
    assert_rnp_success(
      rnp_op_generate_subkey_create(&pqc_sub_op, ffi, pqc_prim, "ML-KEM-1024+X448"));
    assert_rnp_success(rnp_op_generate_execute(pqc_sub_op));
    rnp_op_generate_destroy(pqc_sub_op);
    check_export_reload_keys(pqc_prim, PGP_V6, 2, false, NULL, NULL);
    check_export_reload_keys(pqc_prim, PGP_V6, 2, true, NULL, NULL);

    rnp_buffer_destroy(sign_grip);
    rnp_key_handle_destroy(pqc_prim);
    rnp_key_handle_destroy(enc_sub);
    rnp_key_handle_destroy(sign_sub);
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
/* RFC 9980 algorithm names: the signature algorithms may be used for a primary key and
 * for a subkey, the composite KEM algorithms only for a subkey. */
static const char *const pqc_sign_alg_names[] = {RNP_ALGNAME_DILITHIUM3_ED25519,
                                                 RNP_ALGNAME_DILITHIUM5_ED448,
                                                 RNP_ALGNAME_DILITHIUM3_P384,
                                                 RNP_ALGNAME_DILITHIUM5_P521,
                                                 RNP_ALGNAME_DILITHIUM3_BP384,
                                                 RNP_ALGNAME_DILITHIUM5_BP512,
                                                 RNP_ALGNAME_SPHINCSPLUS_SHAKE_128f,
                                                 RNP_ALGNAME_SPHINCSPLUS_SHAKE_128s,
                                                 RNP_ALGNAME_SPHINCSPLUS_SHAKE_256s};

static const char *const pqc_kem_alg_names[] = {RNP_ALGNAME_KYBER768_X25519,
                                                RNP_ALGNAME_KYBER1024_X448,
                                                RNP_ALGNAME_KYBER768_P384,
                                                RNP_ALGNAME_KYBER1024_P521,
                                                RNP_ALGNAME_KYBER768_BP384,
                                                RNP_ALGNAME_KYBER1024_BP512};

/* Sign a message with the key and verify the signature. */
static void
check_sign_verify(rnp_ffi_t ffi, rnp_key_handle_t key)
{
    const char *  msg = "RFC 9980 key";
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t op = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg, strlen(msg), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
    assert_rnp_success(rnp_op_sign_execute(op));
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);

    uint8_t *sig = NULL;
    size_t   siglen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &sig, &siglen, false));
    assert_true(siglen > 0);
    rnp_input_t     msginput = NULL;
    rnp_input_t     siginput = NULL;
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&msginput, (const uint8_t *) msg, strlen(msg), false));
    assert_rnp_success(rnp_input_from_memory(&siginput, sig, siglen, false));
    assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, msginput, siginput));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_op_verify_signature_t siginfo = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &siginfo));
    assert_rnp_success(rnp_op_verify_signature_get_status(siginfo));
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(siginput);
    rnp_input_destroy(msginput);
    rnp_output_destroy(output);
}

/* Encrypt a message to the key and decrypt it back. */
static void
check_encrypt_decrypt(rnp_ffi_t ffi, rnp_key_handle_t key)
{
    const char *     msg = "RFC 9980 key";
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg, strlen(msg), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, key));
    assert_rnp_success(rnp_op_encrypt_set_armor(op, false));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);

    uint8_t *    enc = NULL;
    size_t       enclen = 0;
    rnp_input_t  encinput = NULL;
    rnp_output_t decout = NULL;
    assert_rnp_success(rnp_output_memory_get_buf(output, &enc, &enclen, false));
    assert_true(enclen > 0);
    assert_rnp_success(rnp_input_from_memory(&encinput, enc, enclen, false));
    assert_rnp_success(rnp_output_to_memory(&decout, 0));
    assert_rnp_success(rnp_decrypt(ffi, encinput, decout));
    uint8_t *dec = NULL;
    size_t   declen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(decout, &dec, &declen, false));
    assert_int_equal(declen, strlen(msg));
    assert_memory_equal(dec, msg, declen);
    rnp_input_destroy(encinput);
    rnp_output_destroy(decout);
    rnp_output_destroy(output);
}

/* Add a subkey to the primary key via rnp_op_generate_subkey_create() and check the
 * algorithm name and the version of the result. */
static void
add_pqc_subkey(rnp_ffi_t         ffi,
               rnp_key_handle_t  primary,
               const char *      alg,
               const char *      usage,
               rnp_key_handle_t *sub)
{
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&op, ffi, primary, alg));
    assert_rnp_success(rnp_op_generate_clear_usage(op));
    assert_rnp_success(rnp_op_generate_add_usage(op, usage));
    assert_rnp_success(rnp_op_generate_execute(op));
    assert_rnp_success(rnp_op_generate_get_key(op, sub));
    assert_non_null(*sub);
    rnp_op_generate_destroy(op);

    char *sub_alg = NULL;
    assert_rnp_success(rnp_key_get_alg(*sub, &sub_alg));
    assert_string_equal(sub_alg, alg);
    rnp_buffer_destroy(sub_alg);
    uint32_t version = 0;
    assert_rnp_success(rnp_key_get_version(*sub, &version));
    assert_int_equal(version, PGP_V6);
    bool valid = false;
    assert_rnp_success(rnp_key_is_valid(*sub, &valid));
    assert_true(valid);
}

TEST_F(rnp_tests, test_ffi_op_generate_profile)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_op_generate_t op = NULL;

    /* argument checks */
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "RSA"));
    assert_rnp_failure(rnp_op_generate_set_profile(NULL, "rfc4880"));
    assert_rnp_failure(rnp_op_generate_set_profile(op, NULL));
    assert_rnp_failure(rnp_op_generate_set_profile(op, "unknown"));
    assert_rnp_failure(rnp_op_generate_set_profile(op, "fips"));

    /* rfc4880 profile selects RSA, version 4 */
    assert_rnp_success(rnp_op_generate_set_profile(op, "rfc4880"));
    assert_rnp_success(rnp_op_generate_set_bits(op, 1024));
    assert_rnp_success(rnp_op_generate_set_userid(op, "profile-4880@rnp"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));
    char *alg = NULL;
    assert_rnp_success(rnp_key_get_alg(primary, &alg));
    assert_string_equal(alg, "RSA");
    rnp_buffer_destroy(alg);
    uint32_t version = 0;
    assert_rnp_success(rnp_key_get_version(primary, &version));
    assert_int_equal(version, PGP_V4);
    rnp_op_generate_destroy(op);
    op = NULL;

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    /* a version 6 profile cannot be selected for a subkey of a version 4 key */
    rnp_op_generate_t subop = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, primary, "RSA"));
    assert_rnp_failure(rnp_op_generate_set_profile(subop, "rfc9980"));
    rnp_op_generate_destroy(subop);
    subop = NULL;

    /* rfc9980 profile selects the post-quantum algorithms and version 6 */
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_profile(op, "security"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "profile-9980@rnp"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t pqc_primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &pqc_primary));
    assert_rnp_success(rnp_key_get_alg(pqc_primary, &alg));
    assert_string_equal(alg, "ML-DSA-65+ED25519");
    rnp_buffer_destroy(alg);
    assert_rnp_success(rnp_key_get_version(pqc_primary, &version));
    assert_int_equal(version, PGP_V6);
    bool allow = false;
    assert_rnp_success(rnp_key_allows_usage(pqc_primary, "sign", &allow));
    assert_true(allow);
    assert_rnp_success(rnp_key_allows_usage(pqc_primary, "certify", &allow));
    assert_true(allow);
    rnp_op_generate_destroy(op);
    op = NULL;

    assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, pqc_primary, "RSA"));
    assert_rnp_success(rnp_op_generate_set_profile(subop, "rfc9980"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_key_handle_t pqc_sub = NULL;
    assert_rnp_success(rnp_op_generate_get_key(subop, &pqc_sub));
    assert_rnp_success(rnp_key_get_alg(pqc_sub, &alg));
    assert_string_equal(alg, RNP_ALGNAME_KYBER768_X25519);
    rnp_buffer_destroy(alg);
    assert_rnp_success(rnp_key_get_version(pqc_sub, &version));
    assert_int_equal(version, PGP_V6);
    assert_rnp_success(rnp_key_allows_usage(pqc_sub, "encrypt", &allow));
    assert_true(allow);
    rnp_op_generate_destroy(subop);
    subop = NULL;

    /* rfc9580 profile generates an ED448 primary with an X448 subkey */
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_profile(op, "performance"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t ed_primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &ed_primary));
    assert_rnp_success(rnp_key_get_alg(ed_primary, &alg));
    assert_string_equal(alg, RNP_ALGNAME_ED448);
    rnp_buffer_destroy(alg);
    assert_rnp_success(rnp_key_get_version(ed_primary, &version));
    assert_int_equal(version, PGP_V6);
    rnp_op_generate_destroy(op);
    op = NULL;
    rnp_key_handle_destroy(ed_primary);

    /* draft-dkg-openpgp-compat-2026-02 selects a v4 NIST P-384 ECDSA primary
     * and NIST P-384 ECDH subkey; rnpsop adds the ML-KEM-768+X25519 subkey. */
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "RSA"));
    assert_rnp_success(rnp_op_generate_set_profile(op, "draft-dkg-openpgp-compat-2026-02"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "compat-2026@rnp"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t compat_primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &compat_primary));
    assert_rnp_success(rnp_key_get_alg(compat_primary, &alg));
    assert_string_equal(alg, RNP_ALGNAME_ECDSA);
    rnp_buffer_destroy(alg);
    assert_rnp_success(rnp_key_get_version(compat_primary, &version));
    assert_int_equal(version, PGP_V4);
    char *curve = NULL;
    assert_rnp_success(rnp_key_get_curve(compat_primary, &curve));
    assert_string_equal(curve, "NIST P-384");
    rnp_buffer_destroy(curve);
    uint32_t expiration = 0;
    assert_rnp_success(rnp_key_get_expiration(compat_primary, &expiration));
    assert_int_equal(expiration, 730u * 24u * 60u * 60u);
    rnp_uid_handle_t compat_uid = NULL;
    assert_rnp_success(rnp_key_get_uid_handle_at(compat_primary, 0, &compat_uid));
    size_t sig_count = 0;
    assert_rnp_success(rnp_uid_get_signature_count(compat_uid, &sig_count));
    assert_true(sig_count > 0);
    rnp_signature_handle_t compat_sig = NULL;
    assert_rnp_success(rnp_uid_get_signature_at(compat_uid, 0, &compat_sig));
    char *hash_alg = NULL;
    assert_rnp_success(rnp_signature_get_hash_alg(compat_sig, &hash_alg));
    assert_string_equal(hash_alg, "SHA384");
    rnp_buffer_destroy(hash_alg);
    size_t pref_count = 0;
    assert_rnp_success(rnp_signature_get_preferred_alg_count(compat_sig, &pref_count));
    assert_int_equal(pref_count, 1);
    char *pref_alg = NULL;
    assert_rnp_success(rnp_signature_get_preferred_alg(compat_sig, 0, &pref_alg));
    assert_string_equal(pref_alg, "AES256");
    rnp_buffer_destroy(pref_alg);
    uint32_t features = 0;
    assert_rnp_success(rnp_signature_get_features(compat_sig, &features));
    assert_int_equal(features, RNP_KEY_FEATURE_MDC | PGP_KEY_FEATURE_SEIPDV2);
    rnp_signature_handle_destroy(compat_sig);
    rnp_uid_handle_destroy(compat_uid);
    rnp_op_generate_destroy(op);
    op = NULL;

    assert_rnp_success(rnp_op_generate_subkey_create(&subop, ffi, compat_primary, "RSA"));
    assert_rnp_success(rnp_op_generate_set_profile(subop, "draft-dkg-openpgp-compat-2026-02"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    rnp_key_handle_t compat_sub = NULL;
    assert_rnp_success(rnp_op_generate_get_key(subop, &compat_sub));
    assert_rnp_success(rnp_key_get_alg(compat_sub, &alg));
    assert_string_equal(alg, RNP_ALGNAME_ECDH);
    rnp_buffer_destroy(alg);
    assert_rnp_success(rnp_key_get_version(compat_sub, &version));
    assert_int_equal(version, PGP_V4);
    assert_rnp_success(rnp_key_allows_usage(compat_sub, "encrypt", &allow));
    assert_true(allow);
    assert_rnp_success(rnp_key_get_curve(compat_sub, &curve));
    assert_string_equal(curve, "NIST P-384");
    rnp_buffer_destroy(curve);
    assert_rnp_success(rnp_key_get_expiration(compat_sub, &expiration));
    assert_int_equal(expiration, 730u * 24u * 60u * 60u);
    rnp_op_generate_destroy(subop);
    subop = NULL;

    rnp_op_generate_t compat_pqc_op = NULL;
    rnp_key_handle_t  compat_pqc_sub = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(
      &compat_pqc_op, ffi, compat_primary, RNP_ALGNAME_KYBER768_X25519));
    assert_rnp_success(rnp_op_generate_clear_usage(compat_pqc_op));
    assert_rnp_success(rnp_op_generate_add_usage(compat_pqc_op, "encrypt"));
    assert_rnp_success(rnp_op_generate_execute(compat_pqc_op));
    assert_rnp_success(rnp_op_generate_get_key(compat_pqc_op, &compat_pqc_sub));
    assert_rnp_success(rnp_key_get_alg(compat_pqc_sub, &alg));
    assert_string_equal(alg, RNP_ALGNAME_KYBER768_X25519);
    rnp_buffer_destroy(alg);
    assert_rnp_success(rnp_key_get_version(compat_pqc_sub, &version));
    assert_int_equal(version, PGP_V4);
    rnp_op_generate_destroy(compat_pqc_op);
    rnp_key_handle_destroy(compat_pqc_sub);
    rnp_key_handle_destroy(compat_sub);
    rnp_key_handle_destroy(compat_primary);
    rnp_key_handle_destroy(pqc_sub);
    rnp_key_handle_destroy(pqc_primary);
#endif

    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_pqc_op_generate_all_algs)
{
    /* rnpgp/rnp#2614: every RFC 9980 algorithm name is accepted by the
     * rnp_op_generate_* FFI, as it already is by the JSON key generation. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* Version 6 primary key restricted to the certification usage, as used when
     * signing is delegated to subkeys. */
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ED25519"));
    assert_rnp_success(rnp_op_generate_set_v6_key(op));
    assert_rnp_success(rnp_op_generate_clear_usage(op));
    assert_rnp_success(rnp_op_generate_add_usage(op, "certify"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "RFC 9980 <pqc@example.com>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));
    assert_non_null(primary);
    rnp_op_generate_destroy(op);

    std::vector<rnp_key_handle_t> subs;
    for (const char *alg : pqc_sign_alg_names) {
        rnp_key_handle_t sub = NULL;
        add_pqc_subkey(ffi, primary, alg, "sign", &sub);
        bool capable = false;
        assert_rnp_success(rnp_key_allows_usage(sub, "sign", &capable));
        assert_true(capable);
        subs.push_back(sub);
    }
    for (const char *alg : pqc_kem_alg_names) {
        rnp_key_handle_t sub = NULL;
        add_pqc_subkey(ffi, primary, alg, "encrypt", &sub);
        bool capable = false;
        assert_rnp_success(rnp_key_allows_usage(sub, "encrypt", &capable));
        assert_true(capable);
        subs.push_back(sub);
    }
    assert_int_equal(subs.size(), 15);

    /* Export the primary key with all of its subkeys, load them back and use each key. */
    rnp_output_t output = NULL;
    uint8_t *    buf = NULL;
    size_t       len = 0;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(
      rnp_key_export(primary, output, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS));
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    assert_true(len > 0);

    rnp_ffi_t   reload_ffi = NULL;
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_ffi_create(&reload_ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_input_from_memory(&input, buf, len, false));
    assert_rnp_success(rnp_load_keys(
      reload_ffi, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_input_destroy(input);
    /* buf is owned by output, and the input does not copy it. */
    rnp_output_destroy(output);

    size_t keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(reload_ffi, &keycount));
    assert_int_equal(keycount, 16);
    assert_rnp_success(rnp_get_secret_key_count(reload_ffi, &keycount));
    assert_int_equal(keycount, 16);

    rnp_identifier_iterator_t it = NULL;
    const char *              grip = NULL;
    size_t                    signers = 0;
    size_t                    recipients = 0;
    assert_rnp_success(rnp_identifier_iterator_create(reload_ffi, &it, "grip"));
    while (rnp_identifier_iterator_next(it, &grip) == RNP_SUCCESS && grip) {
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(reload_ffi, "grip", grip, &key));
        assert_non_null(key);
        uint32_t version = 0;
        assert_rnp_success(rnp_key_get_version(key, &version));
        assert_int_equal(version, PGP_V6);
        bool can_sign = false;
        bool can_encrypt = false;
        assert_rnp_success(rnp_key_allows_usage(key, "sign", &can_sign));
        assert_rnp_success(rnp_key_allows_usage(key, "encrypt", &can_encrypt));
        if (can_sign) {
            check_sign_verify(reload_ffi, key);
            signers++;
        }
        if (can_encrypt) {
            check_encrypt_decrypt(reload_ffi, key);
            recipients++;
        }
        rnp_key_handle_destroy(key);
    }
    rnp_identifier_iterator_destroy(it);
    rnp_ffi_destroy(reload_ffi);
    assert_int_equal(signers, 9);
    assert_int_equal(recipients, 6);

    /* The signature algorithms are also accepted for a primary key. */
    for (const char *alg : pqc_sign_alg_names) {
        op = NULL;
        assert_rnp_success(rnp_op_generate_create(&op, ffi, alg));
        assert_rnp_success(rnp_op_generate_set_userid(op, "RFC 9980 primary"));
        assert_rnp_success(rnp_op_generate_execute(op));
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_op_generate_get_key(op, &key));
        assert_non_null(key);
        rnp_op_generate_destroy(op);

        char *key_alg = NULL;
        assert_rnp_success(rnp_key_get_alg(key, &key_alg));
        assert_string_equal(key_alg, alg);
        rnp_buffer_destroy(key_alg);
        uint32_t version = 0;
        assert_rnp_success(rnp_key_get_version(key, &version));
        assert_int_equal(version, PGP_V6);
        bool capable = false;
        assert_rnp_success(rnp_key_allows_usage(key, "certify", &capable));
        assert_true(capable);
        /* The self-signature is made with the new primary key, so a valid certificate
         * proves that the key signs. */
        bool valid = false;
        assert_rnp_success(rnp_key_is_valid(key, &valid));
        assert_true(valid);
        rnp_key_handle_destroy(key);
    }

    for (rnp_key_handle_t sub : subs) {
        rnp_key_handle_destroy(sub);
    }
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}
#endif

TEST_F(rnp_tests, test_ffi_v6_cert_import)
{
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;
    size_t      keycount = 255;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/RFC9580/A.3.transferable-pubkey-v6.asc"));
    assert_rnp_success(
      rnp_import_keys(ffi,
                      input,
                      RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SINGLE | RNP_LOAD_SAVE_BASE64,
                      NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 2);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);

    /* check that fingerprint is correct by checking the fingerprint in the signature (coming
      from the correct input data) vs the computed fingerprint value of the primary key.
      Issuer fingerprint is the primary's key fingerprint for the primary and its subkeys */
    pgp::Fingerprint primary_fp;
    for (rnp::Key key : ffi->pubring->keys) {
        if (key.is_primary()) {
            primary_fp = key.fp();
        }
    }

    for (rnp::Key key : ffi->pubring->keys) {
        /* get first sig and its issuer fpr subpacket */
        rnp::Signature subsig = key.get_sig(0);
        auto issuer_fpr = subsig.sig.get_subpkt(pgp::pkt::sigsub::Type::IssuerFingerprint);
        assert_non_null(issuer_fpr);

        /* check that fingerprints match */
        assert_int_equal(key.fp().size(), PGP_FINGERPRINT_V6_SIZE);
        assert_memory_equal(issuer_fpr->data().data() + 1,
                            primary_fp.data(),
                            primary_fp.size()); // first byte in data is the version - skip
    }
    rnp_ffi_destroy(ffi);
}

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_pqc_certs)
{
    std::vector<std::pair<std::string, std::string>> pub_sec_keys = {
      {"data/draft-ietf-openpgp-pqc/v4-eddsa-sample-pk.asc",
       "data/draft-ietf-openpgp-pqc/v4-eddsa-sample-sk.asc"},
      {"data/draft-ietf-openpgp-pqc/v6-eddsa-sample-pk.asc",
       "data/draft-ietf-openpgp-pqc/v6-eddsa-sample-sk.asc"},
      {"data/draft-ietf-openpgp-pqc/v6-mldsa-65-sample-pk.asc",
       "data/draft-ietf-openpgp-pqc/v6-mldsa-65-sample-sk.asc"},
      {"data/draft-ietf-openpgp-pqc/v6-mldsa-87-sample-pk.asc",
       "data/draft-ietf-openpgp-pqc/v6-mldsa-87-sample-sk.asc"},
      {"data/draft-ietf-openpgp-pqc/v6-slhdsa-128s-sample-pk.asc",
       "data/draft-ietf-openpgp-pqc/v6-slhdsa-128s-sample-sk.asc"},
      /* additional nist/bp combinations */
      {"data/draft-ietf-openpgp-pqc-nist-bp-comp/pubkey-primary41-sub37.asc",
       "data/draft-ietf-openpgp-pqc-nist-bp-comp/seckey-primary41-sub37.asc"},
      {"data/draft-ietf-openpgp-pqc-nist-bp-comp/pubkey-primary42-sub38.asc",
       "data/draft-ietf-openpgp-pqc-nist-bp-comp/seckey-primary42-sub38.asc"},
      {"data/draft-ietf-openpgp-pqc-nist-bp-comp/pubkey-primary43-sub39.asc",
       "data/draft-ietf-openpgp-pqc-nist-bp-comp/seckey-primary43-sub39.asc"},
      {"data/draft-ietf-openpgp-pqc-nist-bp-comp/pubkey-primary44-sub40.asc",
       "data/draft-ietf-openpgp-pqc-nist-bp-comp/seckey-primary44-sub40.asc"}};

    for (auto pub_sec_key : pub_sec_keys) {
        int expected_keys = 2;
        /* Public */
        rnp_ffi_t   ffi = NULL;
        rnp_input_t input = NULL;
        size_t      keycount = 255;
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        assert_rnp_success(rnp_input_from_path(&input, pub_sec_key.first.c_str()));
        assert_rnp_success(rnp_import_keys(ffi,
                                           input,
                                           RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SINGLE |
                                             RNP_LOAD_SAVE_BASE64,
                                           NULL));
        rnp_input_destroy(input);
        assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
        assert_int_equal(keycount, expected_keys);
        assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
        assert_int_equal(keycount, 0);
        rnp_ffi_destroy(ffi);

        /* Private  */
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        assert_rnp_success(rnp_input_from_path(&input, pub_sec_key.second.c_str()));
        assert_rnp_success(rnp_import_keys(ffi,
                                           input,
                                           RNP_LOAD_SAVE_SECRET_KEYS | RNP_LOAD_SAVE_SINGLE |
                                             RNP_LOAD_SAVE_BASE64,
                                           NULL));
        rnp_input_destroy(input);
        assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
        assert_int_equal(keycount, expected_keys);
        rnp_ffi_destroy(ffi);
    }
}
#endif

TEST_F(rnp_tests, test_ffi_v6_seckey_import)
{
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;
    size_t      keycount = 255;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/RFC9580/A.4.transferable-seckey-v6.asc"));
    assert_rnp_success(
      rnp_import_keys(ffi,
                      input,
                      RNP_LOAD_SAVE_SECRET_KEYS | RNP_LOAD_SAVE_SINGLE | RNP_LOAD_SAVE_BASE64,
                      NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_get_secret_key_count(ffi, &keycount));
    assert_int_equal(keycount, 2);
    rnp_ffi_destroy(ffi);
}
#endif

TEST_F(rnp_tests, test_ffi_iterated_key_import)
{
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;
    uint32_t    flags =
      RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS | RNP_LOAD_SAVE_SINGLE;

    /* two primary keys with attached subkeys in binary keyring */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_input_from_path(&input, "data/keyrings/1/pubring.gpg"));
    nlohmann::ordered_json jso;
    assert_true(check_import_keys_ex(ffi, &jso, flags, input, 4, 4, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "e95a3cbf583aa80a2ccc53aa7bc6709b15c23a4a"));
    assert_true(
      check_key_status(jso, 1, "new", "none", "e332b27caf4742a11baa677f1ed63ee56fadc34d"));
    assert_true(
      check_key_status(jso, 2, "new", "none", "c5b15209940a7816a7af3fb51d7e8a5393c997a8"));
    assert_true(
      check_key_status(jso, 3, "new", "none", "5cd46d2a0bd0b8cfe0b130ae8a05b89fad5aded1"));
    /* json_object_put removed: jso */

    assert_true(check_import_keys_ex(ffi, &jso, flags, input, 3, 7, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "be1c4ab951f4c2f6b604c7f82fcadf05ffa501bb"));
    assert_true(
      check_key_status(jso, 1, "new", "none", "a3e94de61a8cb229413d348e54505a936a4a970e"));
    assert_true(
      check_key_status(jso, 2, "new", "none", "57f8ed6e5c197db63c60ffaf326ef111425d14a5"));
    /* json_object_put removed: jso */

    char *results = NULL;
    assert_int_equal(RNP_ERROR_EOF, rnp_import_keys(ffi, input, flags, &results));
    assert_null(results);
    rnp_input_destroy(input);

    /* public + secret key, armored separately */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_rnp_success(rnp_input_from_path(&input, "data/test_stream_key_merge/key-both.asc"));
    assert_true(check_import_keys_ex(ffi, &jso, flags, input, 3, 3, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "090bd712a1166be572252c3c9747d2a6b3a63124"));
    assert_true(
      check_key_status(jso, 1, "new", "none", "51b45a4c74917272e4e34180af1114a47f5f5b28"));
    assert_true(
      check_key_status(jso, 2, "new", "none", "5fe514a54816e1b331686c2c16cd16f267ccdd4f"));
    /* json_object_put removed: jso */

    assert_true(check_import_keys_ex(ffi, &jso, flags, input, 3, 3, 3));
    assert_true(check_key_status(
      jso, 0, "unchanged", "new", "090bd712a1166be572252c3c9747d2a6b3a63124"));
    assert_true(check_key_status(
      jso, 1, "unchanged", "new", "51b45a4c74917272e4e34180af1114a47f5f5b28"));
    assert_true(check_key_status(
      jso, 2, "unchanged", "new", "5fe514a54816e1b331686c2c16cd16f267ccdd4f"));
    /* json_object_put removed: jso */

    assert_int_equal(RNP_ERROR_EOF, rnp_import_keys(ffi, input, flags, &results));
    assert_null(results);
    rnp_input_destroy(input);

    /* public keyring, enarmored */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_rnp_success(rnp_input_from_path(&input, "data/keyrings/1/pubring.gpg.asc"));
    flags |= RNP_LOAD_SAVE_PERMISSIVE;
    assert_true(check_import_keys_ex(ffi, &jso, flags, input, 4, 4, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "e95a3cbf583aa80a2ccc53aa7bc6709b15c23a4a"));
    assert_true(
      check_key_status(jso, 1, "new", "none", "e332b27caf4742a11baa677f1ed63ee56fadc34d"));
    assert_true(
      check_key_status(jso, 2, "new", "none", "c5b15209940a7816a7af3fb51d7e8a5393c997a8"));
    assert_true(
      check_key_status(jso, 3, "new", "none", "5cd46d2a0bd0b8cfe0b130ae8a05b89fad5aded1"));
    /* json_object_put removed: jso */

    assert_true(check_import_keys_ex(ffi, &jso, flags, input, 3, 7, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "be1c4ab951f4c2f6b604c7f82fcadf05ffa501bb"));
    assert_true(
      check_key_status(jso, 1, "new", "none", "a3e94de61a8cb229413d348e54505a936a4a970e"));
    assert_true(
      check_key_status(jso, 2, "new", "none", "57f8ed6e5c197db63c60ffaf326ef111425d14a5"));
    /* json_object_put removed: jso */

    results = NULL;
    assert_int_equal(RNP_ERROR_EOF, rnp_import_keys(ffi, input, flags, &results));
    assert_null(results);
    rnp_input_destroy(input);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_stripped_keys_import)
{
    rnp_ffi_t   ffi = NULL;
    rnp_input_t input = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* load stripped key as keyring */
    assert_true(load_keys_gpg(ffi, "data/test_key_validity/case8/pubring.gpg"));
    /* validate signatures - must succeed */
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_validity/case8/message.txt.asc"));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_op_verify_signature_t sig;
    /* signature 1 - by primary key */
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    /* signature 2 - by subkey */
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 1, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    rnp_op_verify_destroy(verify);

    /* load stripped key by parts via import */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/case8/primary.pgp"));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/case8/subkey.pgp"));
    /* validate signatures - must be valid */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_validity/case8/message.txt.asc"));
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    /* signature 1 - by primary key */
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    /* signature 2 - by subkey */
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 1, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    rnp_op_verify_destroy(verify);

    /* load stripped key with subkey first */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/case8/subkey.pgp"));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/case8/primary.pgp"));
    /* validate signatures - must be valid */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_validity/case8/message.txt.asc"));
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_execute(verify));
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    /* signature 1 - by primary key */
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    /* signature 2 - by subkey */
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 1, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    rnp_op_verify_destroy(verify);

    /* load stripped key without subkey binding */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/case8/primary.pgp"));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/case8/subkey-no-sig.pgp"));
    /* validate signatures - must be invalid */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_validity/case8/message.txt.asc"));
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_int_equal(rnp_op_verify_execute(verify), RNP_ERROR_SIGNATURE_INVALID);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    /* signature 1 - by primary key */
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_int_equal(rnp_op_verify_signature_get_status(sig), RNP_ERROR_SIGNATURE_INVALID);
    /* signature 2 - by subkey */
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 1, &sig));
    assert_int_equal(rnp_op_verify_signature_get_status(sig), RNP_ERROR_SIGNATURE_INVALID);
    rnp_op_verify_destroy(verify);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_import_edge_cases)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* key with empty packets - must fail with bad format */
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/key-empty-packets.pgp"));
    char *results = NULL;
    assert_int_equal(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, &results),
                     RNP_ERROR_BAD_FORMAT);
    assert_null(results);
    rnp_input_destroy(input);

    /* key with empty uid - must succeed */
    nlohmann::ordered_json jso;
    assert_true(
      check_import_keys(ffi, &jso, "data/test_key_edge_cases/key-empty-uid.pgp", 1, 1, 0));
    assert_true(
      check_key_status(jso, 0, "new", "none", "753d5b947e9a2b2e01147c1fc972affd358bf887"));
    /* json_object_put removed: jso */

    /* key with experimental signature subpackets - must succeed and append uid and signature
     */
    assert_true(check_import_keys(
      ffi, &jso, "data/test_key_edge_cases/key-subpacket-101-110.pgp", 1, 1, 0));
    assert_true(
      check_key_status(jso, 0, "updated", "none", "753d5b947e9a2b2e01147c1fc972affd358bf887"));
    /* json_object_put removed: jso */

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "C972AFFD358BF887", &key));
    size_t count = 0;
    assert_rnp_success(rnp_key_get_uid_count(key, &count));
    assert_int_equal(count, 2);
    char *uid = NULL;
    assert_rnp_success(rnp_key_get_uid_at(key, 0, &uid));
    assert_string_equal(uid, "");
    rnp_buffer_destroy(uid);
    assert_rnp_success(rnp_key_get_uid_at(key, 1, &uid));
    assert_string_equal(uid, "NoUID");
    rnp_buffer_destroy(uid);
    rnp_key_handle_destroy(key);

    /* key with malformed signature - must fail */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/key-malf-sig.pgp"));
    assert_int_equal(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, &results),
                     RNP_ERROR_BAD_FORMAT);
    assert_null(results);
    rnp_input_destroy(input);

    /* revoked key without revocation reason signature subpacket */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/alice-rev-no-reason.pgp"));
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, &results));
    rnp_input_destroy(input);
    assert_non_null(results);
    rnp_buffer_destroy(results);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    assert_rnp_success(rnp_key_get_revocation_reason(key, &results));
    assert_string_equal(results, "No reason specified");
    rnp_buffer_destroy(results);
    bool revoked = false;
    assert_rnp_success(rnp_key_is_revoked(key, &revoked));
    assert_true(revoked);
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));

    /* revoked subkey without revocation reason signature subpacket */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/alice-sub-rev-no-reason.pgp"));
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, &results));
    rnp_input_destroy(input);
    assert_non_null(results);
    rnp_buffer_destroy(results);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    assert_int_equal(rnp_key_get_revocation_reason(key, &results), RNP_ERROR_BAD_PARAMETERS);
    revoked = true;
    assert_rnp_success(rnp_key_is_revoked(key, &revoked));
    assert_false(revoked);
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "DD23CEB7FEBEFF17", &key));
    assert_rnp_success(rnp_key_get_revocation_reason(key, &results));
    assert_string_equal(results, "No reason specified");
    rnp_buffer_destroy(results);
    revoked = false;
    assert_rnp_success(rnp_key_is_revoked(key, &revoked));
    assert_true(revoked);
    rnp_key_handle_destroy(key);

    /* key with two subkeys with same material but different creation time */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/alice-2-subs-same-grip.pgp"));
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, &results));
    rnp_input_destroy(input);
    assert_non_null(results);
    rnp_buffer_destroy(results);
    count = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(count, 3);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    char *keyid = NULL;
    assert_rnp_success(rnp_key_get_keyid(sub, &keyid));
    assert_string_equal(keyid, "DD23CEB7FEBEFF17");
    rnp_buffer_destroy(keyid);
    char *fp = NULL;
    assert_rnp_success(rnp_key_get_primary_fprint(sub, &fp));
    assert_string_equal(fp, "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C");
    rnp_buffer_destroy(fp);
    rnp_key_handle_destroy(sub);
    assert_rnp_success(rnp_key_get_subkey_at(key, 1, &sub));
    assert_rnp_success(rnp_key_get_keyid(sub, &keyid));
    assert_string_equal(keyid, "C2E7FDCC9CD59FB5");
    rnp_buffer_destroy(keyid);
    assert_rnp_success(rnp_key_get_primary_fprint(sub, &fp));
    assert_string_equal(fp, "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C");
    rnp_buffer_destroy(fp);
    rnp_key_handle_destroy(sub);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "DD23CEB7FEBEFF17", &sub));
    assert_rnp_success(rnp_key_get_primary_fprint(sub, &fp));
    assert_string_equal(fp, "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C");
    rnp_buffer_destroy(fp);
    rnp_key_handle_destroy(sub);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "C2E7FDCC9CD59FB5", &sub));
    assert_rnp_success(rnp_key_get_primary_fprint(sub, &fp));
    assert_string_equal(fp, "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C");
    rnp_buffer_destroy(fp);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);

    /* two keys with subkeys with same material but different creation time */
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/alice-2-keys-same-grip.pgp"));
    assert_rnp_success(rnp_get_public_key_count(ffi, &count));
    assert_int_equal(count, 4);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    assert_rnp_success(rnp_key_get_keyid(sub, &keyid));
    assert_string_equal(keyid, "DD23CEB7FEBEFF17");
    rnp_buffer_destroy(keyid);
    assert_rnp_success(rnp_key_get_primary_fprint(sub, &fp));
    assert_string_equal(fp, "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C");
    rnp_buffer_destroy(fp);
    rnp_key_handle_destroy(sub);
    assert_rnp_success(rnp_key_get_subkey_at(key, 1, &sub));
    assert_rnp_success(rnp_key_get_keyid(sub, &keyid));
    assert_string_equal(keyid, "C2E7FDCC9CD59FB5");
    rnp_buffer_destroy(keyid);
    assert_rnp_success(rnp_key_get_primary_fprint(sub, &fp));
    assert_string_equal(fp, "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C");
    rnp_buffer_destroy(fp);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);
    /* subkey should belong to original key */
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "467A2DE826ABA0DB", &key));
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 0);
    rnp_key_handle_destroy(key);

    /* key with signing subkey, where primary binding has different from subkey binding hash
     * algorithm */
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/key-binding-hash-alg.asc"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "F81A30AA5DCBD01E", &key));
    bool valid = false;
    assert_rnp_success(rnp_key_is_valid(key, &valid));
    assert_true(valid);
    assert_true(key->pub->valid());
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "DD716516A7249711", &sub));
    assert_rnp_success(rnp_key_is_valid(sub, &valid));
    assert_true(valid);
    assert_true(sub->pub->valid());
    rnp_key_handle_destroy(sub);

    /* key and subkey both has 0 key expiration with corresponding subpacket */
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/key-sub-0-expiry.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "6EFF45F2201AC5F8", &key));
    assert_rnp_success(rnp_key_is_valid(key, &valid));
    assert_true(valid);
    assert_true(key->pub->valid());
    uint32_t expiry = 0;
    assert_rnp_success(rnp_key_valid_till(key, &expiry));
    assert_int_equal(expiry, 0xffffffff);
    uint64_t expiry64 = 0;
    assert_rnp_success(rnp_key_valid_till64(key, &expiry64));
    assert_int_equal(expiry64, UINT64_MAX);

    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "74F971795A5DDBC9", &sub));
    assert_rnp_success(rnp_key_is_valid(sub, &valid));
    assert_true(valid);
    assert_true(sub->pub->valid());
    assert_rnp_success(rnp_key_valid_till(sub, &expiry));
    assert_int_equal(expiry, 0xffffffff);
    assert_rnp_success(rnp_key_valid_till64(sub, &expiry64));
    assert_int_equal(expiry64, UINT64_MAX);
    rnp_key_handle_destroy(sub);

    /* key/subkey with expiration times in unhashed subpackets */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/key-unhashed-subpkts.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7BC6709B15C23A4A", &key));
    assert_rnp_success(rnp_key_is_valid(key, &valid));
    assert_true(valid);
    assert_true(key->pub->valid());
    assert_rnp_success(rnp_key_get_expiration(key, &expiry));
    assert_int_equal(expiry, 0);
    assert_rnp_success(rnp_key_valid_till(key, &expiry));
    assert_int_equal(expiry, 0xffffffff);
    assert_rnp_success(rnp_key_valid_till64(key, &expiry64));
    assert_int_equal(expiry64, UINT64_MAX);
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "1ED63EE56FADC34D", &sub));
    assert_true(sub->pub->valid());
    expiry = 100;
    assert_rnp_success(rnp_key_get_expiration(sub, &expiry));
    assert_int_equal(expiry, 0);
    rnp_key_handle_destroy(sub);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_sec_key_expiry_update_via_pub_import)
{
    /* Regression test for https://github.com/rnpgp/rnp/issues/2383:
     * importing an updated public key (with extended expiration) must also update the
     * expiration stored in the secret keyring so that signing succeeds. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* import secret key with short (already-expired) expiration */
    assert_true(import_sec_keys(ffi, "data/test_key_edge_cases/renee-old-expiration-sec.asc"));

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "89dbb82dc8c6e5ef", &key));
    assert_non_null(key);
    bool expired = false;
    assert_rnp_success(rnp_key_is_expired(key, &expired));
    assert_true(expired);
    rnp_key_handle_destroy(key);

    /* adding expired key as signer must fail with no suitable key */
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, (const uint8_t *) "payload", 7, false));
    assert_rnp_success(rnp_output_to_null(&output));
    rnp_op_sign_t op = NULL;
    assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "89dbb82dc8c6e5ef", &key));
    assert_int_equal(rnp_op_sign_add_signature(op, key, NULL), RNP_ERROR_NO_SUITABLE_KEY);
    rnp_key_handle_destroy(key);
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    /* import updated public key with extended expiration */
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/renee-new-expiration-pub.asc"));

    assert_rnp_success(rnp_locate_key(ffi, "keyid", "89dbb82dc8c6e5ef", &key));
    assert_non_null(key);
    expired = true;
    assert_rnp_success(rnp_key_is_expired(key, &expired));
    assert_false(expired);
    bool valid = false;
    assert_rnp_success(rnp_key_is_valid(key, &valid));
    assert_true(valid);
    rnp_key_handle_destroy(key);

    /* signing must now succeed */
    assert_rnp_success(rnp_input_from_memory(&input, (const uint8_t *) "payload", 7, false));
    assert_rnp_success(rnp_output_to_null(&output));
    assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "89dbb82dc8c6e5ef", &key));
    assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_op_sign_execute(op));
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_import_gpg_s2k)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* secret subkeys, exported via gpg --export-secret-subkeys (no primary secret key data) */
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/alice-s2k-101-1-subs.pgp"));
    assert_rnp_success(rnp_import_keys(
      ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    bool secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    bool locked = false;
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_true(locked);
    char *type = NULL;
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "GPG-None");
    rnp_buffer_destroy(type);
    assert_rnp_failure(rnp_key_unlock(key, "password"));
    size_t count = 0;
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    /* signing secret subkey */
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    char *keyid = NULL;
    assert_rnp_success(rnp_key_get_keyid(sub, &keyid));
    assert_string_equal(keyid, "22F3A217C0E439CB");
    rnp_buffer_destroy(keyid);
    secret = false;
    assert_rnp_success(rnp_key_have_secret(sub, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(sub, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    assert_rnp_success(rnp_key_unlock(sub, "password"));
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    assert_false(locked);
    rnp_key_handle_destroy(sub);
    /* encrypting secret subkey */
    assert_rnp_success(rnp_key_get_subkey_at(key, 1, &sub));
    assert_rnp_success(rnp_key_get_keyid(sub, &keyid));
    assert_string_equal(keyid, "DD23CEB7FEBEFF17");
    rnp_buffer_destroy(keyid);
    secret = false;
    assert_rnp_success(rnp_key_have_secret(sub, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(sub, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    assert_rnp_success(rnp_key_unlock(sub, "password"));
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    assert_false(locked);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);

    /* save keyrings and reload */
    reload_keyrings(&ffi);

    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "GPG-None");
    rnp_buffer_destroy(type);
    count = 0;
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    /* signing secret subkey */
    sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    keyid = NULL;
    assert_rnp_success(rnp_key_get_keyid(sub, &keyid));
    assert_string_equal(keyid, "22F3A217C0E439CB");
    rnp_buffer_destroy(keyid);
    secret = false;
    assert_rnp_success(rnp_key_have_secret(sub, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(sub, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    rnp_key_handle_destroy(sub);
    /* encrypting secret subkey */
    assert_rnp_success(rnp_key_get_subkey_at(key, 1, &sub));
    assert_rnp_success(rnp_key_get_keyid(sub, &keyid));
    assert_string_equal(keyid, "DD23CEB7FEBEFF17");
    rnp_buffer_destroy(keyid);
    secret = false;
    assert_rnp_success(rnp_key_have_secret(sub, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(sub, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);

    /* secret subkeys, and primary key stored on the smartcard by gpg */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/alice-s2k-101-2-card.pgp"));
    assert_rnp_success(rnp_import_keys(
      ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "GPG-Smartcard");
    rnp_buffer_destroy(type);
    assert_rnp_failure(rnp_key_unlock(key, "password"));
    count = 0;
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    /* signing secret subkey */
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "22F3A217C0E439CB", &sub));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(sub, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    rnp_key_handle_destroy(sub);
    /* encrypting secret subkey */
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "DD23CEB7FEBEFF17", &sub));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(sub, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);

    /* save keyrings and reload */
    reload_keyrings(&ffi);

    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    count = 0;
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "GPG-Smartcard");
    rnp_buffer_destroy(type);
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    rnp_key_handle_destroy(key);

    /* load key with too large gpg_serial_len */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/alice-s2k-101-2-card-len.pgp"));
    assert_rnp_success(rnp_import_keys(
      ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "GPG-Smartcard");
    rnp_buffer_destroy(type);
    assert_rnp_failure(rnp_key_unlock(key, "password"));
    rnp_key_handle_destroy(key);

    /* secret subkeys, and primary key stored with unknown gpg s2k */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/alice-s2k-101-3.pgp"));
    assert_rnp_success(rnp_import_keys(
      ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "Unknown");
    rnp_buffer_destroy(type);
    assert_rnp_failure(rnp_key_unlock(key, "password"));
    count = 0;
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    rnp_key_handle_destroy(key);

    /* save keyrings and reload */
    reload_keyrings(&ffi);

    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    count = 0;
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "Unknown");
    rnp_buffer_destroy(type);
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    rnp_key_handle_destroy(key);

    /* secret subkeys, and primary key stored with unknown s2k */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/alice-s2k-101-unknown.pgp"));
    assert_rnp_success(rnp_import_keys(
      ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    locked = false;
    assert_rnp_success(rnp_key_is_locked(key, &locked));
    assert_true(locked);
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "Unknown");
    rnp_buffer_destroy(type);
    assert_rnp_failure(rnp_key_unlock(key, "password"));
    count = 0;
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    rnp_key_handle_destroy(key);

    /* save keyrings and reload */
    reload_keyrings(&ffi);

    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &key));
    secret = false;
    assert_rnp_success(rnp_key_have_secret(key, &secret));
    assert_true(secret);
    count = 0;
    assert_rnp_success(rnp_key_get_protection_type(key, &type));
    assert_string_equal(type, "Unknown");
    rnp_buffer_destroy(type);
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 2);
    rnp_key_handle_destroy(key);

    rnp_ffi_destroy(ffi);
}

static void
encrypt_to_key_handle(rnp_ffi_t             ffi,
                      rnp_key_handle_t      recipient,
                      const std::string &   plaintext,
                      std::vector<uint8_t> &res)
{
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(
      &input, (const uint8_t *) plaintext.data(), plaintext.size(), false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_encrypt_t op = NULL;
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, recipient));
    assert_rnp_success(rnp_op_encrypt_execute(op));
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(input);
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    res.assign(buf, buf + len);
    rnp_output_destroy(output);
}

TEST_F(rnp_tests, test_ffi_key_on_token)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    bool on_token = true;
    assert_int_equal(rnp_key_is_on_token(NULL, &on_token), RNP_ERROR_NULL_POINTER);
    char *info = NULL;
    assert_int_equal(rnp_key_get_token_info(NULL, &info), RNP_ERROR_NULL_POINTER);
    rnp_key_handle_t bogus = bogus_key_handle(ffi);
    assert_int_equal(rnp_key_is_on_token(bogus, &on_token), RNP_ERROR_NO_SUITABLE_KEY);
    assert_int_equal(rnp_key_is_on_token(bogus, NULL), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_key_get_token_info(bogus, &info), RNP_ERROR_NO_SUITABLE_KEY);
    assert_int_equal(rnp_key_get_token_info(bogus, NULL), RNP_ERROR_NULL_POINTER);
    assert_null(info);
    assert_rnp_success(rnp_key_handle_destroy(bogus));

    /* primary key stored on a smartcard, subkeys are local */
    assert_true(import_all_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-2-card.pgp"));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    on_token = false;
    assert_rnp_success(rnp_key_is_on_token(primary, &on_token));
    assert_true(on_token);
    assert_rnp_success(rnp_key_get_token_info(primary, &info));
    assert_non_null(info);
    {
        auto jso = nlohmann::ordered_json::parse(info);
        assert_string_equal(jso.at("protection").get<std::string>().c_str(), "GPG-Smartcard");
        assert_string_equal(jso.at("serial").get<std::string>().c_str(),
                            "000102030405060708090A0B0C0D0E0F");
        assert_int_equal(jso.at("serial length").get<uint64_t>(), 16);
    }
    rnp_buffer_destroy(info);
    info = NULL;

    /* the stub key cannot be unlocked, protected or unprotected */
    assert_int_equal(rnp_key_unlock(primary, "password"), RNP_ERROR_KEY_ON_TOKEN);
    assert_int_equal(rnp_key_protect(primary, "password", NULL, NULL, NULL, 0),
                     RNP_ERROR_KEY_ON_TOKEN);
    assert_int_equal(rnp_key_unprotect(primary, "password"), RNP_ERROR_KEY_ON_TOKEN);

    /* local subkeys are not on a token and have no token info */
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "22F3A217C0E439CB", &sub));
    on_token = true;
    assert_rnp_success(rnp_key_is_on_token(sub, &on_token));
    assert_false(on_token);
    assert_int_equal(rnp_key_get_token_info(sub, &info), RNP_ERROR_NO_SUITABLE_KEY);
    assert_null(info);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(primary);

    /* the stub serial is truncated to 16 octets if the stored length is larger */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(import_all_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-2-card-len.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    assert_rnp_success(rnp_key_get_token_info(primary, &info));
    assert_non_null(info);
    {
        auto jso = nlohmann::ordered_json::parse(info);
        assert_string_equal(jso.at("serial").get<std::string>().c_str(),
                            "000102030405060708090A0B0C0D0E0F");
        assert_int_equal(jso.at("serial length").get<uint64_t>(), 16);
    }
    rnp_buffer_destroy(info);
    rnp_key_handle_destroy(primary);

    /* a public-only key cannot be identified as a token key */
    rnp_ffi_destroy(ffi);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-2-card.pgp"));
    primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    on_token = true;
    assert_rnp_success(rnp_key_is_on_token(primary, &on_token));
    assert_false(on_token);
    info = NULL;
    assert_int_equal(rnp_key_get_token_info(primary, &info), RNP_ERROR_NO_SUITABLE_KEY);
    assert_null(info);
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_on_token_signing)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* primary key stored on a smartcard, no signing subkey */
    assert_true(
      import_all_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-2-card-no-sign-sub.pgp"));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    bool on_token = false;
    assert_rnp_success(rnp_key_is_on_token(primary, &on_token));
    assert_true(on_token);
    /* the default signing key exists but is on the token */
    rnp_key_handle_t defkey = NULL;
    assert_int_equal(rnp_key_get_default_key(primary, "sign", 0, &defkey),
                     RNP_ERROR_KEY_ON_TOKEN);
    assert_null(defkey);
    /* certification also needs the token key */
    assert_int_equal(rnp_key_add_uid(primary, "token-uid", "SHA256", 0, 0, false),
                     RNP_ERROR_KEY_ON_TOKEN);
    assert_int_equal(rnp_key_add_photo(primary, "x", 1, "SHA256", 0, 0, false),
                     RNP_ERROR_KEY_ON_TOKEN);
    /* expiration updates and revocation are signed by the token key as well */
    assert_int_equal(rnp_key_set_expiration(primary, 86400), RNP_ERROR_KEY_ON_TOKEN);
    assert_int_equal(rnp_key_revoke(primary, 0, "SHA256", NULL, NULL), RNP_ERROR_KEY_ON_TOKEN);
    /* signing with the token key reports a specific error */
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, (const uint8_t *) "data", 4, false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    rnp_op_sign_t op = NULL;
    assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
    assert_int_equal(rnp_op_sign_add_signature(op, primary, NULL), RNP_ERROR_KEY_ON_TOKEN);
    rnp_op_sign_destroy(op);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_on_token_decrypt)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* primary key is local, encryption subkey is stored on a smartcard (RSA, so that
     * the fixture also works in minimal-Botan builds without extra curves) */
    assert_true(
      import_all_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-2-card-enc-sub.pgp"));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "DDC5FC01995087E9", &primary));
    rnp_key_handle_t encsub = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "A1CE2FF3F929FBFF", &encsub));
    bool on_token = false;
    assert_rnp_success(rnp_key_is_on_token(encsub, &on_token));
    assert_true(on_token);
    char *info = NULL;
    assert_rnp_success(rnp_key_get_token_info(encsub, &info));
    assert_non_null(info);
    {
        auto jso = nlohmann::ordered_json::parse(info);
        assert_string_equal(jso.at("serial").get<std::string>().c_str(),
                            "000102030405060708090A0B0C0D0E0F");
    }
    rnp_buffer_destroy(info);
    rnp_key_handle_destroy(encsub);

    /* the default encryption key is the token subkey */
    rnp_key_handle_t defkey = NULL;
    assert_rnp_success(rnp_key_get_default_key(primary, "encrypt", 0, &defkey));
    char *keyid = NULL;
    assert_rnp_success(rnp_key_get_keyid(defkey, &keyid));
    assert_string_equal(keyid, "A1CE2FF3F929FBFF");
    rnp_buffer_destroy(keyid);
    rnp_key_handle_destroy(defkey);

    /* encryption to the public material works, decryption reports the token */
    const std::string    plaintext = "token decrypt test";
    std::vector<uint8_t> enc;
    encrypt_to_key_handle(ffi, primary, plaintext, enc);
    assert_false(enc.empty());
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, enc.data(), enc.size(), false));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_int_equal(rnp_decrypt(ffi, input, output), RNP_ERROR_KEY_ON_TOKEN);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_key_import_replace_offline_stub)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    nlohmann::ordered_json jso;
    /* GPG key, exported via gpg --export-secret-subkeys: primary key material is offline */
    assert_true(import_all_keys(ffi, "data/test_key_edge_cases/alice-s2k-101-1-subs.pgp"));
    rnp_key_handle_t primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    char *type = NULL;
    assert_rnp_success(rnp_key_get_protection_type(primary, &type));
    assert_string_equal(type, "GPG-None");
    rnp_buffer_destroy(type);
    /* offline stub has no primary key material, so it cannot be unlocked nor used for the
     * certification */
    assert_rnp_failure(rnp_key_unlock(primary, "password"));
    assert_int_equal(rnp_key_add_uid(primary, "stub-uid", "SHA256", 0, 0x00, false),
                     RNP_ERROR_NO_SUITABLE_KEY);
    rnp_key_handle_destroy(primary);

    /* importing the secret key with the actual material must replace the offline stub */
    assert_true(
      check_import_keys(ffi, &jso, "data/test_key_validity/alice-sub-sec.pgp", 2, 3, 3));
    /* no packet is added or removed, but the secret key is updated with the material, so
     * the keyring is saved with the replaced key packet */
    assert_true(check_key_status(
      jso, 0, "unchanged", "updated", "73edcc9119afc8e2dbbdcde50451409669ffde3c"));
    assert_true(check_key_status(
      jso, 1, "unchanged", "unchanged", "a4bbb77370217bca2307ad0ddd23ceb7febeff17"));
    primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    assert_rnp_success(rnp_key_get_protection_type(primary, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    assert_rnp_success(rnp_key_unlock(primary, "password"));
    /* ... so the primary key may be used for the certification now */
    assert_rnp_success(rnp_key_add_uid(primary, "stub-uid", "SHA256", 0, 0x00, false));
    rnp_key_handle_destroy(primary);

    /* importing another offline stub must not discard the actual key material */
    assert_true(check_import_keys(
      ffi, &jso, "data/test_key_edge_cases/alice-s2k-101-2-card.pgp", 3, 3, 3));
    assert_true(check_key_status(
      jso, 0, "unchanged", "unchanged", "73edcc9119afc8e2dbbdcde50451409669ffde3c"));
    assert_true(check_key_status(
      jso, 1, "unchanged", "unchanged", "cfe5b014bee43d9d24f3ef3822f3a217c0e439cb"));
    assert_true(check_key_status(
      jso, 2, "unchanged", "unchanged", "a4bbb77370217bca2307ad0ddd23ceb7febeff17"));
    primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    assert_rnp_success(rnp_key_get_protection_type(primary, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    assert_rnp_success(rnp_key_unlock(primary, "password"));
    assert_rnp_success(rnp_key_add_uid(primary, "stub-uid-2", "SHA256", 0, 0x00, false));
    rnp_key_handle_destroy(primary);

    /* save keyrings and reload: replaced key material must be preserved */
    reload_keyrings(&ffi);
    primary = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669FFDE3C", &primary));
    assert_rnp_success(rnp_key_get_protection_type(primary, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    assert_rnp_success(rnp_key_unlock(primary, "password"));
    rnp_key_handle_destroy(primary);

    /* secret subkeys, available from the first import, must not be affected */
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "DD23CEB7FEBEFF17", &sub));
    assert_rnp_success(rnp_key_get_protection_type(sub, &type));
    assert_string_equal(type, "Encrypted-Hashed");
    rnp_buffer_destroy(type);
    assert_rnp_success(rnp_key_unlock(sub, "password"));
    rnp_key_handle_destroy(sub);

    rnp_ffi_destroy(ffi);
}

static bool
check_key_autocrypt(rnp_output_t       memout,
                    const std::string &keyid,
                    const std::string &subid,
                    const std::string &uid,
                    bool               base64 = false)
{
    rnp_ffi_t ffi = NULL;
    rnp_ffi_create(&ffi, "GPG", "GPG");

    uint8_t *buf = NULL;
    size_t   len = 0;
    if (rnp_output_memory_get_buf(memout, &buf, &len, false) || !buf || !len) {
        return false;
    }
    if (!import_all_keys(ffi, buf, len, base64 ? RNP_LOAD_SAVE_BASE64 : 0)) {
        return false;
    }
    size_t count = 0;
    rnp_get_public_key_count(ffi, &count);
    if (count != 2) {
        return false;
    }
    rnp_get_secret_key_count(ffi, &count);
    if (count != 0) {
        return false;
    }
    rnp_key_handle_t key = NULL;
    if (rnp_locate_key(ffi, "keyid", keyid.c_str(), &key) || !key) {
        return false;
    }
    rnp_key_handle_t sub = NULL;
    if (rnp_locate_key(ffi, "keyid", subid.c_str(), &sub) || !sub) {
        return false;
    }
    if (!key->pub->valid() || !sub->pub->valid()) {
        return false;
    }
    if ((key->pub->sig_count() != 1) || (sub->pub->sig_count() != 1)) {
        return false;
    }
    if (!key->pub->can_sign() || !sub->pub->can_encrypt()) {
        return false;
    }
    if ((key->pub->uid_count() != 1) || (key->pub->get_uid(0).str != uid)) {
        return false;
    }
    rnp_key_handle_destroy(key);
    rnp_key_handle_destroy(sub);
    rnp_ffi_destroy(ffi);
    return true;
}

TEST_F(rnp_tests, test_ffi_key_export_autocrypt)
{
    rnp_ffi_t ffi = NULL;
    test_ffi_init(&ffi);

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7bc6709b15c23a4a", &key));
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "8a05b89fad5aded1", &sub));

    /* edge cases */
    assert_rnp_failure(rnp_key_export_autocrypt(key, NULL, NULL, NULL, 0));
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_failure(rnp_key_export_autocrypt(key, sub, NULL, output, 17));
    assert_rnp_failure(rnp_key_export_autocrypt(NULL, sub, "key0-uid0", output, 0));
    assert_rnp_failure(rnp_key_export_autocrypt(key, sub, NULL, output, 0));
    assert_rnp_failure(rnp_key_export_autocrypt(key, key, NULL, output, 0));
    assert_rnp_failure(rnp_key_export_autocrypt(key, key, "key0-uid0", output, 0));
    assert_rnp_failure(rnp_key_export_autocrypt(sub, sub, "key0-uid0", output, 0));
    assert_rnp_failure(rnp_key_export_autocrypt(sub, key, "key0-uid0", output, 0));
    assert_int_equal(output->dst.writeb, 0);

    /* export key + uid1 + sub2 */
    assert_rnp_success(rnp_key_export_autocrypt(key, sub, "key0-uid1", output, 0));
    assert_true(
      check_key_autocrypt(output, "7bc6709b15c23a4a", "8a05b89fad5aded1", "key0-uid1"));
    rnp_output_destroy(output);

    /* export key + uid0 + sub1 (fail) */
    rnp_key_handle_destroy(sub);
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "1d7e8a5393c997a8", &sub));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_failure(rnp_key_export_autocrypt(key, sub, "key0-uid0", output, 0));
    assert_int_equal(output->dst.writeb, 0);
    rnp_key_handle_destroy(sub);

    /* export key without specifying subkey */
    assert_rnp_success(rnp_key_export_autocrypt(key, NULL, "key0-uid2", output, 0));
    assert_true(
      check_key_autocrypt(output, "7bc6709b15c23a4a", "8a05b89fad5aded1", "key0-uid2"));
    rnp_output_destroy(output);

    /* export base64-encoded key */
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(
      rnp_key_export_autocrypt(key, NULL, "key0-uid2", output, RNP_KEY_EXPORT_BASE64));
    /* Make sure it is base64-encoded. The check is done without regexes,
     * since their backtracking implementations recurse per character and
     * overflow the stack on multi-kilobyte values in constrained-stack
     * environments. */
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    std::string val((char *) buf, (char *) buf + len);
    size_t      bodysize = val.find_last_not_of('=');
    bodysize = (bodysize == std::string::npos) ? 0 : bodysize + 1;
    assert_true(val.size() - bodysize <= 2);
    assert_true(val.substr(0, bodysize)
                  .find_first_not_of(
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") ==
                std::string::npos);
    /* Fails to load without base64 flag */
    assert_false(import_all_keys(ffi, buf, len));
    /* Now should succeed */
    assert_true(
      check_key_autocrypt(output, "7bc6709b15c23a4a", "8a05b89fad5aded1", "key0-uid2", true));
    rnp_output_destroy(output);

    /* remove first subkey and export again */
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "1ed63ee56fadc34d", &sub));
    assert_rnp_failure(rnp_key_remove(sub, 0x333));
    assert_rnp_success(rnp_key_remove(sub, RNP_KEY_REMOVE_PUBLIC));
    rnp_key_handle_destroy(sub);
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_key_export_autocrypt(key, NULL, "key0-uid0", output, 0));
    assert_true(
      check_key_autocrypt(output, "7bc6709b15c23a4a", "8a05b89fad5aded1", "key0-uid0"));
    rnp_output_destroy(output);
    rnp_key_handle_destroy(key);

    /* primary key with encrypting capability, make sure subkey is exported */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/encrypting-primary.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "92091b7b76c50017", &key));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_key_export_autocrypt(
      key, NULL, "encrypting primary <encrypting_primary@rnp>", output, 0));
    assert_true(check_key_autocrypt(output,
                                    "92091b7b76c50017",
                                    "c2e243e872c1fe50",
                                    "encrypting primary <encrypting_primary@rnp>"));
    rnp_output_destroy(output);
    rnp_key_handle_destroy(key);

    /* export key with single uid and subkey */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/alice-sub-pub.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669ffde3c", &key));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_key_export_autocrypt(key, NULL, NULL, output, 0));
    assert_true(check_key_autocrypt(
      output, "0451409669ffde3c", "dd23ceb7febeff17", "Alice <alice@rnp>"));
    rnp_output_destroy(output);
    rnp_key_handle_destroy(key);

    /* export key with sign-only subkey: fail */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/alice-sign-sub-pub.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669ffde3c", &key));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "22f3a217c0e439cb", &sub));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_failure(rnp_key_export_autocrypt(key, sub, NULL, output, 0));
    assert_int_equal(output->dst.writeb, 0);
    assert_rnp_failure(rnp_key_export_autocrypt(key, NULL, NULL, output, 0));
    assert_int_equal(output->dst.writeb, 0);
    rnp_output_destroy(output);
    rnp_key_handle_destroy(key);
    rnp_key_handle_destroy(sub);

    /* export key without subkey: fail */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(import_pub_keys(ffi, "data/test_key_validity/alice-pub.asc"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669ffde3c", &key));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_failure(rnp_key_export_autocrypt(key, NULL, NULL, output, 0));
    assert_int_equal(output->dst.writeb, 0);
    rnp_output_destroy(output);
    rnp_key_handle_destroy(key);

    /* export secret key: make sure public is exported */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(import_all_keys(ffi, "data/test_key_validity/alice-sub-sec.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669ffde3c", &key));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_key_export_autocrypt(key, NULL, NULL, output, 0));
    assert_true(check_key_autocrypt(
      output, "0451409669ffde3c", "dd23ceb7febeff17", "Alice <alice@rnp>"));
    rnp_output_destroy(output);
    rnp_key_handle_destroy(key);

    /* make sure that only self-certification is exported */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    /* load key alice with 2 self-sigs, one of those is expired */
    assert_true(import_pub_keys(ffi, "data/test_key_validity/case9/pubring.gpg"));
    /* add one corrupted alice's signature and one valid from Basil */
    assert_true(import_pub_keys(ffi, "data/test_key_validity/case2/pubring.gpg"));

    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0451409669ffde3c", &key));
    assert_int_equal(key->pub->sig_count(), 4);
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_key_export_autocrypt(key, NULL, NULL, output, 0));
    assert_true(check_key_autocrypt(
      output, "0451409669ffde3c", "dd23ceb7febeff17", "Alice <alice@rnp>"));
    rnp_output_destroy(output);
    rnp_key_handle_destroy(key);

    rnp_ffi_destroy(ffi);
}

#if defined(ENABLE_PQC)
static bool
check_key_autocrypt_pqc(rnp_output_t       memout,
                        const std::string &keyid,
                        const std::string &subid,
                        const std::string &pqcsubid,
                        const std::string &uid)
{
    rnp_ffi_t ffi = NULL;
    rnp_ffi_create(&ffi, "GPG", "GPG");

    uint8_t *buf = NULL;
    size_t   len = 0;
    if (rnp_output_memory_get_buf(memout, &buf, &len, false) || !buf || !len) {
        return false;
    }
    if (!import_all_keys(ffi, buf, len)) {
        return false;
    }
    size_t count = 0;
    rnp_get_public_key_count(ffi, &count);
    if (count != 3) {
        return false;
    }
    rnp_get_secret_key_count(ffi, &count);
    if (count != 0) {
        return false;
    }
    rnp_key_handle_t key = NULL;
    if (rnp_locate_key(ffi, "keyid", keyid.c_str(), &key) || !key) {
        return false;
    }
    rnp_key_handle_t sub = NULL;
    if (rnp_locate_key(ffi, "keyid", subid.c_str(), &sub) || !sub) {
        return false;
    }
    rnp_key_handle_t pqcsub = NULL;
    if (rnp_locate_key(ffi, "keyid", pqcsubid.c_str(), &pqcsub) || !pqcsub) {
        return false;
    }
    if (!key->pub->valid() || !sub->pub->valid() || !pqcsub->pub->valid()) {
        return false;
    }
    if ((key->pub->sig_count() != 1) || (sub->pub->sig_count() != 1) ||
        (pqcsub->pub->sig_count() != 1)) {
        return false;
    }
    if (!key->pub->can_sign() || !sub->pub->can_encrypt() || !pqcsub->pub->can_encrypt()) {
        return false;
    }
    if ((key->pub->uid_count() != 1) || (key->pub->get_uid(0).str != uid)) {
        return false;
    }
    rnp_key_handle_destroy(key);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(pqcsub);
    rnp_ffi_destroy(ffi);
    return true;
}

TEST_F(rnp_tests, test_ffi_key_export_autocrypt_pqc)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    /* Load test key: EdDSA primary + ECDH Curve25519 subkey + ML-KEM-768+X25519 subkey */
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_key_edge_cases/eddsa-ecdh-mlkem-pub.pgp"));
    assert_rnp_success(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    rnp_input_destroy(input);

    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "49521d629c00700d", &key));
    assert_non_null(key);

    /* Export with NULL subkey: should auto-select both traditional and PQC subkeys */
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_key_export_autocrypt(
      key, NULL, "Test Autocrypt PQC <autocrypt-pqc@rnp.test>", output, 0));
    assert_true(check_key_autocrypt_pqc(output,
                                        "49521d629c00700d",
                                        "602a701453cf85ef",
                                        "295165dd86e098aa",
                                        "Test Autocrypt PQC <autocrypt-pqc@rnp.test>"));
    rnp_output_destroy(output);

    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}
#endif /* ENABLE_PQC */

TEST_F(rnp_tests, test_ffi_keys_import_autocrypt)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_stream_key_load/ecc-25519-pub.b64"));
    /* no base64 flag */
    assert_rnp_failure(rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL));
    rnp_input_destroy(input);
    /* enable base64 flag */
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_stream_key_load/ecc-25519-pub.b64"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_BASE64, NULL));
    rnp_input_destroy(input);
    size_t keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 1);
    /* load other files, with different base64 formatting */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_stream_key_load/ecc-25519-pub-2.b64"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_BASE64, NULL));
    rnp_input_destroy(input);
    keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 1);

    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_stream_key_load/ecc-25519-pub-3.b64"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_BASE64, NULL));
    rnp_input_destroy(input);
    keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 1);

    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_stream_key_load/ecc-25519-pub-4.b64"));
    assert_rnp_failure(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_BASE64, NULL));
    rnp_input_destroy(input);
    keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);

    /* non-ASCII bytes after the padding must be rejected, not used as a table index */
    auto b64 = file_to_vec("data/test_stream_key_load/ecc-25519-pub.b64");
    b64.pop_back();
    for (uint8_t ch : {0x80, 0xA0, 0xFF}) {
        auto data = b64;
        data.push_back(ch);
        assert_rnp_success(rnp_input_from_memory(&input, data.data(), data.size(), false));
        assert_rnp_failure(
          rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_BASE64, NULL));
        rnp_input_destroy(input);
    }
    keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 0);

    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_stream_key_load/ecc-p256k1-pub.b64"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_BASE64, NULL));
    rnp_input_destroy(input);
    keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 2);

    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_stream_key_load/ecc-p256k1-pub-2.b64"));
    assert_rnp_success(
      rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_BASE64, NULL));
    rnp_input_destroy(input);
    keycount = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
    assert_int_equal(keycount, 2);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_keys_load_armored_spaces)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    const char *key = R"key(
    -----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEXLO69BYJKwYBBAHaRw8BAQdAWsoBwHOLMrbp7ykSSCD7FYG7tMYT74aLn5wh
Q63nmJC0BmVjZHNhMIiQBBMWCAA4FiEEMuxFQcPhApFLtGbaEJXD7W1DwDsFAlyz
uvQCGwMFCwkIBwIGFQoJCAsCBBYCAwECHgECF4AACgkQEJXD7W1DwDs/cwD+PQt4
GnDUFFW2omo7XJh6AUUC4eUnKQoMWoD3iwYetCwA/1leV7sUdsvs5wvkp+LJVDTW
dbpkwTCmBVbAmazgea0B
=omFJ
-----END PGP PUBLIC KEY BLOCK-----
)key";

    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, (uint8_t *) key, strlen(key), false));
    assert_rnp_success(rnp_load_keys(ffi, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(input);
    size_t keys = 0;
    assert_rnp_success(rnp_get_public_key_count(ffi, &keys));
    assert_int_equal(keys, 1);
    rnp_ffi_destroy(ffi);
}

/* Functions below are used to demonstrate how to check whether key has weak MD5/SHA1
 * signatures, and may be reused later in FFI code */
static bool
is_self_signature(const char *keyid, rnp_signature_handle_t sig)
{
    char *signer = NULL;
    rnp_signature_get_keyid(sig, &signer);
    if (!signer) {
        return false;
    }
    bool result = !strcmp(keyid, signer);
    rnp_buffer_destroy(signer);
    return result;
}

static bool
is_weak_signature(rnp_ffi_t ffi, rnp_signature_handle_t sig)
{
    char *   hash = NULL;
    uint32_t creation = 0;
    rnp_signature_get_hash_alg(sig, &hash);
    rnp_signature_get_creation(sig, &creation);
    /* This approach would be more general, however hardcoding MD5/SHA1 may be used as well */
    uint32_t flags = RNP_SECURITY_VERIFY_KEY;
    uint32_t level = 0;
    rnp_get_security_rule(ffi, RNP_FEATURE_HASH_ALG, hash, creation, &flags, NULL, &level);
    bool res = level < RNP_SECURITY_DEFAULT;
    if (res) {
        printf(
          "Detected weak signature with %s hash, created at %zu\n", hash, (size_t) creation);
    }
    rnp_buffer_destroy(hash);
    return res;
}

static const std::string
get_uid_str(rnp_uid_handle_t uid)
{
    uint32_t type = 0;
    rnp_uid_get_type(uid, &type);
    switch (type) {
    case RNP_USER_ID: {
        void * data = NULL;
        size_t len = 0;
        rnp_uid_get_data(uid, &data, &len);
        std::string res((const char *) data, (const char *) data + len);
        rnp_buffer_destroy(data);
        return res;
    }
    case RNP_USER_ATTR:
        return "photo";
    default:
        return "Unknown";
    }
}

static size_t
key_weak_self_signatures_count(rnp_ffi_t ffi, rnp_key_handle_t key)
{
    char *keyid = NULL;
    rnp_key_get_keyid(key, &keyid);
    bool valid = false;
    rnp_key_is_valid(key, &valid);
    printf(
      "Key %s is %s, checking for the weak signatures.\n", keyid, valid ? "valid" : "invalid");
    /* Check direct-key signatures */
    size_t res = 0;
    size_t count = 0;
    rnp_key_get_signature_count(key, &count);
    for (size_t i = 0; i < count; i++) {
        rnp_signature_handle_t sig = NULL;
        rnp_key_get_signature_at(key, i, &sig);
        if (is_self_signature(keyid, sig) && is_weak_signature(ffi, sig)) {
            printf("Key %s has weak direct-key signature at index %zu.\n", keyid, i);
            res++;
        }
        rnp_signature_handle_destroy(sig);
    }
    /* Check certifications */
    size_t uidcount = 0;
    rnp_key_get_uid_count(key, &uidcount);
    for (size_t i = 0; i < uidcount; i++) {
        rnp_uid_handle_t uid = NULL;
        rnp_key_get_uid_handle_at(key, i, &uid);
        count = 0;
        rnp_uid_get_signature_count(uid, &count);
        for (size_t j = 0; j < count; j++) {
            rnp_signature_handle_t sig = NULL;
            rnp_uid_get_signature_at(uid, j, &sig);
            if (is_self_signature(keyid, sig) && is_weak_signature(ffi, sig)) {
                auto uidstr = get_uid_str(uid);
                printf("Uid %s of the key %s has weak self-certification at index %zu.\n",
                       uidstr.c_str(),
                       keyid,
                       j);
                res++;
            }
            rnp_signature_handle_destroy(sig);
        }
        rnp_uid_handle_destroy(uid);
    }
    /* Check subkeys */
    size_t subcount = 0;
    rnp_key_get_subkey_count(key, &subcount);
    for (size_t i = 0; i < subcount; i++) {
        rnp_key_handle_t subkey = NULL;
        rnp_key_get_subkey_at(key, i, &subkey);
        count = 0;
        rnp_key_get_signature_count(subkey, &count);
        for (size_t j = 0; j < count; j++) {
            rnp_signature_handle_t sig = NULL;
            rnp_key_get_signature_at(subkey, j, &sig);
            if (is_self_signature(keyid, sig) && is_weak_signature(ffi, sig)) {
                char *subid = NULL;
                rnp_key_get_keyid(subkey, &subid);
                printf("Subkey %s of the key %s has weak binding signature at index %zu.\n",
                       subid,
                       keyid,
                       j);
                res++;
                rnp_buffer_destroy(subid);
            }
            rnp_signature_handle_destroy(sig);
        }
        rnp_key_handle_destroy(subkey);
    }
    rnp_buffer_destroy(keyid);
    return res;
}

TEST_F(rnp_tests, test_ffi_sha1_self_signatures)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* This key has SHA1 self signature, made before the cut-off date */
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/rsa-rsa-pub.asc"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "2fb9179118898e8b", &key));
    /* Check key validity */
    bool valid = false;
    assert_rnp_success(rnp_key_is_valid(key, &valid));
    assert_true(valid);
    size_t count = 0;
    /* Check uid validity */
    assert_rnp_success(rnp_key_get_uid_count(key, &count));
    assert_int_equal(count, 1);
    rnp_uid_handle_t uid = NULL;
    assert_rnp_success(rnp_key_get_uid_handle_at(key, 0, &uid));
    assert_rnp_success(rnp_uid_is_valid(uid, &valid));
    assert_true(valid);
    rnp_uid_handle_destroy(uid);
    /* Check subkey validity */
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 1);
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    assert_rnp_success(rnp_key_is_valid(sub, &valid));
    assert_true(valid);
    /* Check weak signature count */
    assert_int_equal(key_weak_self_signatures_count(ffi, key), 0);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));

    /* Check the key which has SHA1 self signature, made after the cut-off date */
    assert_rnp_failure(rnp_set_timestamp(NULL, SHA1_KEY_FROM + 10));
    assert_rnp_success(rnp_set_timestamp(ffi, SHA1_KEY_FROM + 10));
    assert_true(import_pub_keys(ffi, "data/test_forged_keys/eddsa-2024-pub.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "980e3741f632212c", &key));
    /* Check key validity */
    assert_rnp_success(rnp_key_is_valid(key, &valid));
    assert_false(valid);
    /* Check uid validity */
    assert_rnp_success(rnp_key_get_uid_count(key, &count));
    assert_int_equal(count, 1);
    assert_rnp_success(rnp_key_get_uid_handle_at(key, 0, &uid));
    assert_rnp_success(rnp_uid_is_valid(uid, &valid));
    assert_false(valid);
    rnp_uid_handle_destroy(uid);
    /* Check subkey validity */
    assert_rnp_success(rnp_key_get_subkey_count(key, &count));
    assert_int_equal(count, 1);
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    assert_rnp_success(rnp_key_is_valid(sub, &valid));
    assert_false(valid);
    /* Check weak signature count */
    assert_int_equal(key_weak_self_signatures_count(ffi, key), 2);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    /* Now allow the SHA1 hash */
    assert_rnp_success(rnp_add_security_rule(ffi,
                                             RNP_FEATURE_HASH_ALG,
                                             "SHA1",
                                             RNP_SECURITY_OVERRIDE,
                                             SHA1_KEY_FROM + 1,
                                             RNP_SECURITY_DEFAULT));

    assert_true(import_pub_keys(ffi, "data/test_forged_keys/eddsa-2024-pub.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "980e3741f632212c", &key));
    /* Check key validity */
    assert_rnp_success(rnp_key_is_valid(key, &valid));
    assert_true(valid);
    /* Check uid validity */
    assert_rnp_success(rnp_key_get_uid_handle_at(key, 0, &uid));
    assert_rnp_success(rnp_uid_is_valid(uid, &valid));
    assert_true(valid);
    rnp_uid_handle_destroy(uid);
    /* Check subkey validity */
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    assert_rnp_success(rnp_key_is_valid(sub, &valid));
    assert_true(valid);
    /* Check weak signature count */
    assert_int_equal(key_weak_self_signatures_count(ffi, key), 0);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);

    /* Check the key which has MD5 self signature, made after the cut-off date */
    assert_true(import_pub_keys(ffi, "data/test_forged_keys/eddsa-2012-md5-pub.pgp"));
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "8801eafbd906bd21", &key));
    /* Check key validity */
    assert_rnp_success(rnp_key_is_valid(key, &valid));
    assert_false(valid);
    /* Check uid validity */
    assert_rnp_success(rnp_key_get_uid_handle_at(key, 0, &uid));
    assert_rnp_success(rnp_uid_is_valid(uid, &valid));
    assert_false(valid);
    rnp_uid_handle_destroy(uid);
    /* Check subkey validity */
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    assert_rnp_success(rnp_key_is_valid(sub, &valid));
    assert_false(valid);
    /* Check weak signature count */
    assert_int_equal(key_weak_self_signatures_count(ffi, key), 2);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_reprotect_keys)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* Cast5-encrypted keys */
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring-cast5.gpg"));

    rnp_identifier_iterator_t it = NULL;
    assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "fingerprint"));
    assert_non_null(it);
    const char *ident = NULL;
    do {
        ident = NULL;
        assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
        if (!ident) {
            break;
        }
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "fingerprint", ident, &key));
        if (cast5_enabled()) {
            assert_rnp_success(rnp_key_unprotect(key, "password"));
            assert_rnp_success(rnp_key_protect(key, "password", "AES256", NULL, NULL, 65536));
        } else {
            assert_rnp_failure(rnp_key_unprotect(key, "password"));
        }
        rnp_key_handle_destroy(key);
    } while (1);
    assert_rnp_success(rnp_identifier_iterator_destroy(it));
    /* AES-encrypted keys */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET));
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));
    assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "fingerprint"));
    assert_non_null(it);
    do {
        ident = NULL;
        assert_rnp_success(rnp_identifier_iterator_next(it, &ident));
        if (!ident) {
            break;
        }
        rnp_key_handle_t key = NULL;
        assert_rnp_success(rnp_locate_key(ffi, "fingerprint", ident, &key));
        assert_rnp_success(rnp_key_unprotect(key, "password"));
        if (cast5_enabled()) {
            assert_rnp_success(rnp_key_protect(key, "password", "CAST5", NULL, NULL, 65536));
        } else {
            assert_rnp_success(rnp_key_protect(key, "password", "AES128", NULL, NULL, 65536));
        }
        rnp_key_handle_destroy(key);
    } while (1);
    assert_rnp_success(rnp_identifier_iterator_destroy(it));
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_v5_keys)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* v5 rsa-rsa public key */
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/v5-rsa-pub.asc"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi,
                     "fingerprint",
                     "b856a4197113d431927b925248f026615f9f390b26bc1676e81f072c70f539e9",
                     &key));
    assert_true(check_key_valid(key, true));
    assert_true(check_uid_valid(key, 0, true));
    assert_true(check_sub_valid(key, 0, true));
    assert_true(check_key_grip(key, "442238389AFF3D83492606F0139655330EECA70E"));
    rnp_key_handle_destroy(key);
    /* Locate subkey via keyid */
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "2d400055b0345c33", &key));
    assert_true(check_key_valid(key, true));
    assert_true(
      check_key_fp(key, "2D400055B0345C33363F03A72F4D2363C18298ED005780BFB2C4351FEE15446C"));
    assert_true(check_key_grip(key, "E68FD5C5250C21D4D4646226C9A048729B2DDC21"));
    rnp_key_handle_destroy(key);

    /* add v5 rsa-rsa secret key */
    assert_true(import_sec_keys(ffi, "data/test_stream_key_load/v5-rsa-sec.asc"));
    assert_true(check_has_key(ffi, "b856a4197113d431", true));
    assert_true(check_has_key(ffi, "2d400055b0345c33", true));

    /* v5 dsa-eg public key */
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/v5-dsa-eg-pub.asc"));
    key = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi,
                     "fingerprint",
                     "3069f583308ac3e4a5517a07c487756da7f7456cee5e2bdf00411b7bb00dee82",
                     &key));
    assert_true(check_key_valid(key, true));
    assert_true(check_uid_valid(key, 0, true));
    assert_true(check_sub_valid(key, 0, true));
    assert_true(check_key_grip(key, "48ABC799737F65015C143E28E80BF91018F101D5"));
    rnp_key_handle_destroy(key);
    /* subkey */
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "8514df0cab25f0d3", &key));
    assert_true(check_key_valid(key, true));
    assert_true(
      check_key_fp(key, "8514DF0CAB25F0D34768F09850BE1CB6EF007630F8D02E5E2DEAD1C83C30412D"));
    assert_true(check_key_grip(key, "B14996A317484FC50DAB2B01F49B803E29DC687A"));
    rnp_key_handle_destroy(key);
    /* secret key */
    assert_true(import_sec_keys(ffi, "data/test_stream_key_load/v5-dsa-eg-sec.asc"));
    assert_true(check_has_key(ffi, "3069f583308ac3e4", true));
    assert_true(check_has_key(ffi, "8514df0cab25f0d3", true));

    /* v5 ecc 25519 key */
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/v5-ecc-25519-pub.asc"));
    key = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi,
                     "fingerprint",
                     "817f60336bb9d133b59f1b91fdebe36796c1b2f47907bab49a7eb981dc719dc0",
                     &key));
    assert_true(check_key_valid(key, true));
    assert_true(check_uid_valid(key, 0, true));
    assert_true(check_sub_valid(key, 0, true));
    assert_true(check_key_grip(key, "AC3EA2D975FF76029DFE1E9AB01F5DB36CF8B912"));
    rnp_key_handle_destroy(key);
    /* subkey */
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "08b67c2205cfd75b", &key));
    assert_true(check_key_valid(key, true));
    assert_true(
      check_key_fp(key, "08B67C2205CFD75BF6E545BBFF075AAAAB1A0A37E75E05699D892B797FB02493"));
    assert_true(check_key_grip(key, "49F25BE1255F2A726B79DF52D5EC87160C47A11D"));
    rnp_key_handle_destroy(key);
    /* secret key */
    assert_true(import_sec_keys(ffi, "data/test_stream_key_load/v5-ecc-25519-sec.asc"));
    assert_true(check_has_key(ffi, "817f60336bb9d133", true));
    assert_true(check_has_key(ffi, "08b67c2205cfd75b", true));

#ifndef ENABLE_CRYPTO_REFRESH // we implement Ed448 and this does not fail then.
    /* v5 ecc 448 key : not supported yet */
    assert_false(import_pub_keys(ffi, "data/test_stream_key_load/v5-ecc-448-pub.asc"));
    assert_false(import_sec_keys(ffi, "data/test_stream_key_load/v5-ecc-448-sec.asc"));
#endif

    /* v5 ecc p256 key */
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/v5-ecc-p256-pub.asc"));
    key = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi,
                     "fingerprint",
                     "de96db9d6198a7a0183e29e56e48d548ca914a999fe99fbad93d077ebe61a1ef",
                     &key));
    assert_true(check_key_valid(key, true));
    assert_true(check_uid_valid(key, 0, true));
    assert_true(check_sub_valid(key, 0, true));
    assert_true(check_key_grip(key, "C4AC4AE27A21DA9B760573133E07E443C562C0E6"));
    rnp_key_handle_destroy(key);
    /* subkey */
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "da25a0907380d168", &key));
    assert_true(check_key_valid(key, true));
    assert_true(
      check_key_fp(key, "DA25A0907380D16850850C89B01D9466E79A714990595A55AA477B9CE60E970F"));
    assert_true(check_key_grip(key, "A8B7B80C256BB50C997FD38902C434C281946A43"));
    rnp_key_handle_destroy(key);
    /* secret key */
    assert_true(import_sec_keys(ffi, "data/test_stream_key_load/v5-ecc-p256-sec.asc"));
    assert_true(check_has_key(ffi, "de96db9d6198a7a0", true));
    assert_true(check_has_key(ffi, "da25a0907380d168", true));

    reload_keyrings(&ffi);
    /* v5 rsa */
    assert_true(check_has_key(ffi, "b856a4197113d431", true));
    assert_true(check_has_key(ffi, "2d400055b0345c33", true));
    /* v5 dsa-eg */
    assert_true(check_has_key(ffi, "3069f583308ac3e4", true));
    assert_true(check_has_key(ffi, "8514df0cab25f0d3", true));
    /* v5 ecc 25519 */
    assert_true(check_has_key(ffi, "817f60336bb9d133", true));
    assert_true(check_has_key(ffi, "08b67c2205cfd75b", true));
    /* v5 p256 */
    assert_true(check_has_key(ffi, "de96db9d6198a7a0", true));
    assert_true(check_has_key(ffi, "da25a0907380d168", true));

    rnp_ffi_destroy(ffi);
}

#ifndef _WIN32
static bool
gpg_available()
{
    return system("gpg --version >/dev/null 2>&1") == 0;
}

static int
gpg_version()
{
    FILE *p = popen("gpg --version 2>/dev/null", "r");
    if (!p) {
        return 0;
    }
    char line[128] = {0};
    int  major = 0;
    int  minor = 0;
    if (fgets(line, sizeof(line), p) &&
        (sscanf(line, "gpg (GnuPG) %d.%d", &major, &minor) != 2)) {
        major = 0;
        minor = 0;
    }
    pclose(p);
    return major * 100 + minor;
}

static int
gpg_run(const std::string &homedir, const std::string &args, std::string &output)
{
    const std::string outpath = homedir + "/gpg.out";
    const std::string cmd = "gpg --homedir \"" + homedir + "\" --batch --no-tty " + args +
                            " > \"" + outpath + "\" 2>&1";
    int status = system(cmd.c_str());
    output.clear();
    if (status == -1) {
        return -1;
    }
    std::ifstream      in(outpath);
    std::ostringstream out;
    out << in.rdbuf();
    output = out.str();
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int
gpg_export(const std::string &homedir, const std::string &fpr, const std::string &outpath)
{
    const std::string cmd = "gpg --homedir \"" + homedir + "\" --batch --no-tty --export " +
                            fpr + " > \"" + outpath + "\" 2>/dev/null";
    int status = system(cmd.c_str());
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void
gpg_kill_agents(const std::string &homedir)
{
    const std::string cmd = "gpgconf --homedir \"" + homedir + "\" --kill all >/dev/null 2>&1";
    int               status = system(cmd.c_str());
    (void) status;
}
#endif

TEST_F(rnp_tests, test_v5_keys_g23)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "KBX", "KBX"));
    /* GnuPG v5 keybox uses version 2 PGP blobs with 32-byte fingerprints. It
     * also holds an Ed448 key, which is unsupported without crypto refresh, so
     * load permissively to check the remaining blobs in such builds. */
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_path(&input, "data/test_stream_key_load/g23-v5/pubring.kbx"));
    assert_rnp_success(
      rnp_load_keys(ffi, "KBX", input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE));
    rnp_input_destroy(input);

    /* v5 rsa */
    assert_true(check_has_key(ffi, "b856a4197113d431", false, true));
    assert_true(check_has_key(ffi, "2d400055b0345c33", false, true));
    /* v5 dsa-eg */
    assert_true(check_has_key(ffi, "3069f583308ac3e4", false, true));
    assert_true(check_has_key(ffi, "8514df0cab25f0d3", false, true));
    /* v5 ecc 25519 */
    assert_true(check_has_key(ffi, "817f60336bb9d133", false, true));
    assert_true(check_has_key(ffi, "08b67c2205cfd75b", false, true));
    /* v5 p256 */
    assert_true(check_has_key(ffi, "de96db9d6198a7a0", false, true));
    assert_true(check_has_key(ffi, "da25a0907380d168", false, true));
#if defined(ENABLE_CRYPTO_REFRESH)
    /* v5 Ed448 key from the fixture (its signatures are not valid for the
     * current time, but the key must have been parsed from the blob) */
    rnp_key_handle_t ed448 = NULL;
    assert_rnp_success(
      rnp_locate_key(ffi,
                     "fingerprint",
                     "c7dfb036a7204530d7922b535f18e83d87c1fb1bd42d0da1cd3eac256561a2b4",
                     &ed448));
    assert_non_null(ed448);
    rnp_key_handle_destroy(ed448);
#endif

    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_kbx_v5_v6_roundtrip)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "KBX", "KBX"));
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/ecc-25519-pub.asc"));
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/v5-ecc-25519-pub.asc"));
#if defined(ENABLE_CRYPTO_REFRESH)
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, ffi, "ED25519"));
    assert_rnp_success(rnp_op_generate_set_v6_key(op));
    assert_rnp_success(rnp_op_generate_set_userid(op, "v6-kbx"));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_op_generate_destroy(op);
#endif

    std::vector<uint8_t> pubkbx;
    {
        rnp_output_t output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_save_keys(ffi, "KBX", output, RNP_LOAD_SAVE_PUBLIC_KEYS));
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        pubkbx.assign(buf, buf + len);
        rnp_output_destroy(output);
    }
    assert_false(pubkbx.empty());
#if defined(ENABLE_CRYPTO_REFRESH)
    std::vector<uint8_t> seckbx6;
    {
        rnp_output_t output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_save_keys(ffi, "KBX", output, RNP_LOAD_SAVE_SECRET_KEYS));
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        seckbx6.assign(buf, buf + len);
        rnp_output_destroy(output);
    }
    assert_false(seckbx6.empty());
#endif

    rnp_ffi_t reload = NULL;
    assert_rnp_success(rnp_ffi_create(&reload, "KBX", "KBX"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, pubkbx.data(), pubkbx.size(), false));
    assert_rnp_success(rnp_load_keys(reload, "KBX", input, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(input);
    assert_true(check_has_key(reload, "cc786278981b0728", false, true));
    assert_true(check_has_key(reload, "817f60336bb9d133", false, true));
    assert_true(check_has_key(reload, "08b67c2205cfd75b", false, true));
#if defined(ENABLE_CRYPTO_REFRESH)
    rnp_key_handle_t v6key = NULL;
    assert_rnp_success(rnp_locate_key(reload, "userid", "v6-kbx", &v6key));
    assert_non_null(v6key);
    uint32_t version = 0;
    assert_rnp_success(rnp_key_get_version(v6key, &version));
    assert_int_equal(version, 6);
    rnp_key_handle_destroy(v6key);

    /* v6 secret KBX roundtrip */
    rnp_ffi_t v6reload = NULL;
    assert_rnp_success(rnp_ffi_create(&v6reload, "KBX", "KBX"));
    assert_rnp_success(rnp_input_from_memory(&input, pubkbx.data(), pubkbx.size(), false));
    assert_rnp_success(rnp_load_keys(v6reload, "KBX", input, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(input);
    assert_rnp_success(rnp_input_from_memory(&input, seckbx6.data(), seckbx6.size(), false));
    assert_rnp_success(rnp_load_keys(v6reload, "KBX", input, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_input_destroy(input);
    size_t v6seccount = 0;
    assert_rnp_success(rnp_get_secret_key_count(v6reload, &v6seccount));
    assert_int_equal(v6seccount, 1);
    assert_true(check_has_key(v6reload, "v6-kbx", true, true));
    rnp_ffi_destroy(v6reload);
#endif
    rnp_ffi_destroy(reload);
    rnp_ffi_destroy(ffi);

    /* v4 keys use version 1 blobs; v5/v6 keys use version 2 blobs with
     * 32-byte fingerprints */
    for (int fpr32 = 0; fpr32 <= 1; fpr32++) {
        rnp_ffi_t kffi = NULL;
        assert_rnp_success(rnp_ffi_create(&kffi, "KBX", "KBX"));
        if (fpr32) {
            assert_true(
              import_pub_keys(kffi, "data/test_stream_key_load/v5-ecc-25519-pub.asc"));
        } else {
            assert_true(import_pub_keys(kffi, "data/test_stream_key_load/ecc-25519-pub.asc"));
        }
        std::vector<uint8_t> data;
        rnp_output_t         output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_save_keys(kffi, "KBX", output, RNP_LOAD_SAVE_PUBLIC_KEYS));
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        data.assign(buf, buf + len);
        rnp_output_destroy(output);
        /* header blob is 32 bytes; the first PGP blob starts there */
        assert_true(data.size() > 32 + 20);
        assert_int_equal(data[32 + 4], 2);             /* KBX PGP blob type */
        assert_int_equal(data[32 + 5], fpr32 ? 2 : 1); /* blob version */
        rnp_ffi_destroy(kffi);
    }

    /* secret KBX roundtrip with a v5 key */
    rnp_ffi_t sffi = NULL;
    assert_rnp_success(rnp_ffi_create(&sffi, "KBX", "KBX"));
    assert_true(import_sec_keys(sffi, "data/test_stream_key_load/v5-ecc-25519-sec.asc"));
    std::vector<uint8_t> seckbx;
    {
        rnp_output_t output = NULL;
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_save_keys(sffi, "KBX", output, RNP_LOAD_SAVE_SECRET_KEYS));
        uint8_t *buf = NULL;
        size_t   len = 0;
        assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
        seckbx.assign(buf, buf + len);
        rnp_output_destroy(output);
    }
    assert_false(seckbx.empty());

    rnp_ffi_t sreload = NULL;
    assert_rnp_success(rnp_ffi_create(&sreload, "KBX", "KBX"));
    assert_rnp_success(rnp_input_from_memory(&input, seckbx.data(), seckbx.size(), false));
    assert_rnp_success(rnp_load_keys(sreload, "KBX", input, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_input_destroy(input);
    size_t seccount = 0;
    assert_rnp_success(rnp_get_secret_key_count(sreload, &seccount));
    assert_int_equal(seccount, 2);
    /* validity needs the public key in the public keyring */
    assert_true(import_pub_keys(sreload, "data/test_stream_key_load/v5-ecc-25519-pub.asc"));
    assert_true(check_has_key(sreload, "817f60336bb9d133", true, true));
    assert_true(check_has_key(sreload, "08b67c2205cfd75b", true, true));
    rnp_ffi_destroy(sreload);
    rnp_ffi_destroy(sffi);
}

#ifndef _WIN32
TEST_F(rnp_tests, test_kbx_v2_gpg_interop)
{
    if (!gpg_available()) {
        GTEST_SKIP() << "gpg is not available";
    }
    const int version = gpg_version();
    assert_int_equal(mkdir("kbx-gpg-interop", 0700), 0);
    const std::string home = "kbx-gpg-interop/home";
    assert_int_equal(mkdir(home.c_str(), 0700), 0);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "KBX", "KBX"));
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/ecc-25519-pub.asc"));
    assert_true(import_pub_keys(ffi, "data/test_stream_key_load/v5-ecc-25519-pub.asc"));
    /* GnuPG 2.5 cannot parse v6 key packets yet, so the live interop keyring
     * uses v4 and v5 keys; v6 keys are covered by the rnp round-trip test. */

    const std::string kbxpath = home + "/pubring.kbx";
    rnp_output_t      output = NULL;
    assert_rnp_success(rnp_output_to_path(&output, kbxpath.c_str()));
    assert_rnp_success(rnp_save_keys(ffi, "KBX", output, RNP_LOAD_SAVE_PUBLIC_KEYS));
    assert_rnp_success(rnp_output_destroy(output));
    rnp_ffi_destroy(ffi);

    std::string out;
    int         rc = gpg_run(home, "--list-keys", out);
    gpg_kill_agents(home);
    if (rc != 0) {
        if (version < 205) {
            GTEST_SKIP() << "gpg " << version << " cannot read v5 keyboxes";
        }
        assert_int_equal(rc, 0);
    }
    assert_true(out.find("21FC68274AAE3B5DE39A4277CC786278981B0728") != std::string::npos);
    assert_true(out.find("817F60336BB9D133B59F1B91FDEBE36796C1B2F47907BAB49A7EB981DC719DC0") !=
                std::string::npos);

    /* gpg can also export the v5 key from the rnp-written keybox */
    const std::string exported = "kbx-gpg-interop/exported-v5.pgp";
    assert_int_equal(
      gpg_export(
        home, "817F60336BB9D133B59F1B91FDEBE36796C1B2F47907BAB49A7EB981DC719DC0", exported),
      0);
    gpg_kill_agents(home);
    rnp_ffi_t rffi = NULL;
    assert_rnp_success(rnp_ffi_create(&rffi, "GPG", "GPG"));
    rnp_input_t pubin = NULL;
    assert_rnp_success(rnp_input_from_path(&pubin, exported.c_str()));
    assert_rnp_success(rnp_load_keys(rffi, "GPG", pubin, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(pubin);
    assert_true(check_has_key(rffi, "817f60336bb9d133", false, true));
    assert_true(check_has_key(rffi, "08b67c2205cfd75b", false, true));
    rnp_ffi_destroy(rffi);

    /* GnuPG can update the rnp-written keybox; rnp reads the updated file */
    assert_int_equal(
      gpg_run(home, "--import data/test_stream_key_load/v5-ecc-p256-pub.asc", out), 0);
    gpg_kill_agents(home);
    rnp_ffi_t uffi = NULL;
    assert_rnp_success(rnp_ffi_create(&uffi, "KBX", "KBX"));
    rnp_input_t uin = NULL;
    assert_rnp_success(rnp_input_from_path(&uin, kbxpath.c_str()));
    assert_rnp_success(rnp_load_keys(uffi, "KBX", uin, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(uin);
    assert_true(check_has_key(uffi, "cc786278981b0728", false, true));
    assert_true(check_has_key(uffi, "817f60336bb9d133", false, true));
    assert_true(check_has_key(uffi, "de96db9d6198a7a0", false, true));
    rnp_ffi_destroy(uffi);
}

TEST_F(rnp_tests, test_kbx_v2_gpg_imported_keyring)
{
    if (!gpg_available()) {
        GTEST_SKIP() << "gpg is not available";
    }
    const int version = gpg_version();
    assert_int_equal(mkdir("kbx-gpg-import", 0700), 0);
    const std::string home = "kbx-gpg-import/home";
    assert_int_equal(mkdir(home.c_str(), 0700), 0);

    std::string out;
    int rc = gpg_run(home, "--import data/test_stream_key_load/v5-ecc-25519-pub.asc", out);
    if (rc != 0) {
        gpg_kill_agents(home);
        if (version < 205) {
            GTEST_SKIP() << "gpg " << version << " cannot import v5 keys";
        }
        assert_int_equal(rc, 0);
    }
    const std::string kbxpath = home + "/pubring.kbx";
    assert_int_equal(access(kbxpath.c_str(), R_OK), 0);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "KBX", "KBX"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_path(&input, kbxpath.c_str()));
    assert_rnp_success(rnp_load_keys(ffi, "KBX", input, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_input_destroy(input);
    assert_true(check_has_key(ffi, "817f60336bb9d133", false, true));
    assert_true(check_has_key(ffi, "08b67c2205cfd75b", false, true));
    rnp_ffi_destroy(ffi);
    gpg_kill_agents(home);
}
#endif

TEST_F(rnp_tests, test_v5_sec_keys)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* v5 rsa-rsa secret key */
    assert_true(import_sec_keys(ffi, "data/test_stream_key_load/v5-rsa-sec.asc"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "b856a4197113d431", &key));
    assert_rnp_success(rnp_key_unlock(key, "password"));
    assert_rnp_success(rnp_key_lock(key));
    rnp_key_handle_destroy(key);
    /* v5 rsa secret subkey */
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "2d400055b0345c33", &key));
    assert_rnp_success(rnp_key_unlock(key, "password"));
    assert_rnp_success(rnp_key_lock(key));
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_designated_revokers)
{
    auto path_for = [](const std::string &file) {
        return "data/test_stream_key_load/" + file;
    };
    rnp_ffi_t ffi = NULL;

    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* Load key, revoked by designated revocation key */
    assert_true(load_keys_gpg(ffi, path_for("ecc-p256-desigrevoked-25519-pub.asc")));
    /* Check whether it is revoked - not yet as there is no revoker's key */
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    assert_non_null(key);
    assert_true(check_key_valid(key, true));
    assert_true(check_key_revoked(key, false));
    rnp_signature_handle_t sig = NULL;
    assert_rnp_success(rnp_key_get_signature_at(key, 0, &sig));
    char *sigtype = NULL;
    assert_rnp_success(rnp_signature_get_type(sig, &sigtype));
    assert_string_equal(sigtype, "key revocation");
    rnp_buffer_destroy(sigtype);
    assert_int_equal(rnp_signature_is_valid(sig, 0), RNP_ERROR_KEY_NOT_FOUND);
    /* Check for empty designated revoker */
    char *revoker = NULL;
    assert_rnp_failure(rnp_signature_get_revoker(NULL, &revoker));
    assert_rnp_failure(rnp_signature_get_revoker(sig, NULL));
    assert_rnp_success(rnp_signature_get_revoker(sig, &revoker));
    assert_null(revoker);
    rnp_signature_handle_destroy(sig);
    /* Now not empty */
    assert_rnp_success(rnp_key_get_signature_at(key, 1, &sig));
    assert_rnp_success(rnp_signature_get_type(sig, &sigtype));
    assert_string_equal(sigtype, "direct");
    rnp_buffer_destroy(sigtype);
    assert_rnp_success(rnp_signature_get_revoker(sig, &revoker));
    assert_int_equal(strcmp(revoker, "21FC68274AAE3B5DE39A4277CC786278981B0728"), 0);
    rnp_buffer_destroy(revoker);
    rnp_signature_handle_destroy(sig);
    rnp_key_handle_destroy(key);
    /* Load revoker's key and recheck */
    assert_true(load_keys_gpg(ffi, path_for("ecc-25519-pub.asc")));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    assert_non_null(key);
    assert_true(check_key_valid(key, false));
    assert_true(check_key_revoked(key, true));
    assert_rnp_success(rnp_key_get_signature_at(key, 0, &sig));
    assert_rnp_success(rnp_signature_get_type(sig, &sigtype));
    assert_string_equal(sigtype, "key revocation");
    rnp_buffer_destroy(sigtype);
    assert_int_equal(rnp_signature_is_valid(sig, 0), RNP_SUCCESS);
    rnp_signature_handle_destroy(sig);
    rnp_key_handle_destroy(key);
    /* Load first revoker's key and then revoked one */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_true(import_pub_keys(ffi, path_for("ecc-25519-pub.asc")));
    assert_true(import_pub_keys(ffi, path_for("ecc-p256-desigrevoked-25519-pub.asc")));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    assert_true(check_key_valid(key, false));
    assert_true(check_key_revoked(key, true));
    rnp_key_handle_destroy(key);
    /* Load key with revocation from non-designated revoker */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_true(import_pub_keys(ffi, path_for("ecc-25519-pub.asc")));
    assert_true(import_pub_keys(ffi, path_for("ecc-p384-pub.asc")));
    assert_true(import_pub_keys(ffi, path_for("ecc-p256-desig-wrong-revoker.pgp")));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    assert_true(check_key_valid(key, true));
    assert_true(check_key_revoked(key, false));
    assert_rnp_success(rnp_key_get_signature_at(key, 0, &sig));
    assert_int_equal(rnp_signature_is_valid(sig, 0), RNP_SUCCESS);
    assert_rnp_success(rnp_signature_get_type(sig, &sigtype));
    assert_string_equal(sigtype, "direct");
    rnp_buffer_destroy(sigtype);
    rnp_signature_handle_destroy(sig);
    assert_rnp_success(rnp_key_get_signature_at(key, 1, &sig));
    /* While signature is technically valid, it is not applicable to the key */
    assert_int_equal(rnp_signature_is_valid(sig, 0), RNP_SUCCESS);
    assert_rnp_success(rnp_signature_get_type(sig, &sigtype));
    assert_string_equal(sigtype, "key revocation");
    rnp_buffer_destroy(sigtype);
    rnp_signature_handle_destroy(sig);
    rnp_key_handle_destroy(key);
    /* Add key to force refresh and check back to make sure revocation status did not change */
    assert_true(import_pub_keys(ffi, path_for("ecc-p521-pub.asc")));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    assert_true(check_key_valid(key, true));
    assert_true(check_key_revoked(key, false));
    rnp_key_handle_destroy(key);
    /* Key with 2 designated revokers and 2 revocations */
    assert_true(load_keys_gpg(ffi, path_for("ecc-p256-desigrevoked-2-revs.pgp")));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    /* Check designated revokers */
    size_t count = 0;
    assert_rnp_failure(rnp_key_get_revoker_count(NULL, &count));
    assert_rnp_failure(rnp_key_get_revoker_count(key, NULL));
    assert_rnp_success(rnp_key_get_revoker_count(key, &count));
    assert_int_equal(count, 2);
    assert_rnp_failure(rnp_key_get_revoker_at(NULL, 0, &revoker));
    assert_rnp_failure(rnp_key_get_revoker_at(key, 0, NULL));
    assert_rnp_failure(rnp_key_get_revoker_at(key, 2, &revoker));
    assert_rnp_failure(rnp_key_get_revoker_at(key, (size_t) -1, &revoker));
    assert_rnp_success(rnp_key_get_revoker_at(key, 0, &revoker));
    assert_string_equal(revoker, "21FC68274AAE3B5DE39A4277CC786278981B0728");
    rnp_buffer_destroy(revoker);
    assert_rnp_success(rnp_key_get_revoker_at(key, 1, &revoker));
    assert_string_equal(revoker, "AB25CBA042DD924C3ACC3ED3242A3AA5EA85F44A");
    rnp_buffer_destroy(revoker);
    /* Check key validity */
    assert_true(check_key_valid(key, true));
    /* key is revoked since designated revocation is already in the keyring and was checked
     * with ecc-p384 key */
    assert_true(check_key_revoked(key, true));
    rnp_key_handle_destroy(key);
    assert_true(load_keys_gpg(ffi, path_for("ecc-p384-pub.asc")));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    assert_true(check_key_valid(key, false));
    assert_true(check_key_revoked(key, true));
    char *rev_reason = NULL;
    assert_rnp_success(rnp_key_get_revocation_reason(key, &rev_reason));
    assert_string_equal(rev_reason, "ecc-p384 revocation for ecc-p256");
    rnp_buffer_destroy(rev_reason);
    rnp_key_handle_destroy(key);
    /* Now try another revoker */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_true(load_keys_gpg(ffi, path_for("ecc-p256-desigrevoked-2-revs.pgp")));
    assert_true(load_keys_gpg(ffi, path_for("ecc-25519-pub.asc")));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    assert_true(check_key_valid(key, false));
    assert_true(check_key_revoked(key, true));
    assert_rnp_success(rnp_key_get_revocation_reason(key, &rev_reason));
    assert_string_equal(rev_reason, "ecc-25519 revocation for ecc-p256");
    rnp_buffer_destroy(rev_reason);
    rnp_key_handle_destroy(key);
    /* Case where revocation signatures goes before the direct-key with desig revoker */
    assert_rnp_success(rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC));
    assert_true(load_keys_gpg(ffi, path_for("ecc-p256-desigrevoked-sigorder.pgp")));
    assert_true(import_pub_keys(ffi, path_for("ecc-p384-pub.asc")));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "ecc-p256", &key));
    assert_true(check_key_valid(key, false));
    assert_true(check_key_revoked(key, true));
    assert_rnp_success(rnp_key_get_revocation_reason(key, &rev_reason));
    assert_string_equal(rev_reason, "ecc-p384 revocation for ecc-p256");
    rnp_buffer_destroy(rev_reason);
    rnp_key_handle_destroy(key);

    /* Cleanup */
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_armored_keys_extra_line)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* Key with extra line after the checksum */
    assert_true(
      import_pub_keys(ffi, "data/test_stream_key_load/ecc-25519-pub-extra-line.asc"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0xcc786278981b0728", &key));
    assert_true(check_key_valid(key, true));
    assert_true(check_uid_valid(key, 0, true));
    rnp_key_handle_destroy(key);

    /* Key with extra lines with spaces after the checksum */
    assert_true(
      import_pub_keys(ffi, "data/test_stream_key_load/ecc-25519-pub-extra-line-2.asc"));
    key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0xcc786278981b0728", &key));
    assert_true(check_key_valid(key, true));
    assert_true(check_uid_valid(key, 0, true));
    rnp_key_handle_destroy(key);

    rnp_ffi_destroy(ffi);
}

static bool
key_has_secret(rnp_ffi_t ffi, const char *fp)
{
    rnp_key_handle_t key = NULL;
    bool             secret = false;
    if (rnp_locate_key(ffi, "fingerprint", fp, &key) || !key) {
        return false;
    }
    if (rnp_key_have_secret(key, &secret)) {
        secret = false;
    }
    rnp_key_handle_destroy(key);
    return secret;
}

static void
save_secring(rnp_ffi_t ffi, const char *format, std::vector<uint8_t> &data)
{
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_save_keys(ffi, format, output, RNP_LOAD_SAVE_SECRET_KEYS));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    data.assign(buf, buf + len);
    rnp_output_destroy(output);
}

TEST_F(rnp_tests, test_ffi_import_public_primary_secret_subkey)
{
    /* Public primary key + one secret and one public subkey, see issue #1469 */
    const char *primary = "7AE71BE8A4A0AEEECEEAC3C6590B5F5305187E61";
    const char *encsub = "3CF0E2934F84F530FD06D157CA893EF35A9F168B";
    const char *signsub = "96FAA4C621C9B58F15E027AEF6511310189115A1";
    rnp_ffi_t   ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      import_all_keys(ffi, "data/test_key_edge_cases/key-pub-primary-sec-subkey.pgp"));
    assert_false(key_has_secret(ffi, primary));
    assert_true(key_has_secret(ffi, encsub));
    assert_false(key_has_secret(ffi, signsub));

    /* secret subkey must be saved, together with the public primary key */
    std::vector<uint8_t> secdata;
    save_secring(ffi, "GPG", secdata);
    assert_false(secdata.empty());
    /* KBX writer must not fail on the public subkey, missing in secret store */
    std::vector<uint8_t> kbxdata;
    save_secring(ffi, "KBX", kbxdata);
    assert_false(kbxdata.empty());

    /* save/load roundtrip via the import */
    reload_keyrings(&ffi);
    assert_false(key_has_secret(ffi, primary));
    assert_true(key_has_secret(ffi, encsub));
    assert_false(key_has_secret(ffi, signsub));
    /* and once more, secret subkey must survive the second save as well */
    reload_keyrings(&ffi);
    assert_true(key_has_secret(ffi, encsub));

    /* save/load roundtrip via rnp_load_keys(), like Thunderbird does */
    save_secring(ffi, "GPG", secdata);
    rnp_ffi_destroy(ffi);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      import_pub_keys(ffi, "data/test_key_edge_cases/key-pub-primary-sec-subkey.pgp"));
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, secdata.data(), secdata.size(), false));
    assert_rnp_success(rnp_load_keys(ffi, "GPG", input, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_input_destroy(input);
    assert_false(key_has_secret(ffi, primary));
    assert_true(key_has_secret(ffi, encsub));
    assert_false(key_has_secret(ffi, signsub));
    save_secring(ffi, "GPG", secdata);
    assert_false(secdata.empty());

    /* secret subkey is usable for decryption after the roundtrip */
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "fingerprint", encsub, &sub));
    bool locked = false;
    assert_rnp_success(rnp_key_is_locked(sub, &locked));
    rnp_key_handle_destroy(sub);
    rnp_ffi_destroy(ffi);
}

#if defined(ENABLE_CRYPTO_REFRESH)
static void
dump_packets_text(const char *path, uint32_t flags, std::string &res)
{
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_input_from_path(&input, path));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_dump_packets_to_output(input, output, flags));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    res.assign(buf, buf + len);
    rnp_input_destroy(input);
    rnp_output_destroy(output);
}

static void
dump_packets_json(const char *path, uint32_t flags, nlohmann::ordered_json &res)
{
    rnp_input_t input = NULL;
    char *      json = NULL;
    assert_rnp_success(rnp_input_from_path(&input, path));
    assert_rnp_success(rnp_dump_packets_to_json(input, flags, &json));
    res = nlohmann::ordered_json::parse(json);
    rnp_buffer_destroy(json);
    rnp_input_destroy(input);
    assert_true(res.is_array());
}

static void
key_to_json_obj(rnp_key_handle_t key, uint32_t flags, nlohmann::ordered_json &res)
{
    char *json = NULL;
    assert_rnp_success(rnp_key_to_json(key, flags, &json));
    assert_non_null(json);
    res = nlohmann::ordered_json::parse(json);
    rnp_buffer_destroy(json);
    assert_true(res.is_object());
}

TEST_F(rnp_tests, test_ffi_key_to_json_v6_native_curve)
{
    /* RFC 9580, A.3 and A.4: v6 Ed25519 primary key, X25519 subkey */
    const std::string pub_hex =
      "f94da7bb48d60a61e567706a6587d0331999bb9d891a08242ead84543df895a3";
    const std::string sec_hex =
      "1972817b12be707e8d5f586ce61361201d344eb266a2c82fde6835762b65b0b7";
    const char *   fp = "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9";
    const uint32_t flags = RNP_JSON_PUBLIC_MPIS | RNP_JSON_SECRET_MPIS | RNP_JSON_SIGNATURES |
                           RNP_JSON_SIGNATURE_MPIS;

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, "data/RFC9580/A.3.transferable-pubkey-v6.asc"));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "fingerprint", fp, &key));
    assert_non_null(key);

    /* public key: keyid and the other common fields must be there, together with the key */
    nlohmann::ordered_json jso;
    key_to_json_obj(key, flags, jso);
    assert_true(check_json_field_str(jso, "type", "ED25519"));
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "keyid").get_ref<const std::string &>().c_str(), "CB186C4F0609A697"));
    assert_true(rnp::str_case_eq(
      get_json_obj(jso, "fingerprint").get_ref<const std::string &>().c_str(), fp));
    assert_int_equal(get_json_obj(jso, "grip").get_ref<const std::string &>().size(), 40);
    assert_int_equal(get_json_obj(jso, "creation time").get<int64_t>(), 1669824483);
    assert_int_equal(get_json_obj(jso, "subkey grips").size(), 1);
    assert_true(get_json_obj(jso, "public key").at("present").get<bool>());
    auto pubmpis = get_json_obj(jso, "public key").at("mpis");
    assert_true(check_json_field_str(pubmpis, "pub", pub_hex.c_str()));
    assert_false(pubmpis.contains("priv"));
    /* no secret key yet */
    assert_false(get_json_obj(jso, "secret key").at("present").get<bool>());
    /* signatures with their material */
    auto sigs = get_json_obj(jso, "signatures");
    assert_true(sigs.is_array());
    assert_true(sigs.size() > 0);
    for (auto &sig : sigs) {
        auto &mpis = sig.at("mpis");
        assert_true(mpis.is_object());
        /* Ed25519 signature is 64 bytes */
        assert_int_equal(mpis.at("sig").get_ref<const std::string &>().size(), 128);
    }
    /* subkey */
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    nlohmann::ordered_json subjso;
    key_to_json_obj(sub, flags, subjso);
    assert_true(check_json_field_str(subjso, "type", "X25519"));
    assert_int_equal(get_json_obj(subjso, "keyid").get_ref<const std::string &>().size(), 16);
    assert_int_equal(get_json_obj(subjso, "public key")
                       .at("mpis")
                       .at("pub")
                       .get_ref<const std::string &>()
                       .size(),
                     64);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);

    /* secret key */
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_all_keys(ffi, "data/RFC9580/A.4.transferable-seckey-v6.asc"));
    assert_rnp_success(rnp_locate_key(ffi, "fingerprint", fp, &key));
    assert_non_null(key);
    key_to_json_obj(key, flags, jso);
    assert_true(get_json_obj(jso, "secret key").at("present").get<bool>());
    assert_false(get_json_obj(jso, "secret key").at("locked").get<bool>());
    assert_true(check_json_field_str(
      get_json_obj(jso, "public key").at("mpis"), "pub", pub_hex.c_str()));
    assert_true(check_json_field_str(
      get_json_obj(jso, "secret key").at("mpis"), "priv", sec_hex.c_str()));
    rnp_key_handle_destroy(key);
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_ffi_dump_packets_json_v6_native_curve)
{
    const char *      path = "data/RFC9580/A.3.transferable-pubkey-v6.asc";
    const std::string pub_hex =
      "f94da7bb48d60a61e567706a6587d0331999bb9d891a08242ead84543df895a3";

    /* without RNP_JSON_DUMP_MPI only the size of the material is dumped */
    nlohmann::ordered_json pkts;
    dump_packets_json(path, 0, pkts);
    bool found_key = false;
    bool found_sig = false;
    for (auto &pkt : pkts) {
        if (check_json_pkt_type(pkt, PGP_PKT_PUBLIC_KEY)) {
            auto &material = pkt.at("material");
            assert_int_equal(material.at("pub.bytes").get<int>(), 32);
            assert_false(material.contains("pub.raw"));
            found_key = true;
        } else if (check_json_pkt_type(pkt, PGP_PKT_SIGNATURE)) {
            auto &material = pkt.at("material");
            assert_int_equal(material.at("sig.bytes").get<int>(), 64);
            assert_false(material.contains("sig.raw"));
            found_sig = true;
        }
    }
    assert_true(found_key);
    assert_true(found_sig);

    /* with RNP_JSON_DUMP_MPI the contents are the same as in the text dump */
    std::string text;
    dump_packets_text(path, RNP_DUMP_MPI, text);
    std::string sig_hex;
    found_key = false;
    found_sig = false;
    dump_packets_json(path, RNP_JSON_DUMP_MPI, pkts);
    for (auto &pkt : pkts) {
        if (check_json_pkt_type(pkt, PGP_PKT_PUBLIC_KEY)) {
            auto &material = pkt.at("material");
            assert_true(check_json_field_str(material, "pub.raw", pub_hex.c_str()));
            assert_true(text.find("ed25519, " + pub_hex + "\n") != std::string::npos);
            found_key = true;
        } else if (check_json_pkt_type(pkt, PGP_PKT_SIGNATURE) && !found_sig) {
            auto &material = pkt.at("material");
            sig_hex = material.at("sig.raw").get<std::string>();
            assert_int_equal(sig_hex.size(), 128);
            assert_true(text.find("ed25519 sig, " + sig_hex + "\n") != std::string::npos);
            found_sig = true;
        }
    }
    assert_true(found_key);
    assert_true(found_sig);
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_key_to_json_pqc)
{
    struct TestCase {
        const char *path;
        size_t      pub_bytes;
    };
    /* sizes: composite = ML-DSA/ML-KEM key + Ed25519/X25519 key, SLH-DSA is the plain key */
    std::vector<TestCase> cases = {
      {"data/draft-ietf-openpgp-pqc/v6-mldsa-65-sample-pk.asc", 1984},
      {"data/draft-ietf-openpgp-pqc/v6-mldsa-87-sample-pk.asc", 2649},
      {"data/draft-ietf-openpgp-pqc/v6-slhdsa-128s-sample-pk.asc", 32},
      {"data/draft-ietf-openpgp-pqc/v6-slhdsa-256s-sample-pk.asc", 64}};
    for (auto &tc : cases) {
        rnp_ffi_t ffi = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        assert_true(import_pub_keys(ffi, tc.path));
        size_t keycount = 0;
        assert_rnp_success(rnp_get_public_key_count(ffi, &keycount));
        assert_true(keycount > 0);
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "fingerprint"));
        const char *fp = NULL;
        bool        primary_seen = false;
        while (!rnp_identifier_iterator_next(it, &fp) && fp) {
            rnp_key_handle_t key = NULL;
            assert_rnp_success(rnp_locate_key(ffi, "fingerprint", fp, &key));
            nlohmann::ordered_json jso;
            key_to_json_obj(
              key, RNP_JSON_PUBLIC_MPIS | RNP_JSON_SIGNATURES | RNP_JSON_SIGNATURE_MPIS, jso);
            /* keyid, fingerprint and grip are written for these keys as well */
            assert_int_equal(get_json_obj(jso, "keyid").get_ref<const std::string &>().size(),
                             16);
            assert_true(rnp::str_case_eq(
              get_json_obj(jso, "fingerprint").get_ref<const std::string &>().c_str(), fp));
            assert_int_equal(get_json_obj(jso, "grip").get_ref<const std::string &>().size(),
                             40);
            assert_true(get_json_obj(jso, "public key").at("present").get<bool>());
            auto pub = get_json_obj(jso, "public key").at("mpis").at("pub");
            assert_true(pub.is_string());
            assert_true(pub.get_ref<const std::string &>().size() > 0);
            bool primary = false;
            assert_rnp_success(rnp_key_is_primary(key, &primary));
            if (primary) {
                primary_seen = true;
                char *alg = NULL;
                assert_rnp_success(rnp_key_get_alg(key, &alg));
                assert_true(check_json_field_str(jso, "type", alg));
                rnp_buffer_destroy(alg);
                assert_int_equal(pub.get_ref<const std::string &>().size(), tc.pub_bytes * 2);
                for (auto &sig : get_json_obj(jso, "signatures")) {
                    assert_true(sig.at("mpis").at("sig").is_string());
                    assert_true(
                      sig.at("mpis").at("sig").get_ref<const std::string &>().size() > 0);
                }
            }
            rnp_key_handle_destroy(key);
        }
        assert_true(primary_seen);
        rnp_identifier_iterator_destroy(it);
        rnp_ffi_destroy(ffi);
    }
}

TEST_F(rnp_tests, test_ffi_key_to_json_pqc_secret)
{
    std::vector<std::pair<std::string, std::string>> pub_sec_keys = {
      {"data/draft-ietf-openpgp-pqc/v6-mldsa-65-sample-pk.asc",
       "data/draft-ietf-openpgp-pqc/v6-mldsa-65-sample-sk.asc"},
      {"data/draft-ietf-openpgp-pqc/v6-slhdsa-128s-sample-pk.asc",
       "data/draft-ietf-openpgp-pqc/v6-slhdsa-128s-sample-sk.asc"}};
    const uint32_t flags = RNP_JSON_PUBLIC_MPIS | RNP_JSON_SECRET_MPIS;
    for (auto &keys : pub_sec_keys) {
        rnp_ffi_t ffi = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
        assert_true(import_all_keys(ffi, keys.second));
        rnp_identifier_iterator_t it = NULL;
        assert_rnp_success(rnp_identifier_iterator_create(ffi, &it, "fingerprint"));
        const char *fp = NULL;
        size_t      checked = 0;
        while (!rnp_identifier_iterator_next(it, &fp) && fp) {
            rnp_key_handle_t key = NULL;
            assert_rnp_success(rnp_locate_key(ffi, "fingerprint", fp, &key));
            nlohmann::ordered_json jso;
            key_to_json_obj(key, flags, jso);
            auto sec = get_json_obj(jso, "secret key");
            assert_true(sec.at("present").get<bool>());
            assert_false(sec.at("locked").get<bool>());
            auto priv = sec.at("mpis").at("priv").get<std::string>();
            auto pub = get_json_obj(jso, "public key").at("mpis").at("pub").get<std::string>();
            assert_false(priv.empty());
            assert_false(pub.empty());
            assert_true(priv != pub);
            checked++;
            rnp_key_handle_destroy(key);
        }
        rnp_identifier_iterator_destroy(it);
        assert_true(checked > 0);
        rnp_ffi_destroy(ffi);
    }
}

TEST_F(rnp_tests, test_ffi_dump_packets_json_pqc)
{
    std::vector<std::string> cases = {
      "data/draft-ietf-openpgp-pqc/v6-mldsa-65-sample-pk.asc",
      "data/draft-ietf-openpgp-pqc/v6-slhdsa-128s-sample-pk.asc"};
    for (auto &path : cases) {
        std::string text;
        dump_packets_text(path.c_str(), RNP_DUMP_MPI, text);
        nlohmann::ordered_json pkts;
        dump_packets_json(path.c_str(), RNP_JSON_DUMP_MPI, pkts);
        bool found = false;
        for (auto &pkt : pkts) {
            if (!check_json_pkt_type(pkt, PGP_PKT_PUBLIC_KEY)) {
                continue;
            }
            auto &material = pkt.at("material");
            auto  hex = material.at("pub.raw").get<std::string>();
            assert_int_equal(material.at("pub.bytes").get<int>() * 2, hex.size());
            /* text dumper output is cut at 2048 bytes per line, so compare the beginning only
             */
            assert_true(text.find(", " + hex.substr(0, 512)) != std::string::npos);
            found = true;
            break;
        }
        assert_true(found);
    }

    /* signature */
    const char *sigpath = "data/draft-ietf-openpgp-pqc/v6-mldsa-65-sample-signature.asc";
    std::string text;
    dump_packets_text(sigpath, RNP_DUMP_MPI, text);
    nlohmann::ordered_json pkts;
    dump_packets_json(sigpath, RNP_JSON_DUMP_MPI, pkts);
    bool found = false;
    for (auto &pkt : pkts) {
        if (!check_json_pkt_type(pkt, PGP_PKT_SIGNATURE)) {
            continue;
        }
        auto &material = pkt.at("material");
        auto  hex = material.at("sig.raw").get<std::string>();
        /* ML-DSA-65 signature (3309 bytes) + Ed25519 signature (64 bytes) */
        assert_int_equal(material.at("sig.bytes").get<int>(), 3309 + 64);
        assert_int_equal(hex.size(), (3309 + 64) * 2);
        assert_true(text.find(", " + hex.substr(0, 512)) != std::string::npos);
        found = true;
    }
    assert_true(found);
}
#endif

TEST_F(rnp_tests, test_ffi_permissive_public_save_skips_secret_subkey)
{
    auto pubpkts =
      parse_test_packets(file_to_vec("data/test_key_edge_cases/pubring-malf-key0.pgp"));
    auto badkey = packet_at(pubpkts, 0);
    assert_non_null(badkey);
    assert_int_equal(badkey->tag, PGP_PKT_PUBLIC_KEY);

    auto secpkts =
      parse_test_packets(file_to_vec("data/test_key_edge_cases/secring-malf-key0.pgp"));
    auto secsub = packet_at(secpkts, 1119);
    assert_non_null(secsub);
    assert_int_equal(secsub->tag, PGP_PKT_SECRET_SUBKEY);

    /* A malformed public primary key followed by a secret subkey, loaded permissively. */
    std::vector<uint8_t> inputbytes = badkey->raw;
    inputbytes.insert(inputbytes.end(), secsub->raw.begin(), secsub->raw.end());

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_input_t input = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, inputbytes.data(), inputbytes.size(), false));
    assert_rnp_success(
      rnp_load_keys(ffi, "GPG", input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE));
    rnp_input_destroy(input);

    auto saved = save_keyring(ffi, RNP_LOAD_SAVE_PUBLIC_KEYS);
    assert_true(contains_bytes(saved, badkey->raw));
    assert_false(contains_bytes(saved, secsub->raw));
    for (const auto &pkt : parse_test_packets(saved)) {
        assert_true(pkt.tag != PGP_PKT_SECRET_SUBKEY);
        assert_true(pkt.tag != PGP_PKT_SECRET_KEY);
    }
    rnp_ffi_destroy(ffi);
}

TEST_F(rnp_tests, test_key_store_public_write_skips_raw_secret_subkey)
{
    auto pubpkts =
      parse_test_packets(file_to_vec("data/test_key_validity/alice-sign-sub-pub.pgp"));
    auto pubkey = packet_at(pubpkts, 0);
    assert_non_null(pubkey);
    assert_int_equal(pubkey->tag, PGP_PKT_PUBLIC_KEY);

    auto secpkts =
      parse_test_packets(file_to_vec("data/test_key_edge_cases/secring-malf-key0.pgp"));
    auto secsub = packet_at(secpkts, 1119);
    assert_non_null(secsub);
    assert_int_equal(secsub->tag, PGP_PKT_SECRET_SUBKEY);
    std::vector<uint8_t> badsub = secsub->raw;
    badsub[3] = 9; /* unsupported key packet version: preserved as a raw packet */

    std::vector<uint8_t> inputbytes = pubkey->raw;
    inputbytes.insert(inputbytes.end(), badsub.begin(), badsub.end());

    rnp::KeyStore store("", global_ctx, rnp::KeyFormat::GPG);
    pgp_source_t  src = {};
    assert_rnp_success(init_mem_src(&src, inputbytes.data(), inputbytes.size(), false));
    assert_true(store.load(src, nullptr, true));
    src.close();
    assert_int_equal(store.keys.size(), 1);
    assert_false(store.keys.front().raw_extras().empty());

    pgp_dest_t dst = {};
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    assert_true(store.write_pgp(dst));
    assert_rnp_success(dst_finish(&dst));
    auto *               mem = static_cast<const uint8_t *>(mem_dest_get_memory(&dst));
    std::vector<uint8_t> saved(mem, mem + dst.writeb);
    dst_close(&dst, true);

    assert_true(contains_bytes(saved, pubkey->raw));
    assert_false(contains_bytes(saved, badsub));
    for (const auto &pkt : parse_test_packets(saved)) {
        assert_true(pkt.tag != PGP_PKT_SECRET_SUBKEY);
        assert_true(pkt.tag != PGP_PKT_SECRET_KEY);
    }
}
