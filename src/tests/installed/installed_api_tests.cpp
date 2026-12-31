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
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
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

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

const char *const UID = "installed-api-test@example.com";
const char *const UID2 = "installed-api-recipient2@example.com";
const char *const UID3 = "installed-api-unrelated@example.com";
const char *const PASSWORD = "installed-api-password";
const char *const WRONG_PASSWORD = "installed-api-wrong-password";
const char *const SYMMETRIC_PASSWORD = "installed-api-symmetric-password";

struct PasswordContext {
    const char *password;
};

bool
password_provider(rnp_ffi_t, void *, rnp_key_handle_t, const char *, char *buf, size_t buf_len)
{
    const char *password = PASSWORD;
    size_t      len = std::strlen(password);
    if (len + 1 > buf_len) {
        return false;
    }
    std::memcpy(buf, password, len + 1);
    return true;
}

bool
context_password_provider(
  rnp_ffi_t, void *ctx, rnp_key_handle_t, const char *, char *buf, size_t buf_len)
{
    const PasswordContext *context = static_cast<const PasswordContext *>(ctx);
    if (!context || !context->password) {
        return false;
    }
    size_t len = std::strlen(context->password);
    if (len + 1 > buf_len) {
        return false;
    }
    std::memcpy(buf, context->password, len + 1);
    return true;
}

bool
rejecting_password_provider(rnp_ffi_t, void *, rnp_key_handle_t, const char *, char *, size_t)
{
    return false;
}

#define CHECK(expr)                                                                          \
    do {                                                                                     \
        rnp_result_t check_ret = (expr);                                                     \
        if (check_ret != RNP_SUCCESS) {                                                      \
            std::fprintf(stderr, "%s failed: %s\n", #expr, rnp_result_to_string(check_ret)); \
            return false;                                                                    \
        }                                                                                    \
    } while (0)

#define CHECK_EQ(expr, expected)                           \
    do {                                                   \
        rnp_result_t check_ret = (expr);                   \
        rnp_result_t check_exp = (expected);               \
        if (check_ret != check_exp) {                      \
            std::fprintf(stderr,                           \
                         "%s returned %s, expected %s\n",  \
                         #expr,                            \
                         rnp_result_to_string(check_ret),  \
                         rnp_result_to_string(check_exp)); \
            return false;                                  \
        }                                                  \
    } while (0)

#define CHECK_TRUE(cond, message)                    \
    do {                                             \
        if (!(cond)) {                               \
            std::fprintf(stderr, "%s\n", (message)); \
            return false;                            \
        }                                            \
    } while (0)

bool
output_to_vector(rnp_output_t output, std::vector<uint8_t> &out)
{
    uint8_t *buf = NULL;
    size_t   len = 0;
    if (rnp_output_memory_get_buf(output, &buf, &len, false) != RNP_SUCCESS) {
        return false;
    }
    out.assign(buf, buf + len);
    return true;
}

bool
starts_with(const std::vector<uint8_t> &data, const char *prefix)
{
    size_t len = std::strlen(prefix);
    return data.size() >= len && std::memcmp(data.data(), prefix, len) == 0;
}

bool
contains(const std::vector<uint8_t> &data, const char *needle)
{
    std::string str(data.begin(), data.end());
    return str.find(needle) != std::string::npos;
}

rnp_result_t
import_key_data(rnp_ffi_t                   ffi,
                const std::vector<uint8_t> &data,
                uint32_t                    flags,
                std::string *               results = NULL)
{
    rnp_input_t  input = NULL;
    char *       res = NULL;
    rnp_result_t ret = rnp_input_from_memory(
      &input, data.empty() ? (const uint8_t *) "" : data.data(), data.size(), false);
    if (ret != RNP_SUCCESS) {
        return ret;
    }
    ret = rnp_import_keys(ffi, input, flags, results ? &res : NULL);
    if (results && res) {
        results->assign(res);
        rnp_buffer_destroy(res);
    }
    rnp_input_destroy(input);
    return ret;
}

rnp_result_t
export_key_data(rnp_key_handle_t key, uint32_t flags, std::vector<uint8_t> &out)
{
    rnp_output_t output = NULL;
    rnp_result_t ret = rnp_output_to_memory(&output, 0);
    if (ret != RNP_SUCCESS) {
        return ret;
    }
    ret = rnp_key_export(key, output, flags);
    if (ret == RNP_SUCCESS && !output_to_vector(output, out)) {
        ret = RNP_ERROR_GENERIC;
    }
    rnp_output_destroy(output);
    return ret;
}

rnp_result_t
generate_key(rnp_ffi_t ffi, const char *uid, const char *password, rnp_key_handle_t *key)
{
    *key = NULL;
    return rnp_generate_key_25519(ffi, uid, password, key);
}

rnp_result_t
sign_data(rnp_ffi_t             ffi,
          rnp_key_handle_t      key,
          const std::string &   msg,
          bool                  detached,
          bool                  cleartext,
          bool                  armored,
          std::vector<uint8_t> &sig)
{
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t op = NULL;
    rnp_result_t  ret =
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false);
    if (ret == RNP_SUCCESS) {
        ret = rnp_output_to_memory(&output, 0);
    }
    if (ret == RNP_SUCCESS) {
        if (detached) {
            ret = rnp_op_sign_detached_create(&op, ffi, input, output);
        } else if (cleartext) {
            ret = rnp_op_sign_cleartext_create(&op, ffi, input, output);
        } else {
            ret = rnp_op_sign_create(&op, ffi, input, output);
        }
    }
    if (ret == RNP_SUCCESS && !cleartext) {
        ret = rnp_op_sign_set_armor(op, armored);
    }
    if (ret == RNP_SUCCESS) {
        ret = rnp_op_sign_set_hash(op, "SHA256");
    }
    if (ret == RNP_SUCCESS) {
        ret = rnp_op_sign_add_signature(op, key, NULL);
    }
    if (ret == RNP_SUCCESS) {
        ret = rnp_op_sign_execute(op);
    }
    if (op) {
        rnp_op_sign_destroy(op);
    }
    if (input) {
        rnp_input_destroy(input);
    }
    if (ret == RNP_SUCCESS && !output_to_vector(output, sig)) {
        ret = RNP_ERROR_GENERIC;
    }
    if (output) {
        rnp_output_destroy(output);
    }
    return ret;
}

struct VerifyOutcome {
    rnp_result_t              execute;
    std::vector<rnp_result_t> statuses;
    std::vector<uint8_t>      plain;

    VerifyOutcome() : execute(RNP_ERROR_GENERIC)
    {
    }
};

rnp_result_t
verify_message(rnp_ffi_t                   ffi,
               const std::vector<uint8_t> &data,
               const std::vector<uint8_t> *detached_sig,
               VerifyOutcome &             out)
{
    rnp_input_t     data_in = NULL;
    rnp_input_t     sig_in = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;
    out = VerifyOutcome();
    rnp_result_t ret =
      rnp_input_from_memory(&data_in, (const uint8_t *) data.data(), data.size(), false);
    if (ret == RNP_SUCCESS && detached_sig) {
        ret = rnp_input_from_memory(&sig_in,
                                    detached_sig->empty() ? (const uint8_t *) "" :
                                                            detached_sig->data(),
                                    detached_sig->size(),
                                    false);
    }
    if (ret == RNP_SUCCESS) {
        ret = rnp_output_to_memory(&output, 0);
    }
    if (ret == RNP_SUCCESS) {
        if (detached_sig) {
            ret = rnp_op_verify_detached_create(&verify, ffi, data_in, sig_in);
        } else {
            ret = rnp_op_verify_create(&verify, ffi, data_in, output);
        }
    }
    if (ret == RNP_SUCCESS) {
        out.execute = rnp_op_verify_execute(verify);
        size_t count = 0;
        if (rnp_op_verify_get_signature_count(verify, &count) == RNP_SUCCESS) {
            for (size_t i = 0; i < count; ++i) {
                rnp_op_verify_signature_t sig = NULL;
                if (rnp_op_verify_get_signature_at(verify, i, &sig) != RNP_SUCCESS) {
                    out.statuses.push_back(RNP_ERROR_GENERIC);
                    continue;
                }
                out.statuses.push_back(rnp_op_verify_signature_get_status(sig));
            }
        }
        if (!detached_sig) {
            if (!output_to_vector(output, out.plain)) {
                out.execute = RNP_ERROR_GENERIC;
            }
        }
    } else {
        out.execute = ret;
    }
    if (verify) {
        rnp_op_verify_destroy(verify);
    }
    if (data_in) {
        rnp_input_destroy(data_in);
    }
    if (sig_in) {
        rnp_input_destroy(sig_in);
    }
    if (output) {
        rnp_output_destroy(output);
    }
    return out.execute;
}

rnp_result_t
verify_message(rnp_ffi_t ffi, const std::vector<uint8_t> &data, VerifyOutcome &out)
{
    return verify_message(ffi, data, NULL, out);
}

bool
payload_matches(const std::vector<uint8_t> &plain, const std::string &expected)
{
    return plain.size() == expected.size() &&
           std::memcmp(plain.data(), expected.data(), expected.size()) == 0;
}

rnp_result_t
encrypt_data(rnp_ffi_t                            ffi,
             const std::vector<rnp_key_handle_t> &recipients,
             const char *                         password,
             const std::string &                  msg,
             std::vector<uint8_t> &               ct)
{
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    rnp_result_t     ret =
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false);
    if (ret == RNP_SUCCESS) {
        ret = rnp_output_to_memory(&output, 0);
    }
    if (ret == RNP_SUCCESS) {
        ret = rnp_op_encrypt_create(&op, ffi, input, output);
    }
    for (size_t i = 0; ret == RNP_SUCCESS && i < recipients.size(); ++i) {
        ret = rnp_op_encrypt_add_recipient(op, recipients[i]);
    }
    if (ret == RNP_SUCCESS && password) {
        ret = rnp_op_encrypt_add_password(op, password, NULL, 0, NULL);
    }
    if (ret == RNP_SUCCESS) {
        ret = rnp_op_encrypt_execute(op);
    }
    if (op) {
        rnp_op_encrypt_destroy(op);
    }
    if (input) {
        rnp_input_destroy(input);
    }
    if (ret == RNP_SUCCESS && !output_to_vector(output, ct)) {
        ret = RNP_ERROR_GENERIC;
    }
    if (output) {
        rnp_output_destroy(output);
    }
    return ret;
}

rnp_result_t
decrypt_data(rnp_ffi_t ffi, const std::vector<uint8_t> &ct, std::vector<uint8_t> &plain)
{
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    rnp_result_t ret =
      rnp_input_from_memory(&input, (const uint8_t *) ct.data(), ct.size(), false);
    if (ret == RNP_SUCCESS) {
        ret = rnp_output_to_memory(&output, 0);
    }
    if (ret == RNP_SUCCESS) {
        ret = rnp_decrypt(ffi, input, output);
    }
    if (ret == RNP_SUCCESS && !output_to_vector(output, plain)) {
        ret = RNP_ERROR_GENERIC;
    }
    if (input) {
        rnp_input_destroy(input);
    }
    if (output) {
        rnp_output_destroy(output);
    }
    return ret;
}

rnp_result_t
locate_key(rnp_ffi_t ffi, const char *uid, rnp_key_handle_t *key)
{
    *key = NULL;
    return rnp_locate_key(ffi, "userid", uid, key);
}

std::string
key_fingerprint(rnp_key_handle_t key)
{
    char *fp = NULL;
    if (rnp_key_get_fprint(key, &fp) != RNP_SUCCESS) {
        return std::string();
    }
    std::string result(fp ? fp : "");
    rnp_buffer_destroy(fp);
    return result;
}

// -- version and capabilities -------------------------------------------

bool
test_version_and_capabilities()
{
    const char *version = rnp_version_string();
    const char *full = rnp_version_string_full();
    CHECK_TRUE(version && version[0], "rnp_version_string is empty");
    CHECK_TRUE(full && full[0], "rnp_version_string_full is empty");
    CHECK_TRUE(std::strncmp(full, version, std::strlen(version)) == 0,
               "rnp_version_string_full does not start with rnp_version_string");

    unsigned major = 0;
    unsigned minor = 0;
    unsigned patch = 0;
    CHECK_TRUE(std::sscanf(version, "%u.%u.%u", &major, &minor, &patch) == 3,
               "rnp_version_string is not major.minor.patch");

    uint32_t code = rnp_version();
    CHECK_TRUE(code != 0, "rnp_version returned zero");
    CHECK_TRUE(rnp_version_for(major, minor, patch) == code,
               "rnp_version does not match rnp_version_string");
    CHECK_TRUE(rnp_version_major(code) == major, "rnp_version_major mismatch");
    CHECK_TRUE(rnp_version_minor(code) == minor, "rnp_version_minor mismatch");
    CHECK_TRUE(rnp_version_patch(code) == patch, "rnp_version_patch mismatch");
    CHECK_TRUE(rnp_version_for(0x400, 0, 0) == 0, "out-of-range version accepted");
    CHECK_TRUE(rnp_version_for(0, 0, 0) == 0, "zero version code is not zero");
    (void) rnp_version_commit_timestamp();

    const char *success_str = rnp_result_to_string(RNP_SUCCESS);
    const char *error_str = rnp_result_to_string(RNP_ERROR_BAD_PARAMETERS);
    CHECK_TRUE(success_str && success_str[0], "rnp_result_to_string(SUCCESS) is empty");
    CHECK_TRUE(error_str && error_str[0], "rnp_result_to_string(error) is empty");
    CHECK_TRUE(std::strcmp(success_str, error_str) != 0,
               "rnp_result_to_string returns one string for all results");

    const char *required[][2] = {
      {RNP_FEATURE_HASH_ALG, "SHA256"},
      {RNP_FEATURE_HASH_ALG, "SHA512"},
      {RNP_FEATURE_SYMM_ALG, "AES128"},
      {RNP_FEATURE_SYMM_ALG, "AES256"},
      {RNP_FEATURE_PK_ALG, "RSA"},
      {RNP_FEATURE_PK_ALG, "ECDH"},
      {RNP_FEATURE_PK_ALG, "ECDSA"},
      {RNP_FEATURE_PK_ALG, "EDDSA"},
      {RNP_FEATURE_CURVE, "NIST P-256"},
      {RNP_FEATURE_CURVE, "Ed25519"},
      {RNP_FEATURE_CURVE, "Curve25519"},
      {RNP_FEATURE_COMP_ALG, "ZIP"},
      {RNP_FEATURE_COMP_ALG, "ZLIB"},
      {RNP_FEATURE_PROT_MODE, "CFB"},
    };
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
        bool supported = false;
        CHECK_EQ(rnp_supports_feature(required[i][0], required[i][1], &supported),
                 RNP_SUCCESS);
        if (!supported) {
            std::fprintf(stderr,
                         "required feature not supported: %s / %s\n",
                         required[i][0],
                         required[i][1]);
            return false;
        }
    }

    const char *types[] = {RNP_FEATURE_HASH_ALG,
                           RNP_FEATURE_SYMM_ALG,
                           RNP_FEATURE_PK_ALG,
                           RNP_FEATURE_CURVE,
                           RNP_FEATURE_COMP_ALG,
                           RNP_FEATURE_PROT_MODE,
                           RNP_FEATURE_AEAD_ALG};
    for (size_t t = 0; t < sizeof(types) / sizeof(types[0]); ++t) {
        char *json = NULL;
        CHECK_EQ(rnp_supported_features(types[t], &json), RNP_SUCCESS);
        CHECK_TRUE(json && json[0] == '[', "rnp_supported_features returned non-array JSON");
        std::string features(json);
        rnp_buffer_destroy(json);
        for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
            if (std::strcmp(required[i][0], types[t]) != 0) {
                continue;
            }
            std::string needle = std::string("\"") + required[i][1] + "\"";
            if (features.find(needle) == std::string::npos) {
                std::fprintf(stderr,
                             "supported features JSON for %s lacks %s\n",
                             types[t],
                             required[i][1]);
                return false;
            }
        }
    }

    bool  supported = false;
    char *unused = NULL;
    CHECK_EQ(rnp_supports_feature(NULL, "SHA256", &supported), RNP_ERROR_NULL_POINTER);
    CHECK_EQ(rnp_supports_feature(RNP_FEATURE_HASH_ALG, NULL, &supported),
             RNP_ERROR_NULL_POINTER);
    CHECK_EQ(rnp_supports_feature(RNP_FEATURE_HASH_ALG, "SHA256", NULL),
             RNP_ERROR_NULL_POINTER);
    CHECK_EQ(rnp_supports_feature("not a feature type", "SHA256", &supported),
             RNP_ERROR_BAD_PARAMETERS);
    CHECK_EQ(rnp_supports_feature(RNP_FEATURE_HASH_ALG, "NO-SUCH-HASH", &supported),
             RNP_SUCCESS);
    CHECK_TRUE(!supported, "unknown hash reported as supported");
    CHECK_EQ(rnp_supported_features(NULL, &unused), RNP_ERROR_NULL_POINTER);
    CHECK_EQ(rnp_supported_features(RNP_FEATURE_HASH_ALG, NULL), RNP_ERROR_NULL_POINTER);
    CHECK_EQ(rnp_supported_features("not a feature type", &unused), RNP_ERROR_BAD_PARAMETERS);
    return true;
}

// -- key import and export ----------------------------------------------

bool
test_key_import_export()
{
    rnp_ffi_t        ffi = NULL;
    rnp_key_handle_t key = NULL;
    CHECK(rnp_ffi_create(&ffi, "GPG", "GPG"));

    std::vector<uint8_t> pub_bin;
    std::vector<uint8_t> pub_arm;
    std::vector<uint8_t> sec_bin;
    std::vector<uint8_t> sec_arm;
    std::string          fingerprint;
    bool                 ok = false;

    if (generate_key(ffi, UID, PASSWORD, &key) != RNP_SUCCESS) {
        std::fprintf(stderr, "key generation failed\n");
        goto done;
    }
    fingerprint = key_fingerprint(key);
    if (fingerprint.empty()) {
        std::fprintf(stderr, "key fingerprint is empty\n");
        goto done;
    }

    if (export_key_data(key, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS, pub_bin) !=
        RNP_SUCCESS) {
        std::fprintf(stderr, "binary public key export failed\n");
        goto done;
    }
    if (export_key_data(key,
                        RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS |
                          RNP_KEY_EXPORT_ARMORED,
                        pub_arm) != RNP_SUCCESS) {
        std::fprintf(stderr, "armored public key export failed\n");
        goto done;
    }
    if (export_key_data(key, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS, sec_bin) !=
        RNP_SUCCESS) {
        std::fprintf(stderr, "binary secret key export failed\n");
        goto done;
    }
    if (export_key_data(key,
                        RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS |
                          RNP_KEY_EXPORT_ARMORED,
                        sec_arm) != RNP_SUCCESS) {
        std::fprintf(stderr, "armored secret key export failed\n");
        goto done;
    }
    if (pub_bin.empty() || sec_bin.empty()) {
        std::fprintf(stderr, "binary key export is empty\n");
        goto done;
    }
    if ((pub_bin[0] & 0x80) == 0 || contains(pub_bin, "-----BEGIN PGP")) {
        std::fprintf(stderr, "binary public key is not binary OpenPGP data\n");
        goto done;
    }
    if ((sec_bin[0] & 0x80) == 0 || contains(sec_bin, "-----BEGIN PGP")) {
        std::fprintf(stderr, "binary secret key is not binary OpenPGP data\n");
        goto done;
    }
    if (!starts_with(pub_arm, "-----BEGIN PGP PUBLIC KEY BLOCK-----") ||
        !contains(pub_arm, "-----END PGP PUBLIC KEY BLOCK-----")) {
        std::fprintf(stderr, "armored public key lacks armor headers\n");
        goto done;
    }
    if (!starts_with(sec_arm, "-----BEGIN PGP PRIVATE KEY BLOCK-----") ||
        !contains(sec_arm, "-----END PGP PRIVATE KEY BLOCK-----")) {
        std::fprintf(stderr, "armored secret key lacks armor headers\n");
        goto done;
    }

    // export error paths
    {
        rnp_output_t out = NULL;
        CHECK(rnp_output_to_memory(&out, 0));
        CHECK_EQ(rnp_key_export(key, out, 0), RNP_ERROR_BAD_PARAMETERS);
        CHECK_EQ(rnp_key_export(key, out, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SECRET),
                 RNP_ERROR_BAD_PARAMETERS);
        CHECK_EQ(rnp_key_export(NULL, out, RNP_KEY_EXPORT_PUBLIC), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_key_export(key, NULL, RNP_KEY_EXPORT_PUBLIC), RNP_ERROR_NULL_POINTER);
        CHECK(rnp_output_destroy(out));
    }

    // public imports: binary and armored
    {
        const std::vector<uint8_t> *imports[2] = {&pub_bin, &pub_arm};
        for (size_t i = 0; i < 2; ++i) {
            rnp_ffi_t        ffi_pub = NULL;
            rnp_key_handle_t located = NULL;
            std::string      results;
            CHECK(rnp_ffi_create(&ffi_pub, "GPG", "GPG"));
            CHECK_EQ(
              import_key_data(ffi_pub, *imports[i], RNP_LOAD_SAVE_PUBLIC_KEYS, &results),
              RNP_SUCCESS);
            CHECK_TRUE(results.find("\"new\"") != std::string::npos,
                       "public key import did not report a new key");
            size_t pub_count = 0;
            size_t sec_count = 0;
            CHECK(rnp_get_public_key_count(ffi_pub, &pub_count));
            CHECK(rnp_get_secret_key_count(ffi_pub, &sec_count));
            CHECK_TRUE(pub_count == 2, "expected primary key and subkey after public import");
            CHECK_TRUE(sec_count == 0, "secret keys present after public-only import");
            CHECK(locate_key(ffi_pub, UID, &located));
            CHECK_TRUE(located != NULL, "locate by userid failed after public import");
            CHECK_TRUE(key_fingerprint(located) == fingerprint,
                       "imported public fingerprint differs");
            bool locked = true;
            CHECK_EQ(rnp_key_is_locked(located, &locked), RNP_ERROR_NO_SUITABLE_KEY);
            std::vector<uint8_t> unused;
            CHECK_EQ(export_key_data(located, RNP_KEY_EXPORT_SECRET, unused),
                     RNP_ERROR_NO_SUITABLE_KEY);
            CHECK(rnp_key_handle_destroy(located));
            results.clear();
            CHECK_EQ(
              import_key_data(ffi_pub, *imports[i], RNP_LOAD_SAVE_PUBLIC_KEYS, &results),
              RNP_SUCCESS);
            CHECK_TRUE(results.find("\"unchanged\"") != std::string::npos,
                       "repeated public key import did not report unchanged");
            CHECK(rnp_ffi_destroy(ffi_pub));
        }
    }

    // secret imports: armored and binary, unlocking and signing with the imported key
    for (size_t i = 0; i < 2; ++i) {
        const std::vector<uint8_t> &data = i == 0 ? sec_arm : sec_bin;
        rnp_ffi_t                   ffi_sec = NULL;
        rnp_key_handle_t            located = NULL;
        rnp_ffi_t                   ffi_pub = NULL;
        std::string                 results;
        const std::string           msg = "key import roundtrip message";
        std::vector<uint8_t>        sig;
        VerifyOutcome               outcome;

        if (rnp_ffi_create(&ffi_sec, "GPG", "GPG") != RNP_SUCCESS) {
            goto done;
        }
        if (import_key_data(ffi_sec, data, RNP_LOAD_SAVE_SECRET_KEYS, &results) !=
            RNP_SUCCESS) {
            std::fprintf(stderr, "secret key import failed\n");
            rnp_ffi_destroy(ffi_sec);
            goto done;
        }
        if (results.find("\"new\"") == std::string::npos) {
            std::fprintf(stderr, "secret key import did not report a new key\n");
            rnp_ffi_destroy(ffi_sec);
            goto done;
        }
        size_t pub_count = 0;
        size_t sec_count = 0;
        if (rnp_get_public_key_count(ffi_sec, &pub_count) != RNP_SUCCESS ||
            rnp_get_secret_key_count(ffi_sec, &sec_count) != RNP_SUCCESS || pub_count != 2 ||
            sec_count != 2) {
            std::fprintf(stderr, "expected two public and two secret keys after import\n");
            rnp_ffi_destroy(ffi_sec);
            goto done;
        }
        if (locate_key(ffi_sec, UID, &located) != RNP_SUCCESS || !located) {
            std::fprintf(stderr, "locate by userid failed after secret import\n");
            rnp_ffi_destroy(ffi_sec);
            goto done;
        }
        if (key_fingerprint(located) != fingerprint) {
            std::fprintf(stderr, "imported secret fingerprint differs\n");
            rnp_key_handle_destroy(located);
            rnp_ffi_destroy(ffi_sec);
            goto done;
        }
        bool locked = false;
        if (rnp_key_is_locked(located, &locked) != RNP_SUCCESS || !locked) {
            std::fprintf(stderr, "imported protected secret key is not locked\n");
            rnp_key_handle_destroy(located);
            rnp_ffi_destroy(ffi_sec);
            goto done;
        }
        CHECK(rnp_ffi_set_pass_provider(ffi_sec, password_provider, NULL));
        if (rnp_ffi_create(&ffi_pub, "GPG", "GPG") != RNP_SUCCESS ||
            import_key_data(ffi_pub, pub_arm, RNP_LOAD_SAVE_PUBLIC_KEYS) != RNP_SUCCESS) {
            std::fprintf(stderr, "public key setup for verification failed\n");
            rnp_key_handle_destroy(located);
            rnp_ffi_destroy(ffi_sec);
            if (ffi_pub) {
                rnp_ffi_destroy(ffi_pub);
            }
            goto done;
        }
        if (sign_data(ffi_sec, located, msg, true, false, true, sig) != RNP_SUCCESS) {
            std::fprintf(stderr, "signing with imported secret key failed\n");
            rnp_key_handle_destroy(located);
            rnp_ffi_destroy(ffi_sec);
            rnp_ffi_destroy(ffi_pub);
            goto done;
        }
        if (verify_message(
              ffi_pub, std::vector<uint8_t>(msg.begin(), msg.end()), &sig, outcome) !=
              RNP_SUCCESS ||
            outcome.statuses.size() != 1 || outcome.statuses[0] != RNP_SUCCESS) {
            std::fprintf(stderr, "verification with imported public key failed\n");
            rnp_key_handle_destroy(located);
            rnp_ffi_destroy(ffi_sec);
            rnp_ffi_destroy(ffi_pub);
            goto done;
        }
        rnp_key_handle_destroy(located);
        rnp_ffi_destroy(ffi_sec);
        rnp_ffi_destroy(ffi_pub);
    }

    // import error paths
    {
        rnp_ffi_t ffi_err = NULL;
        CHECK(rnp_ffi_create(&ffi_err, "GPG", "GPG"));
        CHECK_EQ(rnp_import_keys(ffi_err, NULL, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL),
                 RNP_ERROR_NULL_POINTER);
        CHECK_EQ(import_key_data(ffi_err, pub_arm, 0), RNP_ERROR_BAD_PARAMETERS);
        const std::string    garbage = "this is not an OpenPGP key";
        std::vector<uint8_t> garbage_data(garbage.begin(), garbage.end());
        CHECK_EQ(import_key_data(ffi_err, garbage_data, RNP_LOAD_SAVE_PUBLIC_KEYS),
                 RNP_ERROR_BAD_STATE);
        std::vector<uint8_t> truncated(pub_arm.begin(), pub_arm.begin() + pub_arm.size() / 2);
        CHECK_TRUE(import_key_data(ffi_err, truncated, RNP_LOAD_SAVE_PUBLIC_KEYS) !=
                     RNP_SUCCESS,
                   "truncated armored key import succeeded");
        rnp_key_handle_t missing = (rnp_key_handle_t) 0x1;
        CHECK_EQ(locate_key(ffi_err, "no-such-userid@example.com", &missing), RNP_SUCCESS);
        CHECK_TRUE(missing == NULL, "locate_key returned a handle for a missing userid");
        CHECK(rnp_ffi_destroy(ffi_err));
    }

    ok = true;
done:
    if (key) {
        rnp_key_handle_destroy(key);
    }
    if (ffi) {
        rnp_ffi_destroy(ffi);
    }
    return ok;
}

// -- detached and cleartext signatures ----------------------------------

bool
test_signatures()
{
    rnp_ffi_t        ffi = NULL;
    rnp_key_handle_t key = NULL;
    CHECK(rnp_ffi_create(&ffi, "GPG", "GPG"));
    CHECK(generate_key(ffi, UID, NULL, &key));

    const std::string    msg = "installed librnp API signature test message";
    std::vector<uint8_t> data(msg.begin(), msg.end());
    std::vector<uint8_t> sig_bin;
    std::vector<uint8_t> sig_arm;
    std::vector<uint8_t> signed_msg;
    VerifyOutcome        outcome;

    // binary detached signature
    CHECK(sign_data(ffi, key, msg, true, false, false, sig_bin));
    CHECK_TRUE(!sig_bin.empty(), "binary detached signature is empty");
    CHECK_TRUE(!starts_with(sig_bin, "-----BEGIN PGP SIGNATURE-----"),
               "binary detached signature is armored");
    CHECK_EQ(verify_message(ffi, data, &sig_bin, outcome), RNP_SUCCESS);
    CHECK_TRUE(outcome.statuses.size() == 1 && outcome.statuses[0] == RNP_SUCCESS,
               "binary detached signature did not verify");

    // armored detached signature
    CHECK(sign_data(ffi, key, msg, true, false, true, sig_arm));
    CHECK_TRUE(starts_with(sig_arm, "-----BEGIN PGP SIGNATURE-----"),
               "armored detached signature lacks armor header");
    CHECK_EQ(verify_message(ffi, data, &sig_arm, outcome), RNP_SUCCESS);
    CHECK_TRUE(outcome.statuses.size() == 1 && outcome.statuses[0] == RNP_SUCCESS,
               "armored detached signature did not verify");

    // tampered detached signature must fail
    {
        std::vector<uint8_t> tampered = sig_bin;
        tampered[tampered.size() - 4] ^= 0x01;
        CHECK_EQ(verify_message(ffi, data, &tampered, outcome), RNP_ERROR_SIGNATURE_INVALID);
        CHECK_TRUE(outcome.statuses.size() == 1 &&
                     outcome.statuses[0] == RNP_ERROR_SIGNATURE_INVALID,
                   "tampered detached signature was not reported invalid");
    }

    // detached signature over different data must fail
    {
        std::string          other_msg = msg + "!";
        std::vector<uint8_t> other(other_msg.begin(), other_msg.end());
        CHECK_TRUE(verify_message(ffi, other, &sig_bin, outcome) != RNP_SUCCESS,
                   "detached signature verified against different data");
    }

    // binary embedded (attached) signed message
    CHECK(sign_data(ffi, key, msg, false, false, false, signed_msg));
    CHECK_EQ(verify_message(ffi, signed_msg, outcome), RNP_SUCCESS);
    CHECK_TRUE(outcome.statuses.size() == 1 && outcome.statuses[0] == RNP_SUCCESS,
               "embedded signature did not verify");
    CHECK_TRUE(payload_matches(outcome.plain, msg),
               "verified embedded message payload differs from the input");

    // armored embedded signed message
    CHECK(sign_data(ffi, key, msg, false, false, true, signed_msg));
    CHECK_TRUE(starts_with(signed_msg, "-----BEGIN PGP MESSAGE-----"),
               "armored signed message lacks armor header");
    CHECK_EQ(verify_message(ffi, signed_msg, outcome), RNP_SUCCESS);
    CHECK_TRUE(outcome.statuses.size() == 1 && outcome.statuses[0] == RNP_SUCCESS,
               "armored embedded signature did not verify");
    CHECK_TRUE(payload_matches(outcome.plain, msg),
               "armored verified payload differs from the input");

    // cleartext signature
    {
        const std::string    text = "cleartext line one\r\ncleartext line two\r\n";
        std::vector<uint8_t> clear_sig;
        CHECK(sign_data(ffi, key, text, false, true, false, clear_sig));
        CHECK_TRUE(starts_with(clear_sig, "-----BEGIN PGP SIGNED MESSAGE-----"),
                   "cleartext signature lacks armor header");
        CHECK_TRUE(contains(clear_sig, "Hash: SHA256"),
                   "cleartext signature lacks Hash armor header");
        CHECK_EQ(verify_message(ffi, clear_sig, outcome), RNP_SUCCESS);
        CHECK_TRUE(outcome.statuses.size() == 1 && outcome.statuses[0] == RNP_SUCCESS,
                   "cleartext signature did not verify");
        CHECK_TRUE(payload_matches(outcome.plain, text),
                   "verified cleartext payload differs from the input");

        // modifying the signed text invalidates the cleartext signature
        std::string clear_str(clear_sig.begin(), clear_sig.end());
        size_t      text_pos = clear_str.find("cleartext line one");
        CHECK_TRUE(text_pos != std::string::npos, "cleartext output lacks original text");
        clear_str.replace(text_pos, std::strlen("cleartext line one"), "cleartext line two");
        std::vector<uint8_t> tampered_clear(clear_str.begin(), clear_str.end());
        CHECK_EQ(verify_message(ffi, tampered_clear, outcome), RNP_ERROR_SIGNATURE_INVALID);
        CHECK_TRUE(outcome.statuses.size() == 1 &&
                     outcome.statuses[0] == RNP_ERROR_SIGNATURE_INVALID,
                   "tampered cleartext signature was not reported invalid");
    }

    CHECK(rnp_key_handle_destroy(key));
    CHECK(rnp_ffi_destroy(ffi));
    return true;
}

// -- password-protected keys --------------------------------------------

bool
test_password_protected_keys()
{
    rnp_ffi_t        ffi = NULL;
    rnp_key_handle_t key = NULL;
    rnp_key_handle_t open_key = NULL;
    CHECK(rnp_ffi_create(&ffi, "GPG", "GPG"));
    CHECK(generate_key(ffi, UID, PASSWORD, &key));

    bool locked = false;
    CHECK(rnp_key_is_locked(key, &locked));
    CHECK_TRUE(locked, "password-protected key is not locked");

    CHECK_EQ(rnp_key_unlock(key, WRONG_PASSWORD), RNP_ERROR_BAD_PASSWORD);
    CHECK(rnp_key_is_locked(key, &locked));
    CHECK_TRUE(locked, "wrong password unlocked the key");
    CHECK(rnp_key_unlock(key, PASSWORD));
    CHECK(rnp_key_is_locked(key, &locked));
    CHECK_TRUE(!locked, "correct password did not unlock the key");
    CHECK(rnp_key_lock(key));
    CHECK(rnp_key_is_locked(key, &locked));
    CHECK_TRUE(locked, "locked key is not reported as locked");

    const std::string    msg = "password-protected key signing message";
    std::vector<uint8_t> data(msg.begin(), msg.end());
    std::vector<uint8_t> sig;
    VerifyOutcome        outcome;

    PasswordContext wrong = {WRONG_PASSWORD};
    CHECK(rnp_ffi_set_pass_provider(ffi, context_password_provider, &wrong));
    CHECK_EQ(sign_data(ffi, key, msg, true, false, true, sig), RNP_ERROR_BAD_PASSWORD);

    PasswordContext right = {PASSWORD};
    CHECK(rnp_ffi_set_pass_provider(ffi, context_password_provider, &right));
    CHECK(sign_data(ffi, key, msg, true, false, true, sig));
    CHECK_EQ(verify_message(ffi, data, &sig, outcome), RNP_SUCCESS);
    CHECK_TRUE(outcome.statuses.size() == 1 && outcome.statuses[0] == RNP_SUCCESS,
               "signature with password-protected key did not verify");

    // a provider that refuses to supply a password also fails cleanly
    CHECK(rnp_ffi_set_pass_provider(ffi, rejecting_password_provider, NULL));
    CHECK_EQ(sign_data(ffi, key, msg, true, false, true, sig), RNP_ERROR_BAD_PASSWORD);

    // an unprotected key does not consult the password provider
    CHECK(generate_key(ffi, UID2, NULL, &open_key));
    CHECK(rnp_key_is_locked(open_key, &locked));
    CHECK_TRUE(!locked, "unprotected key is reported as locked");
    CHECK(sign_data(ffi, open_key, msg, true, false, true, sig));
    CHECK_EQ(verify_message(ffi, data, &sig, outcome), RNP_SUCCESS);
    CHECK_TRUE(outcome.statuses.size() == 1 && outcome.statuses[0] == RNP_SUCCESS,
               "signature with unprotected key did not verify");

    // symmetric encryption with a password
    {
        std::vector<uint8_t> ct;
        std::vector<uint8_t> plain;
        CHECK(encrypt_data(ffi, std::vector<rnp_key_handle_t>(), SYMMETRIC_PASSWORD, msg, ct));
        PasswordContext sym = {SYMMETRIC_PASSWORD};
        CHECK(rnp_ffi_set_pass_provider(ffi, context_password_provider, &sym));
        CHECK_EQ(decrypt_data(ffi, ct, plain), RNP_SUCCESS);
        CHECK_TRUE(payload_matches(plain, msg),
                   "symmetric decryption payload differs from the input");

        PasswordContext sym_wrong = {WRONG_PASSWORD};
        CHECK(rnp_ffi_set_pass_provider(ffi, context_password_provider, &sym_wrong));
        CHECK_EQ(decrypt_data(ffi, ct, plain), RNP_ERROR_BAD_PASSWORD);
        CHECK(rnp_ffi_set_pass_provider(ffi, rejecting_password_provider, NULL));
        CHECK_EQ(decrypt_data(ffi, ct, plain), RNP_ERROR_BAD_PASSWORD);
    }

    CHECK(rnp_key_handle_destroy(open_key));
    CHECK(rnp_key_handle_destroy(key));
    CHECK(rnp_ffi_destroy(ffi));
    return true;
}

// -- multiple recipients ------------------------------------------------

bool
test_multiple_recipients()
{
    rnp_ffi_t        ffi = NULL;
    rnp_key_handle_t key1 = NULL;
    rnp_key_handle_t key2 = NULL;
    rnp_key_handle_t key3 = NULL;
    CHECK(rnp_ffi_create(&ffi, "GPG", "GPG"));
    CHECK(rnp_ffi_set_pass_provider(ffi, password_provider, NULL));
    CHECK(generate_key(ffi, UID, PASSWORD, &key1));
    CHECK(generate_key(ffi, UID2, NULL, &key2));
    CHECK(generate_key(ffi, UID3, NULL, &key3));

    const std::string             msg = "installed librnp API multiple recipient message";
    std::vector<uint8_t>          data(msg.begin(), msg.end());
    std::vector<uint8_t>          ct1;
    std::vector<uint8_t>          ct2;
    std::vector<rnp_key_handle_t> recipients;
    recipients.push_back(key1);
    recipients.push_back(key2);
    CHECK(encrypt_data(ffi, recipients, NULL, msg, ct1));
    recipients.pop_back();
    CHECK(encrypt_data(ffi, recipients, NULL, msg, ct2));
    CHECK_TRUE(ct1 != ct2, "encrypting to an additional recipient produced identical data");

    // every recipient key decrypts the message on its own
    for (size_t i = 0; i < 2; ++i) {
        const char *         uid = i == 0 ? UID : UID2;
        rnp_ffi_t            only = NULL;
        rnp_key_handle_t     original = i == 0 ? key1 : key2;
        rnp_key_handle_t     imported = NULL;
        std::vector<uint8_t> exported;
        std::vector<uint8_t> plain;
        CHECK(rnp_ffi_create(&only, "GPG", "GPG"));
        CHECK(rnp_ffi_set_pass_provider(only, password_provider, NULL));
        CHECK(
          export_key_data(original, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS, exported));
        CHECK_EQ(import_key_data(only, exported, RNP_LOAD_SAVE_SECRET_KEYS), RNP_SUCCESS);
        CHECK(locate_key(only, uid, &imported));
        CHECK_TRUE(imported != NULL, "recipient key was not imported");
        CHECK_EQ(decrypt_data(only, ct1, plain), RNP_SUCCESS);
        CHECK_TRUE(payload_matches(plain, msg),
                   "decrypted payload differs from the input for a recipient");
        CHECK(rnp_key_handle_destroy(imported));
        CHECK(rnp_ffi_destroy(only));
    }

    // a key that is not a recipient cannot decrypt
    {
        rnp_ffi_t            other = NULL;
        rnp_key_handle_t     imported = NULL;
        std::vector<uint8_t> exported;
        std::vector<uint8_t> plain;
        CHECK(rnp_ffi_create(&other, "GPG", "GPG"));
        CHECK(export_key_data(key3, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS, exported));
        CHECK_EQ(import_key_data(other, exported, RNP_LOAD_SAVE_SECRET_KEYS), RNP_SUCCESS);
        CHECK(locate_key(other, UID3, &imported));
        CHECK_TRUE(imported != NULL, "unrelated key was not imported");
        CHECK_TRUE(decrypt_data(other, ct1, plain) != RNP_SUCCESS,
                   "a non-recipient key decrypted the message");
        CHECK(rnp_key_handle_destroy(imported));
        CHECK(rnp_ffi_destroy(other));
    }

    // encryption to a public-only recipient
    {
        rnp_ffi_t                     pub_ffi = NULL;
        rnp_ffi_t                     sec_ffi = NULL;
        rnp_key_handle_t              pub_key = NULL;
        rnp_key_handle_t              sec_key = NULL;
        std::vector<uint8_t>          pub_export;
        std::vector<uint8_t>          sec_export;
        std::vector<uint8_t>          ct;
        std::vector<uint8_t>          plain;
        std::vector<rnp_key_handle_t> single;
        CHECK(rnp_ffi_create(&pub_ffi, "GPG", "GPG"));
        CHECK(rnp_ffi_create(&sec_ffi, "GPG", "GPG"));
        CHECK(
          export_key_data(key2, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS, pub_export));
        CHECK(
          export_key_data(key2, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS, sec_export));
        CHECK_EQ(import_key_data(pub_ffi, pub_export, RNP_LOAD_SAVE_PUBLIC_KEYS), RNP_SUCCESS);
        CHECK_EQ(import_key_data(sec_ffi, sec_export, RNP_LOAD_SAVE_SECRET_KEYS), RNP_SUCCESS);
        CHECK(locate_key(pub_ffi, UID2, &pub_key));
        CHECK(locate_key(sec_ffi, UID2, &sec_key));
        CHECK_TRUE(pub_key != NULL && sec_key != NULL, "recipient key setup failed");
        single.push_back(pub_key);
        CHECK(encrypt_data(pub_ffi, single, NULL, msg, ct));
        CHECK_EQ(decrypt_data(sec_ffi, ct, plain), RNP_SUCCESS);
        CHECK_TRUE(payload_matches(plain, msg),
                   "public-only recipient decryption payload differs from the input");
        CHECK(rnp_key_handle_destroy(pub_key));
        CHECK(rnp_key_handle_destroy(sec_key));
        CHECK(rnp_ffi_destroy(pub_ffi));
        CHECK(rnp_ffi_destroy(sec_ffi));
    }

    // encryption error paths
    {
        std::vector<uint8_t> ct;
        CHECK_EQ(encrypt_data(ffi, std::vector<rnp_key_handle_t>(), NULL, msg, ct),
                 RNP_ERROR_BAD_PARAMETERS);
        rnp_op_encrypt_t op = NULL;
        CHECK_EQ(rnp_op_encrypt_add_recipient(NULL, key1), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_op_encrypt_add_recipient(op, NULL), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_op_encrypt_add_password(op, NULL, NULL, 0, NULL), RNP_ERROR_NULL_POINTER);
    }

    CHECK(rnp_key_handle_destroy(key3));
    CHECK(rnp_key_handle_destroy(key2));
    CHECK(rnp_key_handle_destroy(key1));
    CHECK(rnp_ffi_destroy(ffi));
    return true;
}

// -- invalid inputs and error return codes ------------------------------

bool
test_invalid_inputs()
{
    rnp_ffi_t ffi = (rnp_ffi_t) 0x1;
    CHECK_EQ(rnp_ffi_create(NULL, "GPG", "GPG"), RNP_ERROR_NULL_POINTER);
    CHECK_EQ(rnp_ffi_create(&ffi, NULL, "GPG"), RNP_ERROR_NULL_POINTER);
    CHECK_EQ(rnp_ffi_create(&ffi, "GPG", NULL), RNP_ERROR_NULL_POINTER);
    CHECK_TRUE(ffi == (rnp_ffi_t) 0x1, "failed rnp_ffi_create modified the output");
    CHECK(rnp_ffi_create(&ffi, "GPG", "GPG"));
    CHECK_EQ(rnp_ffi_set_pass_provider(NULL, password_provider, NULL), RNP_ERROR_NULL_POINTER);

    const std::string    garbage_str = "this is not OpenPGP data";
    std::vector<uint8_t> garbage(garbage_str.begin(), garbage_str.end());
    uint8_t              byte = 0;
    rnp_input_t          input = NULL;
    rnp_output_t         output = NULL;

    CHECK_EQ(rnp_input_from_memory(NULL, &byte, 1, false), RNP_ERROR_NULL_POINTER);
    CHECK_EQ(rnp_input_from_memory(&input, NULL, 1, false), RNP_ERROR_NULL_POINTER);
    CHECK_EQ(rnp_input_from_memory(&input, &byte, 0, false), RNP_SUCCESS);
    CHECK_EQ(rnp_input_destroy(input), RNP_SUCCESS);
    input = NULL;
    CHECK_EQ(rnp_output_to_memory(NULL, 0), RNP_ERROR_NULL_POINTER);

    // decrypting or verifying garbage fails
    {
        std::vector<uint8_t> plain;
        CHECK_TRUE(decrypt_data(ffi, garbage, plain) != RNP_SUCCESS,
                   "decrypting garbage succeeded");
        VerifyOutcome outcome;
        CHECK_TRUE(verify_message(ffi, garbage, outcome) != RNP_SUCCESS,
                   "verifying garbage succeeded");
    }

    // verify API null-pointer paths
    {
        rnp_op_verify_t verify = NULL;
        rnp_input_t     in = NULL;
        rnp_output_t    out = NULL;
        CHECK_EQ(rnp_input_from_memory(&in, garbage.data(), garbage.size(), false),
                 RNP_SUCCESS);
        CHECK_EQ(rnp_output_to_memory(&out, 0), RNP_SUCCESS);
        CHECK_EQ(rnp_op_verify_create(NULL, ffi, in, out), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_op_verify_create(&verify, NULL, in, out), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_op_verify_create(&verify, ffi, NULL, out), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_op_verify_create(&verify, ffi, in, NULL), RNP_ERROR_NULL_POINTER);
        size_t count = 0;
        CHECK_EQ(rnp_op_verify_get_signature_count(NULL, &count), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_op_verify_get_signature_count(verify, NULL), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_input_destroy(in), RNP_SUCCESS);
        CHECK_EQ(rnp_output_destroy(out), RNP_SUCCESS);
    }

    // decrypt API null-pointer paths
    {
        CHECK_EQ(rnp_input_from_memory(&input, garbage.data(), garbage.size(), false),
                 RNP_SUCCESS);
        CHECK_EQ(rnp_output_to_memory(&output, 0), RNP_SUCCESS);
        CHECK_EQ(rnp_decrypt(NULL, input, output), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_decrypt(ffi, NULL, output), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_decrypt(ffi, input, NULL), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_input_destroy(input), RNP_SUCCESS);
        CHECK_EQ(rnp_output_destroy(output), RNP_SUCCESS);
        input = NULL;
        output = NULL;
    }

    // key lookup and key handle error paths
    {
        rnp_key_handle_t key = NULL;
        CHECK_EQ(rnp_locate_key(NULL, "userid", UID, &key), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_locate_key(ffi, NULL, UID, &key), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_locate_key(ffi, "userid", NULL, &key), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_locate_key(ffi, "userid", UID, NULL), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_key_unlock(NULL, PASSWORD), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_key_is_locked(NULL, NULL), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_key_get_fprint(NULL, NULL), RNP_ERROR_NULL_POINTER);
        CHECK_EQ(rnp_input_from_memory(&input, garbage.data(), garbage.size(), false),
                 RNP_SUCCESS);
        CHECK_EQ(rnp_import_keys(ffi, input, 0, NULL), RNP_ERROR_BAD_PARAMETERS);
        CHECK_EQ(rnp_input_destroy(input), RNP_SUCCESS);
        input = NULL;
    }

    CHECK(rnp_ffi_destroy(ffi));
    return true;
}

struct TestCase {
    const char *name;
    bool (*func)();
};

const TestCase TEST_CASES[] = {
  {"version_and_capabilities", test_version_and_capabilities},
  {"key_import_export", test_key_import_export},
  {"signatures", test_signatures},
  {"password_protected_keys", test_password_protected_keys},
  {"multiple_recipients", test_multiple_recipients},
  {"invalid_inputs", test_invalid_inputs},
};

} // namespace

int
main(int argc, char **argv)
{
    bool found = false;
    bool ok = true;
    if (argc > 1) {
        for (size_t i = 0; i < sizeof(TEST_CASES) / sizeof(TEST_CASES[0]); ++i) {
            if (std::strcmp(argv[1], TEST_CASES[i].name) != 0) {
                continue;
            }
            found = true;
            ok = TEST_CASES[i].func();
            if (!ok) {
                std::fprintf(stderr, "%s failed\n", TEST_CASES[i].name);
            }
        }
        if (!found) {
            std::fprintf(stderr, "unknown test: %s\n", argv[1]);
            return 2;
        }
    } else {
        for (size_t i = 0; i < sizeof(TEST_CASES) / sizeof(TEST_CASES[0]); ++i) {
            bool case_ok = TEST_CASES[i].func();
            if (!case_ok) {
                std::fprintf(stderr, "%s failed\n", TEST_CASES[i].name);
            }
            ok = ok && case_ok;
        }
    }
    if (ok) {
        std::printf("installed librnp API tests passed\n");
    }
    return ok ? 0 : 1;
}
