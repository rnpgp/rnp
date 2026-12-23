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

#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>
#include <rnp/rnp.h>
#include "rnp_tests.h"
#include "support.h"
#include "librepgp/stream-ctx.h"
#include "librepgp/stream-packet.h"
#include "ffi-priv-types.h"
#include "key.hpp"
#include "key_material.hpp"
#include "enc_material.hpp"
#include "crypto/mem.h"

struct external_decryptor_env {
    std::unique_ptr<pgp::KeyMaterial> seckey;
    rnp::SecurityContext *            secctx{};
    std::vector<uint8_t>              expected_fp;
    uint8_t                           expected_alg{};
    uint8_t                           expected_version{};
    size_t                            calls{};
    rnp_result_t                      override_result{};
    bool                              empty_plaintext{};
};

static rnp_result_t
software_external_decryptor(void *         app_ctx,
                            const uint8_t *fingerprint,
                            size_t         fingerprint_len,
                            uint8_t        key_alg,
                            uint8_t        pkesk_version,
                            const uint8_t *ciphertext,
                            size_t         ciphertext_len,
                            uint8_t **     plaintext_out,
                            size_t *       plaintext_len_out)
{
    auto *env = static_cast<external_decryptor_env *>(app_ctx);
    env->calls++;
    if (env->override_result) {
        return env->override_result;
    }
    if (!env->seckey || !env->secctx) {
        return RNP_ERROR_BAD_STATE;
    }
    if (std::vector<uint8_t>(fingerprint, fingerprint + fingerprint_len) != env->expected_fp) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if ((pgp_pubkey_alg_t) key_alg != env->seckey->alg()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (pkesk_version != env->expected_version) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (env->empty_plaintext) {
        return RNP_SUCCESS;
    }
    auto material = pgp::EncMaterial::create((pgp_pubkey_alg_t) key_alg);
    if (!material) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
#if defined(ENABLE_CRYPTO_REFRESH) || defined(ENABLE_PQC)
    material->version = (pgp_pkesk_version_t) pkesk_version;
#endif
    pgp_packet_body_t body(ciphertext, ciphertext_len);
    if (!material->parse(body)) {
        return RNP_ERROR_BAD_FORMAT;
    }
    if (key_alg == PGP_PKA_ECDH) {
        auto ecdh = dynamic_cast<pgp::ECDHEncMaterial *>(material.get());
        if (!ecdh) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        ecdh->enc.fp.assign(fingerprint, fingerprint + fingerprint_len);
    }
    rnp::secure_bytes out;
    auto              ret = env->seckey->decrypt(*env->secctx, out, *material);
    if (ret) {
        return ret;
    }
    if (out.empty()) {
        return RNP_ERROR_DECRYPT_FAILED;
    }
    auto buf = (uint8_t *) malloc(out.size());
    if (!buf) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    memcpy(buf, out.data(), out.size());
    *plaintext_out = buf;
    *plaintext_len_out = out.size();
    return RNP_SUCCESS;
}

enum class decryptor_key_kind { rsa, ecdh_p256, mlkem768_x25519, mlkem1024_x448 };

static void
setup_external_decryptor_key(rnp_ffi_t *             ffi,
                             rnp_key_handle_t *      key,
                             external_decryptor_env &env,
                             const char *            uid,
                             decryptor_key_kind      kind,
                             rnp::SecurityContext &  secctx)
{
    rnp_ffi_t         src = NULL;
    rnp_op_generate_t op = NULL;
    rnp_key_handle_t  srckey = NULL;
    rnp_key_handle_t  srcdec = NULL;
    assert_rnp_success(rnp_ffi_create(&src, "GPG", "GPG"));
    if (kind == decryptor_key_kind::rsa) {
        /* RSA primary key usable for encryption */
        assert_rnp_success(rnp_op_generate_create(&op, src, "RSA"));
        assert_rnp_success(rnp_op_generate_set_userid(op, uid));
        assert_rnp_success(rnp_op_generate_clear_usage(op));
        assert_rnp_success(rnp_op_generate_add_usage(op, "sign"));
        assert_rnp_success(rnp_op_generate_add_usage(op, "certify"));
        assert_rnp_success(rnp_op_generate_add_usage(op, "encrypt"));
        assert_rnp_success(rnp_op_generate_execute(op));
        assert_rnp_success(rnp_op_generate_get_key(op, &srckey));
        rnp_op_generate_destroy(op);
        srcdec = srckey;
    } else {
        /* ECDSA primary key with an ECDH or ML-KEM encryption subkey */
        assert_rnp_success(rnp_op_generate_create(&op, src, "ECDSA"));
#if defined(ENABLE_CRYPTO_REFRESH)
        if (kind == decryptor_key_kind::mlkem1024_x448) {
            /* ML-KEM-1024+X448 may only be used in v6 keys */
            assert_rnp_success(rnp_op_generate_set_v6_key(op));
        }
#endif
        assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
        assert_rnp_success(rnp_op_generate_set_userid(op, uid));
        assert_rnp_success(rnp_op_generate_execute(op));
        assert_rnp_success(rnp_op_generate_get_key(op, &srckey));
        rnp_op_generate_destroy(op);
        op = NULL;
        const char *subalg = "ECDH";
        if (kind == decryptor_key_kind::mlkem768_x25519) {
            subalg = "ML-KEM-768+X25519";
        } else if (kind == decryptor_key_kind::mlkem1024_x448) {
            subalg = "ML-KEM-1024+X448";
        }
        assert_rnp_success(rnp_op_generate_subkey_create(&op, src, srckey, subalg));
        if (kind == decryptor_key_kind::ecdh_p256) {
            assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
            assert_rnp_success(rnp_op_generate_add_usage(op, "encrypt"));
        }
        assert_rnp_success(rnp_op_generate_execute(op));
        rnp_op_generate_destroy(op);
        op = NULL;
        assert_rnp_success(rnp_key_get_subkey_at(srckey, 0, &srcdec));
    }

    rnp::Key *seckey = srcdec->sec;
    assert_non_null(seckey);
    assert_true(seckey->material()->secret());
    env.seckey = seckey->material()->clone();
    env.secctx = &secctx;
    const auto &fp = seckey->fp();
    env.expected_fp.assign(fp.data(), fp.data() + fp.size());
    env.expected_alg = (uint8_t) seckey->alg();
    env.expected_version = (uint8_t) PGP_PKSK_V3;
    env.calls = 0;
    env.override_result = RNP_SUCCESS;
    env.empty_plaintext = false;

    char *fph = NULL;
    assert_rnp_success(rnp_key_get_fprint(srcdec, &fph));
    /* export the whole key with its subkeys; the decrypting key may be the subkey */
    auto pubdata = export_key(srckey, false, false);
    assert_false(pubdata.empty());
    if (srcdec != srckey) {
        assert_rnp_success(rnp_key_handle_destroy(srcdec));
    }
    assert_rnp_success(rnp_key_handle_destroy(srckey));
    assert_rnp_success(rnp_ffi_destroy(src));

    /* the decrypting ffi only has the public key: every private-key operation must go
     * through the callback */
    assert_rnp_success(rnp_ffi_create(ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(*ffi, pubdata.data(), pubdata.size()));
    assert_rnp_success(rnp_locate_key(*ffi, "fingerprint", fph, key));
    rnp_buffer_destroy(fph);
    assert_non_null(*key);
    assert_rnp_success(rnp_key_set_external(*key, true));
    bool external = false;
    assert_rnp_success(rnp_key_is_external(*key, &external));
    assert_true(external);
    assert_rnp_success(
      rnp_ffi_set_external_decryptor(*ffi, software_external_decryptor, &env));
}

static void
encrypt_to_key(rnp_ffi_t             ffi,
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

static rnp_result_t
decrypt_with_ffi(rnp_ffi_t ffi, const std::vector<uint8_t> &enc, std::vector<uint8_t> &out)
{
    rnp_input_t input = NULL;
    if (rnp_input_from_memory(&input, enc.data(), enc.size(), false)) {
        return RNP_ERROR_GENERIC;
    }
    rnp_output_t output = NULL;
    if (rnp_output_to_memory(&output, 0)) {
        rnp_input_destroy(input);
        return RNP_ERROR_GENERIC;
    }
    auto ret = rnp_decrypt(ffi, input, output);
    rnp_input_destroy(input);
    if (ret == RNP_SUCCESS) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        if (rnp_output_memory_get_buf(output, &buf, &len, false)) {
            ret = RNP_ERROR_GENERIC;
        } else {
            out.assign(buf, buf + len);
        }
    }
    rnp_output_destroy(output);
    return ret;
}

static void
run_external_decryptor_test(const char *          uid,
                            decryptor_key_kind    kind,
                            rnp::SecurityContext &secctx)
{
    external_decryptor_env env;
    rnp_ffi_t              ffi = NULL;
    rnp_key_handle_t       key = NULL;
    setup_external_decryptor_key(&ffi, &key, env, uid, kind, secctx);

    const std::string    plaintext = "external decryptor test message";
    std::vector<uint8_t> enc;
    encrypt_to_key(ffi, key, plaintext, enc);
    assert_false(enc.empty());

    std::vector<uint8_t> dec;
    assert_rnp_success(decrypt_with_ffi(ffi, enc, dec));
    assert_int_equal(env.calls, 1);
    assert_true(std::string(dec.begin(), dec.end()) == plaintext);

    /* a wrong fingerprint, algorithm or PKESK version fails the callback */
    const uint8_t orig_version = env.expected_version;
    env.expected_fp[0] ^= 0xff;
    assert_int_equal(decrypt_with_ffi(ffi, enc, dec), RNP_ERROR_DECRYPT_FAILED);
    env.expected_fp[0] ^= 0xff;
    env.expected_version = 99;
    assert_int_equal(decrypt_with_ffi(ffi, enc, dec), RNP_ERROR_DECRYPT_FAILED);
    env.expected_version = orig_version;

    /* a callback error fails the decryption */
    env.override_result = RNP_ERROR_BAD_STATE;
    assert_int_equal(decrypt_with_ffi(ffi, enc, dec), RNP_ERROR_DECRYPT_FAILED);
    env.override_result = RNP_SUCCESS;

    /* an empty session key is rejected */
    env.empty_plaintext = true;
    assert_int_equal(decrypt_with_ffi(ffi, enc, dec), RNP_ERROR_DECRYPT_FAILED);
    env.empty_plaintext = false;

    /* an external key without a registered callback fails the decryption */
    assert_rnp_success(rnp_ffi_set_external_decryptor(ffi, NULL, NULL));
    assert_int_equal(decrypt_with_ffi(ffi, enc, dec), RNP_ERROR_DECRYPT_FAILED);
    assert_rnp_success(rnp_ffi_set_external_decryptor(ffi, software_external_decryptor, &env));
    assert_rnp_success(decrypt_with_ffi(ffi, enc, dec));

    /* without the external marker the public key cannot decrypt */
    assert_rnp_success(rnp_key_set_external(key, false));
    assert_int_equal(decrypt_with_ffi(ffi, enc, dec), RNP_ERROR_NO_SUITABLE_KEY);

    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_external_decryptor_api)
{
    assert_int_equal(rnp_ffi_set_external_decryptor(NULL, software_external_decryptor, NULL),
                     RNP_ERROR_NULL_POINTER);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    /* register and unregister the callback */
    assert_rnp_success(rnp_ffi_set_external_decryptor(ffi, software_external_decryptor, NULL));
    assert_rnp_success(rnp_ffi_set_external_decryptor(ffi, NULL, NULL));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_external_decryptor_rsa)
{
    run_external_decryptor_test(
      "external-decrypt-rsa <rsa@rnp>", decryptor_key_kind::rsa, global_ctx);
}

TEST_F(rnp_tests, test_ffi_external_decryptor_ecdh_p256)
{
    run_external_decryptor_test(
      "external-decrypt-ecdh <ecdh@rnp>", decryptor_key_kind::ecdh_p256, global_ctx);
}

#if defined(ENABLE_PQC)
TEST_F(rnp_tests, test_ffi_external_decryptor_mlkem768_x25519)
{
    run_external_decryptor_test(
      "external-decrypt-mlkem <mlkem@rnp>", decryptor_key_kind::mlkem768_x25519, global_ctx);
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_external_decryptor_mlkem1024_x448)
{
    run_external_decryptor_test("external-decrypt-mlkem-x448 <mlkem@rnp>",
                                decryptor_key_kind::mlkem1024_x448,
                                global_ctx);
}
#endif
