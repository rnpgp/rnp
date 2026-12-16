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
#include "ffi-priv-types.h"
#include "key.hpp"
#include "key_material.hpp"
#include "sig_material.hpp"
#include "crypto/hash.hpp"
#include "crypto/mem.h"

struct external_signer_env {
    std::unique_ptr<pgp::KeyMaterial> seckey;
    rnp::SecurityContext *            secctx{};
    std::vector<uint8_t>              expected_fp;
    uint8_t                           expected_hash_alg{};
    size_t                            calls{};
    rnp_result_t                      override_result{};
    bool                              bad_len{};
    bool                              empty_sig{};
};

static std::vector<uint8_t>
encode_raw_signature(pgp_pubkey_alg_t        alg,
                     const pgp::KeyMaterial &key,
                     const pgp::SigMaterial &sig)
{
    std::vector<uint8_t> out;
    switch (alg) {
    case PGP_PKA_RSA:
    case PGP_PKA_RSA_SIGN_ONLY: {
        auto rsa = dynamic_cast<const pgp::RSASigMaterial *>(&sig);
        if (!rsa) {
            return out;
        }
        const auto &s = rsa->sig.s;
        out.assign(s.data(), s.data() + s.size());
        return out;
    }
    case PGP_PKA_ECDSA: {
        auto ec = dynamic_cast<const pgp::ECSigMaterial *>(&sig);
        auto curve = pgp::ec::Curve::get(key.curve());
        if (!ec || !curve) {
            return out;
        }
        size_t half = curve->bytes();
        if ((ec->sig.r.size() > half) || (ec->sig.s.size() > half)) {
            return out;
        }
        out.assign(2 * half, 0);
        ec->sig.r.copy(out.data() + half - ec->sig.r.size());
        ec->sig.s.copy(out.data() + 2 * half - ec->sig.s.size());
        return out;
    }
    case PGP_PKA_EDDSA: {
        auto ec = dynamic_cast<const pgp::ECSigMaterial *>(&sig);
        if (!ec || (ec->sig.r.size() > 32) || (ec->sig.s.size() > 32)) {
            return out;
        }
        out.assign(64, 0);
        ec->sig.r.copy(out.data() + 32 - ec->sig.r.size());
        ec->sig.s.copy(out.data() + 64 - ec->sig.s.size());
        return out;
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_ED25519: {
        auto ed = dynamic_cast<const pgp::Ed25519SigMaterial *>(&sig);
        if (ed) {
            return ed->sig.sig;
        }
        return out;
    }
    case PGP_PKA_ED448: {
        auto ed = dynamic_cast<const pgp::Ed448SigMaterial *>(&sig);
        if (ed) {
            return ed->sig.sig;
        }
        return out;
    }
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_DILITHIUM3_ED25519:
    case PGP_PKA_DILITHIUM5_ED448:
    case PGP_PKA_DILITHIUM3_P384:
    case PGP_PKA_DILITHIUM5_P521:
    case PGP_PKA_DILITHIUM3_BP384:
    case PGP_PKA_DILITHIUM5_BP512: {
        auto d = dynamic_cast<const pgp::DilithiumSigMaterial *>(&sig);
        if (d) {
            return d->sig.sig;
        }
        return out;
    }
    case PGP_PKA_SPHINCSPLUS_SHAKE_128f:
    case PGP_PKA_SPHINCSPLUS_SHAKE_128s:
    case PGP_PKA_SPHINCSPLUS_SHAKE_256s: {
        auto s = dynamic_cast<const pgp::SlhdsaSigMaterial *>(&sig);
        if (s) {
            return s->sig.sig;
        }
        return out;
    }
#endif
    default:
        return out;
    }
}

static rnp_result_t
software_external_signer(void *         app_ctx,
                         const uint8_t *fingerprint,
                         size_t         fingerprint_len,
                         uint8_t        key_alg,
                         uint8_t        hash_alg,
                         const uint8_t *hash,
                         size_t         hash_len,
                         uint8_t **     sig_out,
                         size_t *       sig_len_out)
{
    auto *env = static_cast<external_signer_env *>(app_ctx);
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
    if (hash_alg != env->expected_hash_alg) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (hash_len != rnp::Hash::size((pgp_hash_alg_t) hash_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (env->empty_sig) {
        return RNP_SUCCESS;
    }

    auto material =
      pgp::SigMaterial::create((pgp_pubkey_alg_t) key_alg, (pgp_hash_alg_t) hash_alg);
    if (!material) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::secure_bytes digest(hash, hash + hash_len);
    auto              ret = env->seckey->sign(*env->secctx, *material, digest);
    if (ret) {
        return ret;
    }
    auto raw = env->bad_len ?
                 std::vector<uint8_t>(1, 0x42) :
                 encode_raw_signature((pgp_pubkey_alg_t) key_alg, *env->seckey, *material);
    if (raw.empty()) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    auto buf = (uint8_t *) malloc(raw.size());
    if (!buf) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    memcpy(buf, raw.data(), raw.size());
    *sig_out = buf;
    *sig_len_out = raw.size();
    return RNP_SUCCESS;
}

static void
setup_external_signer_key(rnp_ffi_t *           ffi,
                          rnp_key_handle_t *    key,
                          external_signer_env & env,
                          const char *          alg,
                          const char *          curve,
                          bool                  v6,
                          const char *          uid,
                          pgp_hash_alg_t        halg,
                          rnp::SecurityContext &secctx)
{
    rnp_ffi_t         src = NULL;
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_ffi_create(&src, "GPG", "GPG"));
    assert_rnp_success(rnp_op_generate_create(&op, src, alg));
    if (curve) {
        assert_rnp_success(rnp_op_generate_set_curve(op, curve));
    }
    if (v6) {
#if defined(ENABLE_CRYPTO_REFRESH)
        assert_rnp_success(rnp_op_generate_set_v6_key(op));
#else
        FAIL() << "v6 keys require ENABLE_CRYPTO_REFRESH";
#endif
    }
    assert_rnp_success(rnp_op_generate_set_userid(op, uid));
    assert_rnp_success(rnp_op_generate_execute(op));
    rnp_key_handle_t srckey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(op, &srckey));
    rnp_op_generate_destroy(op);
    assert_non_null(srckey);

    rnp::Key *seckey = srckey->sec;
    assert_non_null(seckey);
    assert_true(seckey->material()->secret());
    env.seckey = seckey->material()->clone();
    env.secctx = &secctx;
    const auto &fp = seckey->fp();
    env.expected_fp.assign(fp.data(), fp.data() + fp.size());
    env.expected_hash_alg = (uint8_t) halg;
    env.calls = 0;
    env.override_result = RNP_SUCCESS;
    env.bad_len = false;
    env.empty_sig = false;

    char *fph = NULL;
    assert_rnp_success(rnp_key_get_fprint(srckey, &fph));
    auto pubdata = export_key(srckey, false, false);
    assert_false(pubdata.empty());
    assert_rnp_success(rnp_key_handle_destroy(srckey));
    assert_rnp_success(rnp_ffi_destroy(src));

    /* the signing ffi only has the public key: all private-key operations must go
     * through the callback */
    assert_rnp_success(rnp_ffi_create(ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(*ffi, pubdata.data(), pubdata.size()));
    assert_rnp_success(rnp_locate_key(*ffi, "fingerprint", fph, key));
    rnp_buffer_destroy(fph);
    assert_non_null(*key);
    if (v6) {
#if defined(ENABLE_CRYPTO_REFRESH)
        uint32_t version = 0;
        assert_rnp_success(rnp_key_get_version(*key, &version));
        assert_int_equal(version, PGP_V6);
#endif
    }
    assert_rnp_success(rnp_key_set_external(*key, true));
    bool external = false;
    assert_rnp_success(rnp_key_is_external(*key, &external));
    assert_true(external);
    assert_rnp_success(rnp_ffi_set_external_signer(*ffi, software_external_signer, &env));
}

enum class sign_mode { embedded, detached, cleartext };

static void
check_verified_signature(rnp_op_verify_t    verify,
                         sign_mode          mode,
                         const std::string &msg,
                         const char *       hash_name)
{
    size_t                    sigcount = 0;
    rnp_op_verify_signature_t sig = NULL;
    assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
    assert_int_equal(sigcount, 1);
    assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &sig));
    assert_rnp_success(rnp_op_verify_signature_get_status(sig));
    char *hname = NULL;
    assert_rnp_success(rnp_op_verify_signature_get_hash(sig, &hname));
    assert_string_equal(hname, hash_name);
    rnp_buffer_destroy(hname);
}

static void
sign_and_verify(rnp_ffi_t            ffi,
                rnp_key_handle_t     key,
                const char *         hash_name,
                sign_mode            mode,
                const std::string &  msg,
                external_signer_env &env,
                bool                 verify_output = true)
{
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t op = NULL;

    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    if (mode == sign_mode::embedded) {
        assert_rnp_success(rnp_op_sign_create(&op, ffi, input, output));
    } else if (mode == sign_mode::detached) {
        assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
    } else {
        assert_rnp_success(rnp_op_sign_cleartext_create(&op, ffi, input, output));
    }
    assert_rnp_success(rnp_op_sign_set_hash(op, hash_name));
    assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
    size_t calls = env.calls;
    assert_rnp_success(rnp_op_sign_execute(op));
    assert_int_equal(env.calls, calls + 1);
    assert_rnp_success(rnp_op_sign_destroy(op));
    assert_rnp_success(rnp_input_destroy(input));

    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    std::vector<uint8_t> signed_data(buf, buf + len);
    assert_rnp_success(rnp_output_destroy(output));
    assert_false(signed_data.empty());
    if (!verify_output) {
        return;
    }

    rnp_op_verify_t verify = NULL;
    if (mode == sign_mode::detached) {
        rnp_input_t data_input = NULL;
        rnp_input_t sig_input = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&data_input, (const uint8_t *) msg.data(), msg.size(), false));
        assert_rnp_success(
          rnp_input_from_memory(&sig_input, signed_data.data(), signed_data.size(), false));
        assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, data_input, sig_input));
        assert_rnp_success(rnp_op_verify_execute(verify));
        check_verified_signature(verify, mode, msg, hash_name);
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(data_input));
        assert_rnp_success(rnp_input_destroy(sig_input));
        return;
    }

    rnp_input_t  vinput = NULL;
    rnp_output_t voutput = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&vinput, signed_data.data(), signed_data.size(), false));
    assert_rnp_success(rnp_output_to_memory(&voutput, 0));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, vinput, voutput));
    assert_rnp_success(rnp_op_verify_execute(verify));
    check_verified_signature(verify, mode, msg, hash_name);
    if (mode == sign_mode::embedded) {
        uint8_t *plain = NULL;
        size_t   plen = 0;
        assert_rnp_success(rnp_output_memory_get_buf(voutput, &plain, &plen, false));
        assert_int_equal(plen, msg.size());
        assert_memory_equal(plain, msg.data(), msg.size());
    }
    assert_rnp_success(rnp_op_verify_destroy(verify));
    assert_rnp_success(rnp_input_destroy(vinput));
    assert_rnp_success(rnp_output_destroy(voutput));
}

static void
test_external_signer_alg(const char *          alg,
                         const char *          curve,
                         bool                  v6,
                         const char *          uid,
                         pgp_hash_alg_t        halg,
                         const char *          hash_name,
                         rnp::SecurityContext &secctx,
                         bool                  verify_cleartext = true)
{
    rnp_ffi_t           ffi = NULL;
    rnp_key_handle_t    key = NULL;
    external_signer_env env;
    setup_external_signer_key(&ffi, &key, env, alg, curve, v6, uid, halg, secctx);
    const std::string msg = "external signer test message";

    sign_and_verify(ffi, key, hash_name, sign_mode::embedded, msg, env);
    sign_and_verify(ffi, key, hash_name, sign_mode::detached, msg, env);
    sign_and_verify(ffi, key, hash_name, sign_mode::cleartext, msg, env, verify_cleartext);

    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_external_signer_api)
{
    assert_int_equal(rnp_ffi_set_external_signer(NULL, software_external_signer, NULL),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_key_set_external(NULL, true), RNP_ERROR_NULL_POINTER);
    bool external = false;
    assert_int_equal(rnp_key_is_external(NULL, &external), RNP_ERROR_NULL_POINTER);

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_key_handle_t bogus = bogus_key_handle(ffi);
    assert_int_equal(rnp_key_set_external(bogus, true), RNP_ERROR_NO_SUITABLE_KEY);
    assert_int_equal(rnp_key_is_external(bogus, &external), RNP_ERROR_NO_SUITABLE_KEY);
    assert_rnp_success(rnp_key_handle_destroy(bogus));

    /* register and unregister the callback */
    assert_rnp_success(rnp_ffi_set_external_signer(ffi, software_external_signer, NULL));
    assert_rnp_success(rnp_ffi_set_external_signer(ffi, NULL, NULL));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_external_signer_rsa)
{
    test_external_signer_alg(
      "RSA", NULL, false, "external-rsa <rsa@rnp>", PGP_HASH_SHA256, "SHA256", global_ctx);
}

TEST_F(rnp_tests, test_ffi_external_signer_ecdsa_p256)
{
    test_external_signer_alg("ECDSA",
                             "NIST P-256",
                             false,
                             "external-p256 <p256@rnp>",
                             PGP_HASH_SHA256,
                             "SHA256",
                             global_ctx);
}

TEST_F(rnp_tests, test_ffi_external_signer_ecdsa_p384)
{
    test_external_signer_alg("ECDSA",
                             "NIST P-384",
                             false,
                             "external-p384 <p384@rnp>",
                             PGP_HASH_SHA384,
                             "SHA384",
                             global_ctx);
}

TEST_F(rnp_tests, test_ffi_external_signer_eddsa)
{
    test_external_signer_alg("EDDSA",
                             NULL,
                             false,
                             "external-eddsa <eddsa@rnp>",
                             PGP_HASH_SHA256,
                             "SHA256",
                             global_ctx);
}

#if defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_external_signer_ed25519)
{
    test_external_signer_alg("ED25519",
                             NULL,
                             false,
                             "external-ed25519 <ed25519@rnp>",
                             PGP_HASH_SHA256,
                             "SHA256",
                             global_ctx);
}

TEST_F(rnp_tests, test_ffi_external_signer_ed448)
{
    test_external_signer_alg("ED448",
                             NULL,
                             false,
                             "external-ed448 <ed448@rnp>",
                             PGP_HASH_SHA512,
                             "SHA512",
                             global_ctx);
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_external_signer_v6_composite)
{
    /* rnp can create v6 cleartext signatures, but its cleartext parser does not verify
     * v6 signatures yet, so the cleartext case checks signing only. */
    test_external_signer_alg("ML-DSA-65+ED25519",
                             NULL,
                             true,
                             "external-v6-pqc <pqc@rnp>",
                             PGP_HASH_SHA256,
                             "SHA256",
                             global_ctx,
                             false);
}
#endif

TEST_F(rnp_tests, test_ffi_external_signer_encrypt_sign)
{
    rnp_ffi_t           ffi = NULL;
    rnp_key_handle_t    key = NULL;
    external_signer_env env;
    setup_external_signer_key(&ffi,
                              &key,
                              env,
                              "ECDSA",
                              "NIST P-256",
                              false,
                              "external-encsign <encsign@rnp>",
                              PGP_HASH_SHA256,
                              global_ctx);

    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "recipient <recp@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(gen));
    rnp_key_handle_t recipient_primary = NULL;
    assert_rnp_success(rnp_op_generate_get_key(gen, &recipient_primary));
    rnp_op_generate_destroy(gen);
    gen = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&gen, ffi, recipient_primary, "ECDH"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_add_usage(gen, "encrypt"));
    assert_rnp_success(rnp_op_generate_execute(gen));
    rnp_key_handle_t recipient = NULL;
    assert_rnp_success(rnp_op_generate_get_key(gen, &recipient));
    rnp_op_generate_destroy(gen);
    assert_rnp_success(rnp_key_handle_destroy(recipient_primary));

    const std::string msg = "external signer encrypt-and-sign message";
    rnp_input_t       input = NULL;
    rnp_output_t      output = NULL;
    rnp_op_encrypt_t  op = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_encrypt_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_encrypt_add_recipient(op, recipient));
    assert_rnp_success(rnp_op_encrypt_set_hash(op, "SHA256"));
    assert_rnp_success(rnp_op_encrypt_add_signature(op, key, NULL));
    size_t calls = env.calls;
    assert_rnp_success(rnp_op_encrypt_execute(op));
    assert_int_equal(env.calls, calls + 1);
    assert_rnp_success(rnp_op_encrypt_destroy(op));
    assert_rnp_success(rnp_input_destroy(input));

    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, false));
    std::vector<uint8_t> encrypted(buf, buf + len);
    assert_rnp_success(rnp_output_destroy(output));

    rnp_input_t     vinput = NULL;
    rnp_output_t    voutput = NULL;
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&vinput, encrypted.data(), encrypted.size(), false));
    assert_rnp_success(rnp_output_to_memory(&voutput, 0));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, vinput, voutput));
    assert_rnp_success(rnp_op_verify_execute(verify));
    check_verified_signature(verify, sign_mode::embedded, msg, "SHA256");
    uint8_t *plain = NULL;
    size_t   plen = 0;
    assert_rnp_success(rnp_output_memory_get_buf(voutput, &plain, &plen, false));
    assert_int_equal(plen, msg.size());
    assert_memory_equal(plain, msg.data(), msg.size());
    assert_rnp_success(rnp_op_verify_destroy(verify));
    assert_rnp_success(rnp_input_destroy(vinput));
    assert_rnp_success(rnp_output_destroy(voutput));

    assert_rnp_success(rnp_key_handle_destroy(recipient));
    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_external_signer_errors)
{
    rnp_ffi_t           ffi = NULL;
    rnp_key_handle_t    key = NULL;
    external_signer_env env;
    setup_external_signer_key(&ffi,
                              &key,
                              env,
                              "ECDSA",
                              "NIST P-256",
                              false,
                              "external-errors <errors@rnp>",
                              PGP_HASH_SHA256,
                              global_ctx);

    const std::string msg = "external signer error test";

    auto sign_detached = [&](rnp_result_t *result) {
        rnp_input_t   input = NULL;
        rnp_output_t  output = NULL;
        rnp_op_sign_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
        assert_rnp_success(rnp_op_sign_add_signature(op, key, NULL));
        *result = rnp_op_sign_execute(op);
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    };

    rnp_result_t result = RNP_SUCCESS;

    /* callback error aborts the operation and is propagated */
    env.override_result = RNP_ERROR_BAD_STATE;
    sign_detached(&result);
    assert_int_equal(result, RNP_ERROR_BAD_STATE);
    env.override_result = RNP_SUCCESS;

    /* invalid signature material from the callback */
    env.bad_len = true;
    sign_detached(&result);
    assert_int_equal(result, RNP_ERROR_BAD_PARAMETERS);
    env.bad_len = false;

    /* success without a signature buffer */
    env.empty_sig = true;
    sign_detached(&result);
    assert_int_equal(result, RNP_ERROR_SIGNING_FAILED);
    env.empty_sig = false;

    /* no callback registered: signing must fail */
    assert_rnp_success(rnp_ffi_set_external_signer(ffi, NULL, NULL));
    sign_detached(&result);
    assert_int_equal(result, RNP_ERROR_SIGNING_FAILED);

    /* clearing the external marker makes the public-only key unusable for signing */
    assert_rnp_success(rnp_ffi_set_external_signer(ffi, software_external_signer, &env));
    assert_rnp_success(rnp_key_set_external(key, false));
    bool external = true;
    assert_rnp_success(rnp_key_is_external(key, &external));
    assert_false(external);
    {
        rnp_input_t   input = NULL;
        rnp_output_t  output = NULL;
        rnp_op_sign_t op = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
        assert_int_equal(rnp_op_sign_add_signature(op, key, NULL), RNP_ERROR_NO_SUITABLE_KEY);
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }

    /* marking again restores signing through the callback */
    assert_rnp_success(rnp_key_set_external(key, true));
    sign_detached(&result);
    assert_rnp_success(result);

    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}
