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
#include <ctime>
#include <algorithm>
#include <memory>
#include <set>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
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
    bool                              oversized_sig{};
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
    std::vector<uint8_t> raw;
    if (env->oversized_sig) {
        /* one octet more than the modulus, invalid for RSA */
        raw.assign(env->seckey->bits() / 8 + 1, 0x42);
    } else if (env->bad_len) {
        raw.assign(1, 0x42);
    } else {
        raw = encode_raw_signature((pgp_pubkey_alg_t) key_alg, *env->seckey, *material);
    }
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
    env.oversized_sig = false;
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

static rnp_result_t
sign_detached_result(rnp_ffi_t             ffi,
                     rnp_key_handle_t      key,
                     const char *          hash_name,
                     const std::string &   msg,
                     std::vector<uint8_t> *sig_out = NULL)
{
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t op = NULL;
    EXPECT_EQ(rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false),
              RNP_SUCCESS);
    EXPECT_EQ(rnp_output_to_memory(&output, 0), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_detached_create(&op, ffi, input, output), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_set_hash(op, hash_name), RNP_SUCCESS);
    rnp_result_t ret = rnp_op_sign_add_signature(op, key, NULL);
    if (ret == RNP_SUCCESS) {
        ret = rnp_op_sign_execute(op);
    }
    EXPECT_EQ(rnp_op_sign_destroy(op), RNP_SUCCESS);
    EXPECT_EQ(rnp_input_destroy(input), RNP_SUCCESS);
    if ((ret == RNP_SUCCESS) && sig_out) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        EXPECT_EQ(rnp_output_memory_get_buf(output, &buf, &len, false), RNP_SUCCESS);
        sig_out->assign(buf, buf + len);
    }
    EXPECT_EQ(rnp_output_destroy(output), RNP_SUCCESS);
    return ret;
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

TEST_F(rnp_tests, test_ffi_external_signer_ecdsa_p521)
{
    test_external_signer_alg("ECDSA",
                             "NIST P-521",
                             false,
                             "external-p521 <p521@rnp>",
                             PGP_HASH_SHA512,
                             "SHA512",
                             global_ctx);
}

TEST_F(rnp_tests, test_ffi_external_signer_ecdsa_brainpool)
{
    if (!brainpool_enabled()) {
        return;
    }
    test_external_signer_alg("ECDSA",
                             "brainpoolP256r1",
                             false,
                             "external-bp256 <bp256@rnp>",
                             PGP_HASH_SHA256,
                             "SHA256",
                             global_ctx);
    test_external_signer_alg("ECDSA",
                             "brainpoolP384r1",
                             false,
                             "external-bp384 <bp384@rnp>",
                             PGP_HASH_SHA384,
                             "SHA384",
                             global_ctx);
    test_external_signer_alg("ECDSA",
                             "brainpoolP512r1",
                             false,
                             "external-bp512 <bp512@rnp>",
                             PGP_HASH_SHA512,
                             "SHA512",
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

TEST_F(rnp_tests, test_ffi_external_signer_v6_ecdsa)
{
    /* Version 6 cleartext signature verification is implemented by PR #2729;
     * on this branch the cleartext case only checks signing. */
    test_external_signer_alg("ECDSA",
                             "NIST P-256",
                             true,
                             "external-v6-ecdsa <v6ecdsa@rnp>",
                             PGP_HASH_SHA256,
                             "SHA256",
                             global_ctx,
                             false);
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_ffi_external_signer_v6_composite)
{
    /* Version 6 cleartext signature verification is implemented by PR #2729;
     * on this branch the cleartext case only checks signing. */
    struct {
        const char *   alg;
        pgp_hash_alg_t halg;
        const char *   hash_name;
    } algs[] = {
      {"ML-DSA-65+ED25519", PGP_HASH_SHA256, "SHA256"},
      {"ML-DSA-87+ED448", PGP_HASH_SHA512, "SHA512"},
      {"ML-DSA-65+ECDSA-P384", PGP_HASH_SHA384, "SHA384"},
      {"ML-DSA-87+ECDSA-P521", PGP_HASH_SHA512, "SHA512"},
      {"SLH-DSA-SHAKE-128s", PGP_HASH_SHA256, "SHA256"},
      {"SLH-DSA-SHAKE-128f", PGP_HASH_SHA256, "SHA256"},
      {"SLH-DSA-SHAKE-256s", PGP_HASH_SHA512, "SHA512"},
    };
    for (const auto &a : algs) {
        test_external_signer_alg(a.alg,
                                 NULL,
                                 true,
                                 "external-v6-pqc <pqc@rnp>",
                                 a.halg,
                                 a.hash_name,
                                 global_ctx,
                                 false);
    }
    if (brainpool_enabled()) {
        test_external_signer_alg("ML-DSA-65+ECDSA-BP384",
                                 NULL,
                                 true,
                                 "external-v6-pqc-bp <pqcbp@rnp>",
                                 PGP_HASH_SHA384,
                                 "SHA384",
                                 global_ctx,
                                 false);
        test_external_signer_alg("ML-DSA-87+ECDSA-BP512",
                                 NULL,
                                 true,
                                 "external-v6-pqc-bp <pqcbp@rnp>",
                                 PGP_HASH_SHA512,
                                 "SHA512",
                                 global_ctx,
                                 false);
    }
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

TEST_F(rnp_tests, test_ffi_external_signer_rsa_bad_length)
{
    rnp_ffi_t           ffi = NULL;
    rnp_key_handle_t    key = NULL;
    external_signer_env env;
    setup_external_signer_key(&ffi,
                              &key,
                              env,
                              "RSA",
                              NULL,
                              false,
                              "external-rsa-len <rsalen@rnp>",
                              PGP_HASH_SHA256,
                              global_ctx);

    const std::string msg = "external signer RSA bad length";
    env.oversized_sig = true;
    assert_int_equal(sign_detached_result(ffi, key, "SHA256", msg), RNP_ERROR_BAD_PARAMETERS);
    env.oversized_sig = false;
    std::vector<uint8_t> sig;
    assert_rnp_success(sign_detached_result(ffi, key, "SHA256", msg, &sig));
    assert_false(sig.empty());

    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_external_signer_subkey)
{
    rnp_ffi_t           src = NULL;
    rnp_key_handle_t    primary = NULL;
    rnp_key_handle_t    subkey = NULL;
    external_signer_env env;

    assert_rnp_success(rnp_ffi_create(&src, "GPG", "GPG"));
    rnp_op_generate_t op = NULL;
    assert_rnp_success(rnp_op_generate_create(&op, src, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(op, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(op, "external-subkey <subkey@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(op));
    assert_rnp_success(rnp_op_generate_get_key(op, &primary));
    rnp_op_generate_destroy(op);

    rnp_op_generate_t subop = NULL;
    assert_rnp_success(rnp_op_generate_subkey_create(&subop, src, primary, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(subop, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_execute(subop));
    assert_rnp_success(rnp_op_generate_get_key(subop, &subkey));
    rnp_op_generate_destroy(subop);

    env.seckey = subkey->sec->material()->clone();
    env.secctx = &global_ctx;
    const auto &subfp = subkey->sec->fp();
    env.expected_fp.assign(subfp.data(), subfp.data() + subfp.size());
    env.expected_hash_alg = PGP_HASH_SHA256;
    env.calls = 0;

    char *prim_fp = NULL;
    assert_rnp_success(rnp_key_get_fprint(primary, &prim_fp));
    auto pubdata = export_key(primary, false, false);
    assert_false(pubdata.empty());
    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(primary));
    assert_rnp_success(rnp_ffi_destroy(src));
    primary = NULL;
    subkey = NULL;

    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, pubdata.data(), pubdata.size()));
    assert_rnp_success(rnp_locate_key(ffi, "fingerprint", prim_fp, &primary));
    rnp_buffer_destroy(prim_fp);
    assert_non_null(primary);
    assert_rnp_success(rnp_key_get_subkey_at(primary, 0, &subkey));
    assert_non_null(subkey);

    /* only the subkey is marked external; the primary handle is passed to signing */
    assert_rnp_success(rnp_key_set_external(subkey, true));
    bool external = false;
    assert_rnp_success(rnp_key_is_external(subkey, &external));
    assert_true(external);
    assert_rnp_success(rnp_key_is_external(primary, &external));
    assert_false(external);
    assert_rnp_success(rnp_ffi_set_external_signer(ffi, software_external_signer, &env));

    const std::string msg = "external signer subkey message";
    sign_and_verify(ffi, primary, "SHA256", sign_mode::detached, msg, env);
    sign_and_verify(ffi, primary, "SHA256", sign_mode::embedded, msg, env);
    sign_and_verify(ffi, primary, "SHA256", sign_mode::cleartext, msg, env);

    assert_rnp_success(rnp_key_handle_destroy(subkey));
    assert_rnp_success(rnp_key_handle_destroy(primary));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_external_signer_mixed_signers)
{
    rnp_ffi_t           ffi = NULL;
    rnp_key_handle_t    extkey = NULL;
    external_signer_env env;
    setup_external_signer_key(&ffi,
                              &extkey,
                              env,
                              "ECDSA",
                              "NIST P-256",
                              false,
                              "external-mixed <ext@rnp>",
                              PGP_HASH_SHA256,
                              global_ctx);

    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "local signer <local@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(gen));
    rnp_key_handle_t localkey = NULL;
    assert_rnp_success(rnp_op_generate_get_key(gen, &localkey));
    rnp_op_generate_destroy(gen);
    assert_non_null(localkey);

    char *local_fp = NULL;
    char *ext_fp = NULL;
    assert_rnp_success(rnp_key_get_fprint(localkey, &local_fp));
    assert_rnp_success(rnp_key_get_fprint(extkey, &ext_fp));

    const std::string msg = "mixed local and external signers";
    rnp_input_t       input = NULL;
    rnp_output_t      output = NULL;
    rnp_op_sign_t     op = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, input, output));
    assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
    assert_rnp_success(rnp_op_sign_add_signature(op, extkey, NULL));
    assert_rnp_success(rnp_op_sign_add_signature(op, localkey, NULL));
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

    rnp_input_t     data_input = NULL;
    rnp_input_t     sig_input = NULL;
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&data_input, (const uint8_t *) msg.data(), msg.size(), false));
    assert_rnp_success(
      rnp_input_from_memory(&sig_input, signed_data.data(), signed_data.size(), false));
    assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, data_input, sig_input));
    assert_rnp_success(rnp_op_verify_execute(verify));
    size_t sigcount = 0;
    assert_rnp_success(rnp_op_verify_get_signature_count(verify, &sigcount));
    assert_int_equal(sigcount, 2);
    std::set<std::string> signers;
    for (size_t i = 0; i < sigcount; i++) {
        rnp_op_verify_signature_t sig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, i, &sig));
        assert_rnp_success(rnp_op_verify_signature_get_status(sig));
        char *hname = NULL;
        assert_rnp_success(rnp_op_verify_signature_get_hash(sig, &hname));
        assert_string_equal(hname, "SHA256");
        rnp_buffer_destroy(hname);
        rnp_key_handle_t skey = NULL;
        assert_rnp_success(rnp_op_verify_signature_get_key(sig, &skey));
        char *fp = NULL;
        assert_rnp_success(rnp_key_get_fprint(skey, &fp));
        signers.insert(fp);
        rnp_buffer_destroy(fp);
        assert_rnp_success(rnp_key_handle_destroy(skey));
    }
    assert_int_equal(signers.size(), 2);
    assert_int_equal(signers.count(local_fp), 1);
    assert_int_equal(signers.count(ext_fp), 1);
    rnp_buffer_destroy(local_fp);
    rnp_buffer_destroy(ext_fp);
    assert_rnp_success(rnp_op_verify_destroy(verify));
    assert_rnp_success(rnp_input_destroy(data_input));
    assert_rnp_success(rnp_input_destroy(sig_input));

    assert_rnp_success(rnp_key_handle_destroy(localkey));
    assert_rnp_success(rnp_key_handle_destroy(extkey));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_external_signer_secret_key_toggle)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "external-toggle <toggle@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(gen));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(gen, &key));
    rnp_op_generate_destroy(gen);
    assert_non_null(key);

    external_signer_env env;
    env.seckey = key->sec->material()->clone();
    env.secctx = &global_ctx;
    const auto &fp = key->sec->fp();
    env.expected_fp.assign(fp.data(), fp.data() + fp.size());
    env.expected_hash_alg = PGP_HASH_SHA256;
    env.calls = 0;
    assert_rnp_success(rnp_ffi_set_external_signer(ffi, software_external_signer, &env));
    assert_rnp_success(rnp_key_set_external(key, true));

    const std::string msg = "external signer marker toggle";
    sign_and_verify(ffi, key, "SHA256", sign_mode::detached, msg, env);
    assert_int_equal(env.calls, 1);

    /* clearing the marker restores local signing with the secret key material */
    assert_rnp_success(rnp_key_set_external(key, false));
    bool external = true;
    assert_rnp_success(rnp_key_is_external(key, &external));
    assert_false(external);
    std::vector<uint8_t> sig;
    assert_rnp_success(sign_detached_result(ffi, key, "SHA256", msg, &sig));
    assert_int_equal(env.calls, 1);
    assert_false(sig.empty());

    rnp_input_t     data_input = NULL;
    rnp_input_t     sig_input = NULL;
    rnp_output_t    voutput = NULL;
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(
      rnp_input_from_memory(&data_input, (const uint8_t *) msg.data(), msg.size(), false));
    assert_rnp_success(rnp_input_from_memory(&sig_input, sig.data(), sig.size(), false));
    assert_rnp_success(rnp_output_to_memory(&voutput, 0));
    assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, data_input, sig_input));
    assert_rnp_success(rnp_op_verify_execute(verify));
    check_verified_signature(verify, sign_mode::detached, msg, "SHA256");
    assert_rnp_success(rnp_op_verify_destroy(verify));
    assert_rnp_success(rnp_input_destroy(data_input));
    assert_rnp_success(rnp_input_destroy(sig_input));
    assert_rnp_success(rnp_output_destroy(voutput));

    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

static std::vector<uint8_t>
ffi_make_detached_sig(rnp_ffi_t ffi, rnp_key_handle_t key, const std::string &msg)
{
    rnp_input_t          input = NULL;
    rnp_output_t         output = NULL;
    rnp_op_sign_t        op = NULL;
    std::vector<uint8_t> result;
    EXPECT_EQ(rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false),
              RNP_SUCCESS);
    EXPECT_EQ(rnp_output_to_memory(&output, 0), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_detached_create(&op, ffi, input, output), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_set_hash(op, "SHA256"), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_add_signature(op, key, NULL), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_execute(op), RNP_SUCCESS);
    uint8_t *buf = NULL;
    size_t   len = 0;
    EXPECT_EQ(rnp_output_memory_get_buf(output, &buf, &len, false), RNP_SUCCESS);
    if (buf && len) {
        result.assign(buf, buf + len);
    }
    EXPECT_EQ(rnp_op_sign_destroy(op), RNP_SUCCESS);
    EXPECT_EQ(rnp_input_destroy(input), RNP_SUCCESS);
    EXPECT_EQ(rnp_output_destroy(output), RNP_SUCCESS);
    return result;
}

static std::vector<uint8_t>
ffi_make_timestamp_sig(rnp_ffi_t                   ffi,
                       rnp_key_handle_t            key,
                       const std::vector<uint8_t> &target,
                       bool                        armor,
                       rnp_result_t                expected = RNP_SUCCESS)
{
    rnp_input_t          input = NULL;
    rnp_output_t         output = NULL;
    rnp_op_sign_t        op = NULL;
    std::vector<uint8_t> result;
    EXPECT_EQ(rnp_input_from_memory(&input, target.data(), target.size(), false), RNP_SUCCESS);
    EXPECT_EQ(rnp_output_to_memory(&output, 0), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_timestamp_create(&op, ffi, input, output), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_set_hash(op, "SHA256"), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_set_creation_time(op, 1700000000), RNP_SUCCESS);
    if (armor) {
        EXPECT_EQ(rnp_op_sign_set_armor(op, true), RNP_SUCCESS);
    }
    EXPECT_EQ(rnp_op_sign_add_signature(op, key, NULL), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_execute(op), expected);
    if (expected == RNP_SUCCESS) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        EXPECT_EQ(rnp_output_memory_get_buf(output, &buf, &len, false), RNP_SUCCESS);
        if (buf && len) {
            result.assign(buf, buf + len);
        }
    }
    EXPECT_EQ(rnp_op_sign_destroy(op), RNP_SUCCESS);
    EXPECT_EQ(rnp_input_destroy(input), RNP_SUCCESS);
    EXPECT_EQ(rnp_output_destroy(output), RNP_SUCCESS);
    return result;
}

static size_t
ffi_packet_body_offset(const std::vector<uint8_t> &pkt)
{
    EXPECT_FALSE(pkt.empty());
    if (pkt.empty()) {
        return 0;
    }
    if (pkt[0] & 0x40) {
        /* new format packet header */
        switch (pkt[0] & 3) {
        case 0:
            return 2;
        case 1:
            return 3;
        case 2:
            return 5;
        default:
            return 1;
        }
    }
    /* old format packet header */
    switch (pkt[0] & 3) {
    case 0:
        return 2;
    case 1:
        return 3;
    case 2:
        return 5;
    default:
        return 1;
    }
}

TEST_F(rnp_tests, test_ffi_timestamp_signature)
{
    rnp_ffi_t ffi = NULL;
    test_ffi_init(&ffi);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
    rnp_key_handle_t signer = NULL;
    rnp_key_handle_t tskey = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid0", &signer));
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key1-uid0", &tskey));

    std::string ts_keyid;
    {
        char *keyid = NULL;
        assert_rnp_success(rnp_key_get_keyid(tskey, &keyid));
        ts_keyid = keyid;
        rnp_buffer_destroy(keyid);
    }

    /* invalid arguments */
    rnp_input_t     empty_input = NULL;
    rnp_output_t    mem_output = NULL;
    rnp_op_sign_t   bad_sign_op = NULL;
    rnp_op_verify_t bad_verify_op = NULL;
    assert_int_equal(rnp_op_sign_timestamp_create(NULL, ffi, NULL, NULL),
                     RNP_ERROR_NULL_POINTER);
    assert_rnp_success(rnp_output_to_memory(&mem_output, 0));
    assert_rnp_success(rnp_input_from_memory(&empty_input, (const uint8_t *) "", 0, false));
    assert_rnp_success(
      rnp_op_sign_timestamp_create(&bad_sign_op, ffi, empty_input, mem_output));
    assert_rnp_success(rnp_op_sign_destroy(bad_sign_op));
    assert_int_equal(rnp_op_verify_timestamp_create(NULL, ffi, empty_input),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_op_verify_timestamp_create(&bad_verify_op, ffi, NULL),
                     RNP_ERROR_NULL_POINTER);
    assert_rnp_success(rnp_input_destroy(empty_input));
    assert_rnp_success(rnp_output_destroy(mem_output));

    /* create a detached signature over a message */
    const std::string    msg = "timestamp signature test message";
    std::vector<uint8_t> target = ffi_make_detached_sig(ffi, signer, msg);
    assert_false(target.empty());

    /* roundtrip: timestamp the detached signature, binary and armored */
    std::vector<uint8_t> ts = ffi_make_timestamp_sig(ffi, tskey, target, false);
    std::vector<uint8_t> ts_armored = ffi_make_timestamp_sig(ffi, tskey, target, true);
    assert_false(ts.empty());
    assert_true(ts_armored.size() > ts.size());
    assert_true(
      std::string(ts_armored.begin(), ts_armored.end()).find("BEGIN PGP SIGNATURE") !=
      std::string::npos);

    for (const auto &ts_data : {ts, ts_armored}) {
        rnp_input_t     input = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, ts_data.data(), ts_data.size(), false));
        assert_rnp_success(rnp_op_verify_timestamp_create(&verify, ffi, input));
        assert_rnp_success(rnp_op_verify_execute(verify));
        size_t count = 0;
        assert_rnp_success(rnp_op_verify_get_signature_count(verify, &count));
        assert_int_equal(count, 1);
        rnp_op_verify_signature_t vsig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &vsig));
        assert_rnp_success(rnp_op_verify_signature_get_status(vsig));
        rnp_signature_handle_t handle = NULL;
        assert_rnp_success(rnp_op_verify_signature_get_handle(vsig, &handle));
        assert_non_null(handle);
        char *sigtype = NULL;
        assert_rnp_success(rnp_signature_get_type(handle, &sigtype));
        assert_string_equal(sigtype, "timestamp");
        rnp_buffer_destroy(sigtype);
        uint32_t creation = 0;
        assert_rnp_success(rnp_signature_get_creation(handle, &creation));
        assert_int_equal(creation, 1700000000);
        char *keyid = NULL;
        assert_rnp_success(rnp_signature_get_keyid(handle, &keyid));
        assert_string_equal(keyid, ts_keyid.c_str());
        rnp_buffer_destroy(keyid);
        char *hash = NULL;
        assert_rnp_success(rnp_signature_get_hash_alg(handle, &hash));
        assert_string_equal(hash, "SHA256");
        rnp_buffer_destroy(hash);
        assert_rnp_success(rnp_signature_is_valid(handle, 0));
        assert_rnp_success(rnp_signature_handle_destroy(handle));
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(input));
    }

    /* the embedded target signature must be reproduced verbatim in the hashed area */
    const size_t body_off = ffi_packet_body_offset(target);
    auto emb_pos = std::search(ts.begin(), ts.end(), target.begin() + body_off, target.end());
    assert_true(emb_pos != ts.end());

    /* tampered timestamp signature: flip a byte of the timestamp signature material */
    {
        std::vector<uint8_t> tampered = ts;
        tampered[tampered.size() - 10] ^= 0x01;
        rnp_input_t     input = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, tampered.data(), tampered.size(), false));
        assert_rnp_success(rnp_op_verify_timestamp_create(&verify, ffi, input));
        assert_int_equal(rnp_op_verify_execute(verify), RNP_ERROR_SIGNATURE_INVALID);
        size_t count = 0;
        assert_rnp_success(rnp_op_verify_get_signature_count(verify, &count));
        assert_int_equal(count, 1);
        rnp_op_verify_signature_t vsig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &vsig));
        assert_int_equal(rnp_op_verify_signature_get_status(vsig),
                         RNP_ERROR_SIGNATURE_INVALID);
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(input));
    }

    /* tampered embedded signature: flipping a byte inside the embedded target signature
     * changes the hashed subpacket area and invalidates the timestamp signature */
    {
        std::vector<uint8_t> tampered = ts;
        size_t               emb_off = (size_t)(emb_pos - ts.begin());
        tampered[emb_off + (target.size() - body_off) - 5] ^= 0x01;
        rnp_input_t     input = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, tampered.data(), tampered.size(), false));
        assert_rnp_success(rnp_op_verify_timestamp_create(&verify, ffi, input));
        assert_int_equal(rnp_op_verify_execute(verify), RNP_ERROR_SIGNATURE_INVALID);
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(input));
    }

    /* the target detached signature still verifies on its own */
    {
        rnp_input_t     data = NULL;
        rnp_input_t     sig = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&data, (const uint8_t *) msg.data(), msg.size(), false));
        assert_rnp_success(rnp_input_from_memory(&sig, target.data(), target.size(), false));
        assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, data, sig));
        assert_rnp_success(rnp_op_verify_execute(verify));
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(data));
        assert_rnp_success(rnp_input_destroy(sig));
    }

    /* timestamp signatures are also accepted by the detached verification API; the data
     * input is not hashed for them */
    {
        rnp_input_t     data = NULL;
        rnp_input_t     sig = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&data, (const uint8_t *) msg.data(), msg.size(), false));
        assert_rnp_success(rnp_input_from_memory(&sig, ts.data(), ts.size(), false));
        assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi, data, sig));
        assert_rnp_success(rnp_op_verify_execute(verify));
        size_t count = 0;
        assert_rnp_success(rnp_op_verify_get_signature_count(verify, &count));
        assert_int_equal(count, 1);
        rnp_op_verify_signature_t vsig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &vsig));
        assert_rnp_success(rnp_op_verify_signature_get_status(vsig));
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(data));
        assert_rnp_success(rnp_input_destroy(sig));
    }

    /* error cases for timestamp creation */
    {
        /* empty input */
        assert_true(
          ffi_make_timestamp_sig(ffi, tskey, {}, false, RNP_ERROR_BAD_FORMAT).empty());
        /* plain data is not a signature */
        std::vector<uint8_t> plain(msg.begin(), msg.end());
        assert_true(
          ffi_make_timestamp_sig(ffi, tskey, plain, false, RNP_ERROR_BAD_FORMAT).empty());
        /* more than one signature in the input */
        std::vector<uint8_t> two = target;
        two.insert(two.end(), target.begin(), target.end());
        assert_true(
          ffi_make_timestamp_sig(ffi, tskey, two, false, RNP_ERROR_BAD_FORMAT).empty());
    }
    {
        /* canonical text mode is not applicable */
        rnp_input_t   input = NULL;
        rnp_output_t  output = NULL;
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_input_from_memory(&input, target.data(), target.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_sign_timestamp_create(&op, ffi, input, output));
        assert_rnp_success(rnp_op_sign_set_text(op, true));
        assert_rnp_success(rnp_op_sign_add_signature(op, tskey, NULL));
        assert_int_equal(rnp_op_sign_execute(op), RNP_ERROR_BAD_PARAMETERS);
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }
    {
        /* a signer is required */
        rnp_input_t   input = NULL;
        rnp_output_t  output = NULL;
        rnp_op_sign_t op = NULL;
        assert_rnp_success(rnp_input_from_memory(&input, target.data(), target.size(), false));
        assert_rnp_success(rnp_output_to_memory(&output, 0));
        assert_rnp_success(rnp_op_sign_timestamp_create(&op, ffi, input, output));
        assert_int_equal(rnp_op_sign_execute(op), RNP_ERROR_BAD_PARAMETERS);
        assert_rnp_success(rnp_op_sign_destroy(op));
        assert_rnp_success(rnp_input_destroy(input));
        assert_rnp_success(rnp_output_destroy(output));
    }
    {
        /* timestamp verification rejects ordinary (non-timestamp) signatures */
        rnp_input_t     input = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(rnp_input_from_memory(&input, target.data(), target.size(), false));
        assert_rnp_success(rnp_op_verify_timestamp_create(&verify, ffi, input));
        assert_int_equal(rnp_op_verify_execute(verify), RNP_ERROR_SIGNATURE_INVALID);
        size_t count = 0;
        assert_rnp_success(rnp_op_verify_get_signature_count(verify, &count));
        assert_int_equal(count, 1);
        rnp_op_verify_signature_t vsig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &vsig));
        assert_int_equal(rnp_op_verify_signature_get_status(vsig),
                         RNP_ERROR_SIGNATURE_INVALID);
        rnp_signature_handle_t handle = NULL;
        assert_rnp_success(rnp_op_verify_signature_get_handle(vsig, &handle));
        size_t errc = 0;
        assert_rnp_success(rnp_signature_error_count(handle, &errc));
        bool not_timestamp = false;
        for (size_t i = 0; i < errc; i++) {
            rnp_result_t err = RNP_SUCCESS;
            assert_rnp_success(rnp_signature_error_at(handle, i, &err));
            if (err == RNP_ERROR_SIG_NOT_TIMESTAMP) {
                not_timestamp = true;
            }
        }
        assert_true(not_timestamp);
        assert_rnp_success(rnp_signature_handle_destroy(handle));
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(input));
    }

    /* existing timestamp test vector: verified positively against the
     * signer certificate included in pubkey-timestamp.asc */
    {
        rnp_ffi_t ffi2 = NULL;
        assert_rnp_success(rnp_ffi_create(&ffi2, "GPG", "GPG"));
        assert_true(load_keys_gpg(ffi2, "data/test_stream_signatures/pubkey-timestamp.asc"));
        std::vector<uint8_t> fixture =
          file_to_vec("data/test_stream_signatures/signature-timestamp.asc");
        assert_false(fixture.empty());
        rnp_input_t     input = NULL;
        rnp_op_verify_t verify = NULL;
        assert_rnp_success(
          rnp_input_from_memory(&input, fixture.data(), fixture.size(), false));
        assert_rnp_success(rnp_op_verify_timestamp_create(&verify, ffi2, input));
        assert_rnp_success(rnp_op_verify_execute(verify));
        size_t count = 0;
        assert_rnp_success(rnp_op_verify_get_signature_count(verify, &count));
        assert_int_equal(count, 1);
        rnp_op_verify_signature_t vsig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &vsig));
        assert_rnp_success(rnp_op_verify_signature_get_status(vsig));
        rnp_signature_handle_t handle = NULL;
        assert_rnp_success(rnp_op_verify_signature_get_handle(vsig, &handle));
        char *sigtype = NULL;
        assert_rnp_success(rnp_signature_get_type(handle, &sigtype));
        assert_string_equal(sigtype, "timestamp");
        rnp_buffer_destroy(sigtype);
        uint32_t creation = 0;
        assert_rnp_success(rnp_signature_get_creation(handle, &creation));
        assert_int_equal(creation, 1535389094);
        char *keyid = NULL;
        assert_rnp_success(rnp_signature_get_keyid(handle, &keyid));
        assert_string_equal(keyid, "2D727CC768697734");
        rnp_buffer_destroy(keyid);
        assert_rnp_success(rnp_signature_is_valid(handle, 0));
        assert_rnp_success(rnp_signature_handle_destroy(handle));
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(input));

        /* the same vector is accepted by detached verification with a data source */
        std::vector<uint8_t> source = file_to_vec("data/test_stream_signatures/source.txt");
        rnp_input_t          data = NULL;
        rnp_input_t          sig = NULL;
        assert_rnp_success(rnp_input_from_memory(&data, source.data(), source.size(), false));
        assert_rnp_success(rnp_input_from_memory(&sig, fixture.data(), fixture.size(), false));
        assert_rnp_success(rnp_op_verify_detached_create(&verify, ffi2, data, sig));
        assert_rnp_success(rnp_op_verify_execute(verify));
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(data));
        assert_rnp_success(rnp_input_destroy(sig));

        assert_rnp_success(rnp_ffi_destroy(ffi2));
    }

    /* timestamp verification with an unknown signer reports the missing key */
    {
        rnp_input_t          input = NULL;
        rnp_op_verify_t      verify = NULL;
        std::vector<uint8_t> fixture =
          file_to_vec("data/test_stream_signatures/signature-timestamp.asc");
        assert_rnp_success(
          rnp_input_from_memory(&input, fixture.data(), fixture.size(), false));
        assert_rnp_success(rnp_op_verify_timestamp_create(&verify, ffi, input));
        assert_int_equal(rnp_op_verify_execute(verify), RNP_ERROR_SIGNATURE_INVALID);
        size_t count = 0;
        assert_rnp_success(rnp_op_verify_get_signature_count(verify, &count));
        assert_int_equal(count, 1);
        rnp_op_verify_signature_t vsig = NULL;
        assert_rnp_success(rnp_op_verify_get_signature_at(verify, 0, &vsig));
        assert_int_equal(rnp_op_verify_signature_get_status(vsig), RNP_ERROR_KEY_NOT_FOUND);
        assert_rnp_success(rnp_op_verify_destroy(verify));
        assert_rnp_success(rnp_input_destroy(input));
    }

    assert_rnp_success(rnp_key_handle_destroy(signer));
    assert_rnp_success(rnp_key_handle_destroy(tskey));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

struct batch_result {
    size_t       index;
    rnp_result_t status;
    std::string  json;
};

static void
batch_verify_collect(size_t index, rnp_result_t status, const char *json, void *userdata)
{
    auto *results = static_cast<std::vector<batch_result> *>(userdata);
    results->push_back({index, status, json ? json : ""});
}

static std::vector<uint8_t>
sign_detached_with_expiry(rnp_ffi_t          ffi,
                          rnp_key_handle_t   key,
                          const std::string &msg,
                          uint32_t           expiry)
{
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t op = NULL;
    EXPECT_EQ(rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false),
              RNP_SUCCESS);
    EXPECT_EQ(rnp_output_to_memory(&output, 0), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_detached_create(&op, ffi, input, output), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_set_hash(op, "SHA256"), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_set_expiration_time(op, expiry), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_add_signature(op, key, NULL), RNP_SUCCESS);
    EXPECT_EQ(rnp_op_sign_execute(op), RNP_SUCCESS);
    uint8_t *buf = NULL;
    size_t   len = 0;
    EXPECT_EQ(rnp_output_memory_get_buf(output, &buf, &len, false), RNP_SUCCESS);
    std::vector<uint8_t> result;
    if (buf && len) {
        result.assign(buf, buf + len);
    }
    EXPECT_EQ(rnp_op_sign_destroy(op), RNP_SUCCESS);
    EXPECT_EQ(rnp_input_destroy(input), RNP_SUCCESS);
    EXPECT_EQ(rnp_output_destroy(output), RNP_SUCCESS);
    return result;
}

TEST_F(rnp_tests, test_ffi_verify_detached_batch)
{
    rnp_ffi_t         ffi = NULL;
    rnp_op_generate_t gen = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_op_generate_create(&gen, ffi, "ECDSA"));
    assert_rnp_success(rnp_op_generate_set_curve(gen, "NIST P-256"));
    assert_rnp_success(rnp_op_generate_set_userid(gen, "batch signer <batch@rnp>"));
    assert_rnp_success(rnp_op_generate_execute(gen));
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_op_generate_get_key(gen, &key));
    rnp_op_generate_destroy(gen);
    assert_non_null(key);

    char *fprint = NULL;
    assert_rnp_success(rnp_key_get_fprint(key, &fprint));
    const std::string expected_fp(fprint);
    rnp_buffer_destroy(fprint);

    const std::string    msg = "batch detached verification data";
    std::vector<uint8_t> valid;
    assert_rnp_success(sign_detached_result(ffi, key, "SHA256", msg, &valid));
    assert_false(valid.empty());
    std::vector<uint8_t> wrong_data;
    assert_rnp_success(
      sign_detached_result(ffi, key, "SHA256", "a different message", &wrong_data));
    assert_false(wrong_data.empty());
    auto expired = sign_detached_with_expiry(ffi, key, msg, 1);
    assert_false(expired.empty());
    static const uint8_t malformed[] = {0xc2, 0x06, 0x04, 0x00, 0x01, 0x08, 0x00, 0x0f};

    /* parameter validation */
    const uint8_t *sigs[] = {valid.data(), malformed, wrong_data.data(), expired.data()};
    const size_t lens[] = {valid.size(), sizeof(malformed), wrong_data.size(), expired.size()};
    std::vector<batch_result> results;
    assert_int_equal(rnp_verify_detached_batch(NULL,
                                               (const uint8_t *) msg.data(),
                                               msg.size(),
                                               sigs,
                                               lens,
                                               4,
                                               batch_verify_collect,
                                               &results),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_verify_detached_batch(ffi,
                                               (const uint8_t *) msg.data(),
                                               msg.size(),
                                               NULL,
                                               lens,
                                               4,
                                               batch_verify_collect,
                                               &results),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_verify_detached_batch(ffi,
                                               (const uint8_t *) msg.data(),
                                               msg.size(),
                                               sigs,
                                               NULL,
                                               4,
                                               batch_verify_collect,
                                               &results),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(
      rnp_verify_detached_batch(
        ffi, (const uint8_t *) msg.data(), msg.size(), sigs, lens, 4, NULL, &results),
      RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_verify_detached_batch(
                       ffi, NULL, msg.size(), sigs, lens, 4, batch_verify_collect, &results),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_verify_detached_batch(ffi,
                                               (const uint8_t *) msg.data(),
                                               msg.size(),
                                               sigs,
                                               lens,
                                               0,
                                               batch_verify_collect,
                                               &results),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_verify_detached_batch(ffi,
                                               (const uint8_t *) msg.data(),
                                               msg.size(),
                                               sigs,
                                               lens,
                                               RNP_VERIFY_BATCH_MAX + 1,
                                               batch_verify_collect,
                                               &results),
                     RNP_ERROR_BAD_PARAMETERS);
    const uint8_t *null_sig[] = {NULL};
    const size_t   one_len[] = {1};
    assert_int_equal(rnp_verify_detached_batch(ffi,
                                               (const uint8_t *) msg.data(),
                                               msg.size(),
                                               null_sig,
                                               one_len,
                                               1,
                                               batch_verify_collect,
                                               &results),
                     RNP_ERROR_NULL_POINTER);
    assert_true(results.empty());

    /* Verify with all signatures expired by a future FFI timestamp. */
    const uint64_t future = (uint64_t) time(NULL) + 3600;
    assert_rnp_success(rnp_set_timestamp(ffi, future));
    assert_rnp_success(rnp_verify_detached_batch(ffi,
                                                 (const uint8_t *) msg.data(),
                                                 msg.size(),
                                                 sigs,
                                                 lens,
                                                 4,
                                                 batch_verify_collect,
                                                 &results));
    assert_rnp_success(rnp_set_timestamp(ffi, 0));

    assert_int_equal(results.size(), 4);
    for (size_t i = 0; i < results.size(); i++) {
        assert_int_equal(results[i].index, i);
    }
    assert_int_equal(results[0].status, RNP_SUCCESS);
    assert_int_equal(results[1].status, RNP_ERROR_BAD_FORMAT);
    assert_int_equal(results[2].status, RNP_ERROR_SIGNATURE_INVALID);
    assert_int_equal(results[3].status, RNP_ERROR_SIGNATURE_EXPIRED);

    auto j0 = nlohmann::json::parse(results[0].json);
    assert_string_equal(j0["status"].get<std::string>().c_str(), "Success");
    assert_true(j0["valid"].get<bool>());
    assert_true(j0.find("error") == j0.end());
    assert_int_equal(j0["signatures"].size(), 1);
    assert_string_equal(j0["signatures"][0]["hash"].get<std::string>().c_str(), "SHA256");
    assert_string_equal(
      j0["signatures"][0]["signer"]["fingerprint"].get<std::string>().c_str(),
      expected_fp.c_str());
    assert_false(j0["signatures"][0]["signer"]["keyid"].get<std::string>().empty());
    assert_false(j0["signatures"][0]["signer"]["algorithm"].get<std::string>().empty());
    assert_true(j0["signatures"][0]["errors"].empty());

    auto j1 = nlohmann::json::parse(results[1].json);
    assert_string_equal(j1["status"].get<std::string>().c_str(), "Bad format");
    assert_false(j1["valid"].get<bool>());
    assert_true(j1.find("error") != j1.end());
    assert_int_equal(j1["signatures"].size(), 1);
    assert_string_equal(j1["signatures"][0]["status"].get<std::string>().c_str(),
                        "Unknown signature");
    assert_false(j1["signatures"][0]["errors"].empty());

    auto j2 = nlohmann::json::parse(results[2].json);
    assert_string_equal(j2["status"].get<std::string>().c_str(), "Invalid signature");
    assert_false(j2["valid"].get<bool>());
    assert_int_equal(j2["signatures"].size(), 1);
    assert_string_equal(j2["signatures"][0]["status"].get<std::string>().c_str(),
                        "Invalid signature");
    assert_false(j2["signatures"][0]["errors"].empty());

    auto j3 = nlohmann::json::parse(results[3].json);
    assert_string_equal(j3["status"].get<std::string>().c_str(), "Expired signature");
    assert_false(j3["valid"].get<bool>());
    assert_int_equal(j3["signatures"].size(), 1);
    assert_string_equal(j3["signatures"][0]["status"].get<std::string>().c_str(),
                        "Expired signature");
    assert_false(j3["signatures"][0]["errors"].empty());

    assert_rnp_success(rnp_key_handle_destroy(key));
    assert_rnp_success(rnp_ffi_destroy(ffi));
}
