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
 *     this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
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
#include <string>
#include <vector>
#include <rnp/rnp.h>
#include <nlohmann/json.hpp>
#if defined(ENABLE_TPM)
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>
#endif
#include "rnp_tests.h"
#include "support.h"
#include "librepgp/stream-common.h"
#include "librepgp/stream-packet.h"

namespace {

char tpm_auth_good[] = "1234";
char tpm_auth_bad[] = "9999";

rnp_result_t
tpm_sign_detached(rnp_ffi_t             ffi,
                  rnp_key_handle_t      key,
                  const std::string &   msg,
                  std::vector<uint8_t> &sig,
                  const char *          hash = NULL)
{
    sig.clear();
    rnp_input_t   input = NULL;
    rnp_output_t  output = NULL;
    rnp_op_sign_t op = NULL;
    rnp_result_t  ret =
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false);
    if (!ret) {
        ret = rnp_output_to_memory(&output, 0);
    }
    if (!ret) {
        ret = rnp_op_sign_detached_create(&op, ffi, input, output);
    }
    if (!ret && hash) {
        ret = rnp_op_sign_set_hash(op, hash);
    }
    if (!ret) {
        ret = rnp_op_sign_add_signature(op, key, NULL);
    }
    if (!ret) {
        ret = rnp_op_sign_execute(op);
    }
    if (!ret) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        ret = rnp_output_memory_get_buf(output, &buf, &len, true);
        if (!ret) {
            sig.assign(buf, buf + len);
        }
        rnp_buffer_destroy(buf);
    }
    if (op) {
        rnp_op_sign_destroy(op);
    }
    if (output) {
        rnp_output_destroy(output);
    }
    if (input) {
        rnp_input_destroy(input);
    }
    return ret;
}

rnp_result_t
tpm_verify_detached(rnp_ffi_t ffi, const std::string &msg, const std::vector<uint8_t> &sig)
{
    rnp_input_t     input = NULL;
    rnp_input_t     sigin = NULL;
    rnp_op_verify_t op = NULL;
    rnp_result_t    ret =
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false);
    if (!ret) {
        ret = rnp_input_from_memory(&sigin, sig.data(), sig.size(), false);
    }
    if (!ret) {
        ret = rnp_op_verify_detached_create(&op, ffi, input, sigin);
    }
    if (!ret) {
        ret = rnp_op_verify_execute(op);
    }
    if (!ret) {
        rnp_op_verify_signature_t vsig = NULL;
        ret = rnp_op_verify_get_signature_at(op, 0, &vsig);
        if (!ret) {
            ret = rnp_op_verify_signature_get_status(vsig);
        }
    }
    if (op) {
        rnp_op_verify_destroy(op);
    }
    if (sigin) {
        rnp_input_destroy(sigin);
    }
    if (input) {
        rnp_input_destroy(input);
    }
    return ret;
}

rnp_result_t
tpm_encrypt_memory(rnp_ffi_t             ffi,
                   rnp_key_handle_t      recipient,
                   const std::string &   msg,
                   std::vector<uint8_t> &ciphertext)
{
    ciphertext.clear();
    rnp_input_t      input = NULL;
    rnp_output_t     output = NULL;
    rnp_op_encrypt_t op = NULL;
    rnp_result_t     ret =
      rnp_input_from_memory(&input, (const uint8_t *) msg.data(), msg.size(), false);
    if (!ret) {
        ret = rnp_output_to_memory(&output, 0);
    }
    if (!ret) {
        ret = rnp_op_encrypt_create(&op, ffi, input, output);
    }
    if (!ret) {
        ret = rnp_op_encrypt_add_recipient(op, recipient);
    }
    if (!ret) {
        ret = rnp_op_encrypt_execute(op);
    }
    if (!ret) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        ret = rnp_output_memory_get_buf(output, &buf, &len, true);
        if (!ret) {
            ciphertext.assign(buf, buf + len);
        }
        rnp_buffer_destroy(buf);
    }
    if (op) {
        rnp_op_encrypt_destroy(op);
    }
    if (output) {
        rnp_output_destroy(output);
    }
    if (input) {
        rnp_input_destroy(input);
    }
    return ret;
}

rnp_result_t
tpm_decrypt_memory(rnp_ffi_t                   ffi,
                   const std::vector<uint8_t> &ciphertext,
                   std::string &               plaintext)
{
    plaintext.clear();
    rnp_input_t  input = NULL;
    rnp_output_t output = NULL;
    rnp_result_t ret =
      rnp_input_from_memory(&input, ciphertext.data(), ciphertext.size(), false);
    if (!ret) {
        ret = rnp_output_to_memory(&output, 0);
    }
    if (!ret) {
        ret = rnp_decrypt(ffi, input, output);
    }
    if (!ret) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        ret = rnp_output_memory_get_buf(output, &buf, &len, true);
        if (!ret) {
            plaintext.assign((const char *) buf, len);
        }
        rnp_buffer_destroy(buf);
    }
    if (output) {
        rnp_output_destroy(output);
    }
    if (input) {
        rnp_input_destroy(input);
    }
    return ret;
}

rnp_result_t
tpm_export_key(rnp_key_handle_t key, uint32_t flags, std::vector<uint8_t> &data)
{
    data.clear();
    rnp_output_t output = NULL;
    rnp_result_t ret = rnp_output_to_memory(&output, 0);
    if (!ret) {
        ret = rnp_key_export(key, output, flags);
    }
    if (!ret) {
        uint8_t *buf = NULL;
        size_t   len = 0;
        ret = rnp_output_memory_get_buf(output, &buf, &len, true);
        if (!ret) {
            data.assign(buf, buf + len);
        }
        rnp_buffer_destroy(buf);
    }
    if (output) {
        rnp_output_destroy(output);
    }
    return ret;
}

rnp_result_t
tpm_import_key(rnp_ffi_t ffi, const std::vector<uint8_t> &data, uint32_t flags)
{
    rnp_input_t  input = NULL;
    rnp_result_t ret = rnp_input_from_memory(&input, data.data(), data.size(), false);
    if (!ret) {
        ret = rnp_import_keys(ffi, input, flags, NULL);
    }
    if (input) {
        rnp_input_destroy(input);
    }
    return ret;
}

/* Zero the Key ID of the first PKESK to make it a hidden-recipient one. */
void
tpm_make_hidden(std::vector<uint8_t> &msg)
{
    pgp_source_t src{};
    assert_rnp_success(init_mem_src(&src, msg.data(), msg.size(), false));
    pgp_pk_sesskey_t pkesk;
    assert_rnp_success(pkesk.parse(src));
    size_t consumed = src.readb;
    src.close();
    assert_int_equal(pkesk.version, PGP_PKSK_V3);
    pkesk.key_id = pgp::KeyID{};
    pgp_dest_t dst{};
    assert_rnp_success(init_mem_dest(&dst, NULL, 0));
    pkesk.write(dst);
    const uint8_t *packet = (const uint8_t *) mem_dest_get_memory(&dst);
    assert_non_null(packet);
    std::vector<uint8_t> res(packet, packet + dst.writeb);
    dst_close(&dst, true);
    res.insert(res.end(), msg.begin() + consumed, msg.end());
    msg.swap(res);
}

void
tpm_decrypt_hidden(rnp_ffi_t                   ffi,
                   const std::vector<uint8_t> &msg,
                   const std::string &         plaintext)
{
    rnp_input_t     input = NULL;
    rnp_output_t    output = NULL;
    rnp_op_verify_t verify = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, msg.data(), msg.size(), false));
    assert_rnp_success(rnp_output_to_memory(&output, 0));
    assert_rnp_success(rnp_op_verify_create(&verify, ffi, input, output));
    assert_rnp_success(rnp_op_verify_set_flags(verify, RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT));
    assert_rnp_success(rnp_op_verify_execute(verify));
    uint8_t *buf = NULL;
    size_t   len = 0;
    assert_rnp_success(rnp_output_memory_get_buf(output, &buf, &len, true));
    assert_int_equal(len, plaintext.size());
    assert_memory_equal(buf, plaintext.data(), len);
    rnp_buffer_destroy(buf);
    assert_rnp_success(rnp_op_verify_destroy(verify));
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_output_destroy(output));
}

/* Configure the TPM for a test. Returns false when no TPM is reachable and no
 * explicit RNP_TEST_TPM_TCTI was configured (the caller should skip). Fails the
 * test when an explicit TCTI cannot be reached. */
bool
tpm_test_configure(rnp_ffi_t ffi)
{
    const char * env = getenv("RNP_TEST_TPM_TCTI");
    bool         explicit_tcti = env && *env;
    rnp_result_t ret = rnp_ffi_set_tpm_tcti(ffi, explicit_tcti ? env : NULL);
    if (ret == RNP_SUCCESS) {
        return true;
    }
    if ((ret == RNP_ERROR_KEY_ON_TOKEN) && !explicit_tcti) {
        return false;
    }
    ADD_FAILURE() << "rnp_ffi_set_tpm_tcti failed: " << ret;
    return false;
}

std::string
tpm_key_string(rnp_key_handle_t key, rnp_result_t (*getter)(rnp_key_handle_t, char **))
{
    char *       value = NULL;
    rnp_result_t ret = getter(key, &value);
    if (ret != RNP_SUCCESS) {
        ADD_FAILURE() << "key getter failed: " << ret;
        return "";
    }
    if (!value) {
        ADD_FAILURE() << "key getter returned NULL";
        return "";
    }
    std::string result = value;
    rnp_buffer_destroy(value);
    return result;
}

/* Count the persistent TPM handles through the ESAPI. */
void
tpm_count_persistent_handles(size_t &count)
{
    const char *       tcti = getenv("RNP_TEST_TPM_TCTI");
    bool               external = tcti && *tcti;
    TSS2_TCTI_CONTEXT *tcti_ctx = NULL;
    ESYS_CONTEXT *     esys = NULL;
    count = 0;
    if (external) {
        if (Tss2_TctiLdr_Initialize(tcti, &tcti_ctx) != TSS2_RC_SUCCESS) {
            ADD_FAILURE() << "failed to initialize TPM TCTI";
            return;
        }
        if (Esys_Initialize(&esys, tcti_ctx, NULL) != TSS2_RC_SUCCESS) {
            ADD_FAILURE() << "failed to initialize TPM ESAPI";
            Tss2_TctiLdr_Finalize(&tcti_ctx);
            return;
        }
    } else if (Esys_Initialize(&esys, NULL, NULL) != TSS2_RC_SUCCESS) {
        ADD_FAILURE() << "failed to initialize TPM ESAPI";
        return;
    }
    UINT32      property = TPM2_PERSISTENT_FIRST;
    TPMI_YES_NO more = TPM2_YES;
    while (more) {
        TPMS_CAPABILITY_DATA *cap = NULL;
        TSS2_RC               rc = Esys_GetCapability(esys,
                                        ESYS_TR_NONE,
                                        ESYS_TR_NONE,
                                        ESYS_TR_NONE,
                                        TPM2_CAP_HANDLES,
                                        property,
                                        64,
                                        &more,
                                        &cap);
        if ((rc != TSS2_RC_SUCCESS) || !cap) {
            ADD_FAILURE() << "TPM2_GetCapability failed: 0x" << std::hex << rc;
            break;
        }
        if (cap->capability != TPM2_CAP_HANDLES) {
            ADD_FAILURE() << "TPM returned an unexpected capability";
            Esys_Free(cap);
            break;
        }
        count += cap->data.handles.count;
        if (cap->data.handles.count) {
            property = cap->data.handles.handle[cap->data.handles.count - 1] + 1;
        } else {
            more = TPM2_NO;
        }
        Esys_Free(cap);
    }
    Esys_Finalize(&esys);
    if (external) {
        Tss2_TctiLdr_Finalize(&tcti_ctx);
    }
}

/* Extend PCR pcr with a SHA-256 value directly through the ESAPI, as an
 * external actor changing the platform state would. */
void
tpm_extend_pcr(uint32_t pcr, const std::string &data)
{
    const char *tcti = getenv("RNP_TEST_TPM_TCTI");
    assert_non_null(tcti);
    assert_int_equal(data.size(), 32);
    TSS2_TCTI_CONTEXT *tcti_ctx = NULL;
    ESYS_CONTEXT *     esys = NULL;
    assert_int_equal(Tss2_TctiLdr_Initialize(tcti, &tcti_ctx), TSS2_RC_SUCCESS);
    assert_int_equal(Esys_Initialize(&esys, tcti_ctx, NULL), TSS2_RC_SUCCESS);
    TPML_DIGEST_VALUES digests{};
    digests.count = 1;
    digests.digests[0].hashAlg = TPM2_ALG_SHA256;
    memcpy(digests.digests[0].digest.sha256, data.data(), data.size());
    TSS2_RC rc =
      Esys_PCR_Extend(esys, pcr, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &digests);
    assert_int_equal(rc, TSS2_RC_SUCCESS);
    Esys_Finalize(&esys);
    Tss2_TctiLdr_Finalize(&tcti_ctx);
}

} // namespace

TEST_F(rnp_tests, test_ffi_tpm_missing_tpm)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    assert_int_equal(rnp_ffi_set_tpm_tcti(NULL, NULL), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_ffi_set_tpm_tcti(ffi, "device:/nonexistent/rnp-tpm"),
                     RNP_ERROR_KEY_ON_TOKEN);

    rnp_key_handle_t key = NULL;
    assert_int_equal(rnp_generate_key_tpm(NULL, "uid", 2048, NULL, &key),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_generate_key_tpm(ffi, NULL, 2048, NULL, &key),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_generate_key_tpm(ffi, "uid", 2048, NULL, NULL),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_generate_key_tpm(ffi, "", 2048, NULL, &key),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_generate_key_tpm(ffi, "uid", 1024, NULL, &key),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_generate_key_tpm(ffi, "uid", 2048, NULL, &key),
                     RNP_ERROR_KEY_ON_TOKEN);
    assert_null(key);

    assert_int_equal(rnp_key_is_tpm(NULL, NULL), RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_key_get_tpm_info(NULL, NULL), RNP_ERROR_NULL_POINTER);

    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_tpm_sign_decrypt)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    if (!tpm_test_configure(ffi)) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable and RNP_TEST_TPM_TCTI is not set";
    }

    const std::string uid = "TPM test <tpm@rnp>";
    rnp_key_handle_t  key = NULL;
    rnp_result_t      ret = rnp_generate_key_tpm(ffi, uid.c_str(), 2048, tpm_auth_good, &key);
    if ((ret == RNP_ERROR_KEY_ON_TOKEN) && !getenv("RNP_TEST_TPM_TCTI")) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable";
    }
    assert_rnp_success(ret);
    assert_non_null(key);

    bool is_tpm = false;
    assert_rnp_success(rnp_key_is_tpm(key, &is_tpm));
    assert_true(is_tpm);
    assert_int_equal(rnp_key_is_tpm(key, NULL), RNP_ERROR_NULL_POINTER);
    bool on_token = true;
    assert_rnp_success(rnp_key_is_on_token(key, &on_token));
    assert_false(on_token);

    char *tinfo = NULL;
    assert_rnp_success(rnp_key_get_tpm_info(key, &tinfo));
    assert_non_null(tinfo);
    {
        auto jso = nlohmann::ordered_json::parse(tinfo);
        assert_string_equal(jso.at("protection").get<std::string>().c_str(), "TPM");
        assert_int_equal(jso.at("handle").get<std::string>().size(), 8);
        assert_int_equal(jso.at("parent").get<std::string>().size(), 8);
    }
    rnp_buffer_destroy(tinfo);
    assert_int_equal(rnp_key_get_tpm_info(key, NULL), RNP_ERROR_NULL_POINTER);

    char *ptype = NULL;
    assert_rnp_success(rnp_key_get_protection_type(key, &ptype));
    assert_string_equal(ptype, "TPM");
    rnp_buffer_destroy(ptype);

    char *fprint = NULL;
    assert_rnp_success(rnp_key_get_fprint(key, &fprint));
    assert_non_null(fprint);
    std::string fpr = fprint;
    rnp_buffer_destroy(fprint);

    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));

    /* sign and verify a detached signature with the TPM-backed key */
    const std::string    msg = "message signed by the TPM";
    std::vector<uint8_t> sig;
    assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
    assert_false(sig.empty());
    assert_rnp_success(tpm_verify_detached(ffi, msg, sig));
    const std::vector<uint8_t> good_sig = sig;

    /* the public key exports and verifies without touching the TPM */
    std::vector<uint8_t> pubdata;
    assert_rnp_success(tpm_export_key(key, RNP_KEY_EXPORT_PUBLIC, pubdata));
    assert_false(pubdata.empty());
    {
        rnp_ffi_t vffi = NULL;
        assert_rnp_success(rnp_ffi_create(&vffi, "GPG", "GPG"));
        assert_rnp_success(tpm_import_key(vffi, pubdata, RNP_LOAD_SAVE_PUBLIC_KEYS));
        assert_rnp_success(tpm_verify_detached(vffi, msg, sig));
        assert_rnp_success(rnp_ffi_destroy(vffi));
    }

    /* encryption to the public key and decryption through the TPM */
    assert_true(allow_legacy_encryption(ffi));
    const std::string    emsg = "message decrypted by the TPM";
    std::vector<uint8_t> ciphertext;
    assert_rnp_success(tpm_encrypt_memory(ffi, key, emsg, ciphertext));
    assert_false(ciphertext.empty());
    std::string plaintext;
    assert_rnp_success(tpm_decrypt_memory(ffi, ciphertext, plaintext));
    assert_string_equal(plaintext.c_str(), emsg.c_str());

    /* a hidden-recipient PKESK keeps TPM-backed keys on the serial path */
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 4));
    std::vector<uint8_t> hidden_ct = ciphertext;
    tpm_make_hidden(hidden_ct);
    tpm_decrypt_hidden(ffi, hidden_ct, emsg);

    /* a wrong auth value fails with RNP_ERROR_BAD_PASSWORD */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_bad));
    sig.clear();
    assert_int_equal(tpm_sign_detached(ffi, key, msg, sig), RNP_ERROR_BAD_PASSWORD);
    plaintext.clear();
    assert_int_equal(tpm_decrypt_memory(ffi, ciphertext, plaintext), RNP_ERROR_BAD_PASSWORD);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));

    /* export the secret key stub for reloading tests */
    std::vector<uint8_t> secdata;
    assert_rnp_success(tpm_export_key(key, RNP_KEY_EXPORT_SECRET, secdata));
    assert_false(secdata.empty());
    rnp_key_handle_destroy(key);

    /* a missing TPM fails with RNP_ERROR_KEY_ON_TOKEN while the public key
     * still verifies */
    {
        rnp_ffi_t bffi = NULL;
        assert_rnp_success(rnp_ffi_create(&bffi, "GPG", "GPG"));
        assert_rnp_success(tpm_import_key(bffi, pubdata, RNP_LOAD_SAVE_PUBLIC_KEYS));
        assert_rnp_success(tpm_import_key(bffi, secdata, RNP_LOAD_SAVE_SECRET_KEYS));
        assert_int_equal(rnp_ffi_set_tpm_tcti(bffi, "device:/nonexistent/rnp-tpm"),
                         RNP_ERROR_KEY_ON_TOKEN);
        /* the public part verifies without touching the TPM */
        assert_rnp_success(tpm_verify_detached(bffi, msg, good_sig));
        assert_rnp_success(rnp_ffi_set_pass_provider(
          bffi, ffi_string_password_provider, (void *) tpm_auth_good));
        rnp_key_handle_t bkey = NULL;
        assert_rnp_success(rnp_locate_key(bffi, "fingerprint", fpr.c_str(), &bkey));
        assert_non_null(bkey);
        std::vector<uint8_t> bsig;
        assert_int_equal(tpm_sign_detached(bffi, bkey, msg, bsig), RNP_ERROR_KEY_ON_TOKEN);
        plaintext.clear();
        assert_int_equal(tpm_decrypt_memory(bffi, ciphertext, plaintext),
                         RNP_ERROR_KEY_ON_TOKEN);
        rnp_key_handle_destroy(bkey);
        assert_rnp_success(rnp_ffi_destroy(bffi));
    }

    /* reload the exported stub with the TPM available again */
    {
        rnp_ffi_t sffi = NULL;
        assert_rnp_success(rnp_ffi_create(&sffi, "GPG", "GPG"));
        assert_true(tpm_test_configure(sffi));
        assert_rnp_success(tpm_import_key(sffi, pubdata, RNP_LOAD_SAVE_PUBLIC_KEYS));
        assert_rnp_success(tpm_import_key(sffi, secdata, RNP_LOAD_SAVE_SECRET_KEYS));
        assert_rnp_success(rnp_ffi_set_pass_provider(
          sffi, ffi_string_password_provider, (void *) tpm_auth_good));
        rnp_key_handle_t skey = NULL;
        assert_rnp_success(rnp_locate_key(sffi, "fingerprint", fpr.c_str(), &skey));
        assert_non_null(skey);
        bool s_is_tpm = false;
        assert_rnp_success(rnp_key_is_tpm(skey, &s_is_tpm));
        assert_true(s_is_tpm);
        std::vector<uint8_t> sig2;
        assert_rnp_success(tpm_sign_detached(sffi, skey, msg, sig2));
        assert_rnp_success(tpm_verify_detached(sffi, msg, sig2));
        plaintext.clear();
        assert_rnp_success(tpm_decrypt_memory(sffi, ciphertext, plaintext));
        assert_string_equal(plaintext.c_str(), emsg.c_str());
        rnp_key_handle_destroy(skey);
        assert_rnp_success(rnp_ffi_destroy(sffi));
    }

    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_tpm_argument_validation)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    const std::string uid = "TPM args <tpm-args@rnp>";
    rnp_key_handle_t  key = NULL;

    assert_int_equal(
      rnp_generate_key_tpm_ex(NULL, uid.c_str(), NULL, 0, NULL, NULL, NULL, &key),
      RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_generate_key_tpm_ex(ffi, NULL, NULL, 0, NULL, NULL, NULL, &key),
                     RNP_ERROR_NULL_POINTER);
    assert_int_equal(
      rnp_generate_key_tpm_ex(ffi, uid.c_str(), NULL, 0, NULL, NULL, NULL, NULL),
      RNP_ERROR_NULL_POINTER);
    assert_int_equal(rnp_generate_key_tpm_ex(ffi, "", NULL, 0, NULL, NULL, NULL, &key),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(
      rnp_generate_key_tpm_ex(ffi, uid.c_str(), "NOPE", 0, NULL, NULL, NULL, &key),
      RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(
      rnp_generate_key_tpm_ex(ffi, uid.c_str(), RNP_ALGNAME_ECDH, 0, NULL, NULL, NULL, &key),
      RNP_ERROR_NOT_SUPPORTED);
    assert_int_equal(
      rnp_generate_key_tpm_ex(ffi, uid.c_str(), RNP_ALGNAME_EDDSA, 0, NULL, NULL, NULL, &key),
      RNP_ERROR_NOT_SUPPORTED);
    assert_int_equal(
      rnp_generate_key_tpm_ex(ffi, uid.c_str(), RNP_ALGNAME_DSA, 0, NULL, NULL, NULL, &key),
      RNP_ERROR_NOT_SUPPORTED);

    /* RSA argument errors are reported before the TPM is accessed */
    assert_int_equal(
      rnp_generate_key_tpm_ex(ffi, uid.c_str(), RNP_ALGNAME_RSA, 1024, NULL, NULL, NULL, &key),
      RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(
      rnp_generate_key_tpm_ex(
        ffi, uid.c_str(), RNP_ALGNAME_RSA, 2048, "NIST P-256", NULL, NULL, &key),
      RNP_ERROR_BAD_PARAMETERS);

    /* ECC argument errors are reported before the TPM is accessed */
    assert_int_equal(rnp_generate_key_tpm_ex(
                       ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 2048, NULL, NULL, NULL, &key),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(
      rnp_generate_key_tpm_ex(
        ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 0, "bogus-curve", NULL, NULL, &key),
      RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(rnp_generate_key_tpm_ex(
                       ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 0, "NIST P-192", NULL, NULL, &key),
                     RNP_ERROR_BAD_PARAMETERS);
    assert_int_equal(
      rnp_generate_key_tpm_ex(
        ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 0, "brainpoolP256r1", NULL, NULL, &key),
      RNP_ERROR_NOT_SUPPORTED);
    assert_int_equal(rnp_generate_key_tpm_ex(
                       ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 0, "Curve25519", NULL, NULL, &key),
                     RNP_ERROR_NOT_SUPPORTED);
    assert_int_equal(rnp_generate_key_tpm_ex(
                       ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 0, "Ed25519", NULL, NULL, &key),
                     RNP_ERROR_NOT_SUPPORTED);

    /* invalid policy configurations are rejected before the TPM is accessed */
    const char *bad_policies[] = {
      "{",
      "[]",
      "{}",
      "{\"steps\":[]}",
      "{\"steps\":[{\"type\":\"nope\"}]}",
      "{\"steps\":[{\"type\":\"command-code\"}]}",
      "{\"steps\":[{\"type\":\"command-code\",\"command\":\"nope\"}]}",
      "{\"steps\":[{\"type\":\"pcr\"}]}",
      "{\"steps\":[{\"type\":\"pcr\",\"pcr\":24}]}",
      "{\"steps\":[{\"type\":\"pcr\",\"pcr\":-1}]}",
      "{\"steps\":[{\"type\":\"pcr\",\"pcr\":16,\"hash\":\"md5\"}]}",
      "{\"steps\":[{\"type\":\"pcr\",\"pcr\":16,\"digest\":\"00\"}]}",
      "{\"steps\":[{\"type\":\"pcr\",\"pcr\":16,\"digest\":\"zz\"}]}",
      "{\"steps\":[{\"type\":\"auth-value\",\"extra\":1}]}",
      "{\"steps\":[{\"type\":\"auth-value\"}],\"extra\":1}",
      "{\"steps\":[{\"type\":\"auth-value\"}]",
    };
    for (const char *policy : bad_policies) {
        assert_int_equal(rnp_generate_key_tpm_ex(
                           ffi, uid.c_str(), RNP_ALGNAME_RSA, 2048, NULL, NULL, policy, &key),
                         RNP_ERROR_BAD_PARAMETERS);
        assert_int_equal(rnp_generate_key_tpm_ex(
                           ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 0, NULL, NULL, policy, &key),
                         RNP_ERROR_BAD_PARAMETERS);
    }
    assert_null(key);

    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_tpm_keygen_policy)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    char *      err = NULL;
    const char *policy = "{\"version\":2,\"rules\":["
                         "{\"type\":\"public-key\",\"algorithm\":\"RSA\",\"action\":"
                         "\"generate-key\",\"verdict\":\"deny\"},"
                         "{\"type\":\"public-key\",\"algorithm\":\"ECDSA\",\"action\":"
                         "\"generate-key\",\"verdict\":\"deny\"}]}";
    assert_rnp_success(rnp_load_security_policy_json(
      ffi, policy, RNP_SECURITY_ORIGIN_ADMIN_SET, "test-policy", &err));
    assert_null(err);

    /* The GenerateKey policy is evaluated before the TPM is accessed. */
    const std::string uid = "TPM policy <tpm-policy@rnp>";
    rnp_key_handle_t  key = NULL;
    assert_int_equal(
      rnp_generate_key_tpm_ex(ffi, uid.c_str(), RNP_ALGNAME_RSA, 2048, NULL, NULL, NULL, &key),
      RNP_ERROR_DEPRECATED_ALGORITHM);
    assert_int_equal(rnp_generate_key_tpm_ex(
                       ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 0, "NIST P-256", NULL, NULL, &key),
                     RNP_ERROR_DEPRECATED_ALGORITHM);
    assert_null(key);

    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_tpm_ec_sign_decrypt)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    if (!tpm_test_configure(ffi)) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable and RNP_TEST_TPM_TCTI is not set";
    }

    const std::string uid = "TPM ECDSA test <tpm-ec@rnp>";
    rnp_key_handle_t  key = NULL;
    rnp_result_t      ret = rnp_generate_key_tpm_ex(
      ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 0, "NIST P-256", tpm_auth_good, NULL, &key);
    if ((ret == RNP_ERROR_KEY_ON_TOKEN) && !getenv("RNP_TEST_TPM_TCTI")) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable";
    }
    assert_rnp_success(ret);
    assert_non_null(key);

    assert_string_equal(tpm_key_string(key, rnp_key_get_alg).c_str(), "ECDSA");
    assert_string_equal(tpm_key_string(key, rnp_key_get_curve).c_str(), "NIST P-256");
    bool is_tpm = false;
    assert_rnp_success(rnp_key_is_tpm(key, &is_tpm));
    assert_true(is_tpm);
    assert_string_equal(tpm_key_string(key, rnp_key_get_protection_type).c_str(), "TPM");

    char *tinfo = NULL;
    assert_rnp_success(rnp_key_get_tpm_info(key, &tinfo));
    assert_non_null(tinfo);
    std::string parent_hex;
    std::string handle_hex;
    {
        auto jso = nlohmann::ordered_json::parse(tinfo);
        assert_string_equal(jso.at("protection").get<std::string>().c_str(), "TPM");
        assert_string_equal(jso.at("authorization").get<std::string>().c_str(), "user");
        assert_false(jso.contains("policy"));
        parent_hex = jso.at("parent").get<std::string>();
        handle_hex = jso.at("handle").get<std::string>();
        assert_int_equal(parent_hex.size(), 8);
        assert_int_equal(handle_hex.size(), 8);
    }
    rnp_buffer_destroy(tinfo);

    /* the ECDH encryption subkey is TPM-backed under the same storage parent */
    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    assert_non_null(sub);
    bool sub_is_tpm = false;
    assert_rnp_success(rnp_key_is_tpm(sub, &sub_is_tpm));
    assert_true(sub_is_tpm);
    assert_string_equal(tpm_key_string(sub, rnp_key_get_alg).c_str(), "ECDH");
    assert_string_equal(tpm_key_string(sub, rnp_key_get_curve).c_str(), "NIST P-256");
    char *subinfo = NULL;
    assert_rnp_success(rnp_key_get_tpm_info(sub, &subinfo));
    assert_non_null(subinfo);
    {
        auto jso = nlohmann::ordered_json::parse(subinfo);
        assert_string_equal(jso.at("authorization").get<std::string>().c_str(), "user");
        assert_string_equal(jso.at("parent").get<std::string>().c_str(), parent_hex.c_str());
        assert_false(jso.at("handle").get<std::string>() == handle_hex);
    }
    rnp_buffer_destroy(subinfo);

    /* the secret material cannot be re-protected locally */
    assert_int_equal(rnp_key_unlock(key, tpm_auth_good), RNP_ERROR_KEY_ON_TOKEN);
    assert_int_equal(rnp_key_unprotect(key, tpm_auth_good), RNP_ERROR_KEY_ON_TOKEN);
    assert_int_equal(rnp_key_protect(key, tpm_auth_good, NULL, NULL, NULL, 0),
                     RNP_ERROR_KEY_ON_TOKEN);

    char *fprint = NULL;
    assert_rnp_success(rnp_key_get_fprint(key, &fprint));
    assert_non_null(fprint);
    std::string fpr = fprint;
    rnp_buffer_destroy(fprint);

    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));

    const std::string    msg = "message signed by the TPM ECDSA key";
    std::vector<uint8_t> sig;
    assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
    assert_false(sig.empty());
    assert_rnp_success(tpm_verify_detached(ffi, msg, sig));
    const std::vector<uint8_t> good_sig = sig;

    /* TPM 2.0 has no SHA-3 support */
    sig.clear();
    assert_int_equal(tpm_sign_detached(ffi, key, msg, sig, "SHA3-256"),
                     RNP_ERROR_NOT_SUPPORTED);

    /* the public key exports and verifies without touching the TPM */
    std::vector<uint8_t> pubdata;
    assert_rnp_success(tpm_export_key(key, RNP_KEY_EXPORT_PUBLIC, pubdata));
    assert_false(pubdata.empty());
    {
        rnp_ffi_t vffi = NULL;
        assert_rnp_success(rnp_ffi_create(&vffi, "GPG", "GPG"));
        assert_rnp_success(tpm_import_key(vffi, pubdata, RNP_LOAD_SAVE_PUBLIC_KEYS));
        assert_rnp_success(tpm_verify_detached(vffi, msg, good_sig));
        rnp_key_handle_t vkey = NULL;
        assert_rnp_success(rnp_locate_key(vffi, "fingerprint", fpr.c_str(), &vkey));
        assert_non_null(vkey);
        bool valid = false;
        assert_rnp_success(rnp_key_is_valid(vkey, &valid));
        assert_true(valid);
        assert_rnp_success(rnp_key_validate_material(vkey, &valid));
        assert_true(valid);
        rnp_key_handle_destroy(vkey);
        assert_rnp_success(rnp_ffi_destroy(vffi));
    }

    /* encryption to the ECDSA key selects the ECDH subkey and decrypts in the TPM */
    assert_true(allow_legacy_encryption(ffi));
    const std::string    emsg = "message decrypted by the TPM ECDH key";
    std::vector<uint8_t> ciphertext;
    assert_rnp_success(tpm_encrypt_memory(ffi, key, emsg, ciphertext));
    assert_false(ciphertext.empty());
    std::string plaintext;
    assert_rnp_success(tpm_decrypt_memory(ffi, ciphertext, plaintext));
    assert_string_equal(plaintext.c_str(), emsg.c_str());

    /* a hidden-recipient PKESK keeps TPM-backed keys on the serial path */
    assert_rnp_success(rnp_ffi_set_max_threads(ffi, 4));
    std::vector<uint8_t> hidden_ct = ciphertext;
    tpm_make_hidden(hidden_ct);
    tpm_decrypt_hidden(ffi, hidden_ct, emsg);

    /* a wrong auth value fails with RNP_ERROR_BAD_PASSWORD */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_bad));
    sig.clear();
    assert_int_equal(tpm_sign_detached(ffi, key, msg, sig), RNP_ERROR_BAD_PASSWORD);
    plaintext.clear();
    assert_int_equal(tpm_decrypt_memory(ffi, ciphertext, plaintext), RNP_ERROR_BAD_PASSWORD);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));

    std::vector<uint8_t> secdata;
    std::vector<uint8_t> subsecdata;
    assert_rnp_success(tpm_export_key(key, RNP_KEY_EXPORT_SECRET, secdata));
    assert_rnp_success(tpm_export_key(sub, RNP_KEY_EXPORT_SECRET, subsecdata));
    assert_false(secdata.empty());
    assert_false(subsecdata.empty());
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);

    /* a missing TPM fails with RNP_ERROR_KEY_ON_TOKEN while the public key
     * still verifies */
    {
        rnp_ffi_t bffi = NULL;
        assert_rnp_success(rnp_ffi_create(&bffi, "GPG", "GPG"));
        assert_rnp_success(tpm_import_key(bffi, pubdata, RNP_LOAD_SAVE_PUBLIC_KEYS));
        assert_rnp_success(tpm_import_key(bffi, secdata, RNP_LOAD_SAVE_SECRET_KEYS));
        assert_rnp_success(tpm_import_key(bffi, subsecdata, RNP_LOAD_SAVE_SECRET_KEYS));
        assert_int_equal(rnp_ffi_set_tpm_tcti(bffi, "device:/nonexistent/rnp-tpm"),
                         RNP_ERROR_KEY_ON_TOKEN);
        assert_rnp_success(tpm_verify_detached(bffi, msg, good_sig));
        assert_rnp_success(rnp_ffi_set_pass_provider(
          bffi, ffi_string_password_provider, (void *) tpm_auth_good));
        rnp_key_handle_t bkey = NULL;
        assert_rnp_success(rnp_locate_key(bffi, "fingerprint", fpr.c_str(), &bkey));
        assert_non_null(bkey);
        std::vector<uint8_t> bsig;
        assert_int_equal(tpm_sign_detached(bffi, bkey, msg, bsig), RNP_ERROR_KEY_ON_TOKEN);
        plaintext.clear();
        assert_int_equal(tpm_decrypt_memory(bffi, ciphertext, plaintext),
                         RNP_ERROR_KEY_ON_TOKEN);
        rnp_key_handle_destroy(bkey);
        assert_rnp_success(rnp_ffi_destroy(bffi));
    }

    /* reload the exported ECDSA and ECDH stubs with the TPM available again */
    {
        rnp_ffi_t sffi = NULL;
        assert_rnp_success(rnp_ffi_create(&sffi, "GPG", "GPG"));
        assert_true(tpm_test_configure(sffi));
        assert_rnp_success(tpm_import_key(sffi, pubdata, RNP_LOAD_SAVE_PUBLIC_KEYS));
        assert_rnp_success(tpm_import_key(sffi, secdata, RNP_LOAD_SAVE_SECRET_KEYS));
        assert_rnp_success(tpm_import_key(sffi, subsecdata, RNP_LOAD_SAVE_SECRET_KEYS));
        assert_rnp_success(rnp_ffi_set_pass_provider(
          sffi, ffi_string_password_provider, (void *) tpm_auth_good));
        rnp_key_handle_t skey = NULL;
        assert_rnp_success(rnp_locate_key(sffi, "fingerprint", fpr.c_str(), &skey));
        assert_non_null(skey);
        bool s_is_tpm = false;
        assert_rnp_success(rnp_key_is_tpm(skey, &s_is_tpm));
        assert_true(s_is_tpm);
        assert_string_equal(tpm_key_string(skey, rnp_key_get_alg).c_str(), "ECDSA");
        std::vector<uint8_t> sig2;
        assert_rnp_success(tpm_sign_detached(sffi, skey, msg, sig2));
        assert_rnp_success(tpm_verify_detached(sffi, msg, sig2));
        plaintext.clear();
        assert_rnp_success(tpm_decrypt_memory(sffi, ciphertext, plaintext));
        assert_string_equal(plaintext.c_str(), emsg.c_str());
        rnp_key_handle_destroy(skey);
        assert_rnp_success(rnp_ffi_destroy(sffi));
    }

    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_tpm_ec_curves)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    if (!tpm_test_configure(ffi)) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable and RNP_TEST_TPM_TCTI is not set";
    }
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));
    assert_true(allow_legacy_encryption(ffi));

    const char *curves[] = {"NIST P-256", "NIST P-384", "NIST P-521"};
    for (const char *curve : curves) {
        std::string      uid = std::string("TPM ") + curve + " <tpm-curve@rnp>";
        rnp_key_handle_t key = NULL;
        rnp_result_t     ret = rnp_generate_key_tpm_ex(
          ffi, uid.c_str(), RNP_ALGNAME_ECDSA, 0, curve, tpm_auth_good, NULL, &key);
        if ((ret == RNP_ERROR_KEY_ON_TOKEN) && !getenv("RNP_TEST_TPM_TCTI")) {
            rnp_ffi_destroy(ffi);
            GTEST_SKIP() << "No TPM reachable";
        }
        assert_rnp_success(ret);
        assert_non_null(key);
        assert_string_equal(tpm_key_string(key, rnp_key_get_curve).c_str(), curve);

        const std::string    msg = std::string("signed on ") + curve;
        std::vector<uint8_t> sig;
        assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
        assert_rnp_success(tpm_verify_detached(ffi, msg, sig));

        const std::string    emsg = std::string("encrypted on ") + curve;
        std::vector<uint8_t> ciphertext;
        assert_rnp_success(tpm_encrypt_memory(ffi, key, emsg, ciphertext));
        std::string plaintext;
        assert_rnp_success(tpm_decrypt_memory(ffi, ciphertext, plaintext));
        assert_string_equal(plaintext.c_str(), emsg.c_str());
        rnp_key_handle_destroy(key);
    }

    /* the default ECDSA curve is NIST P-256 */
    rnp_key_handle_t key = NULL;
    assert_rnp_success(rnp_generate_key_tpm_ex(ffi,
                                               "TPM default <tpm-defcurve@rnp>",
                                               RNP_ALGNAME_ECDSA,
                                               0,
                                               NULL,
                                               tpm_auth_good,
                                               NULL,
                                               &key));
    assert_string_equal(tpm_key_string(key, rnp_key_get_curve).c_str(), "NIST P-256");
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_tpm_policy_auth)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    if (!tpm_test_configure(ffi)) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable and RNP_TEST_TPM_TCTI is not set";
    }
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));
    assert_true(allow_legacy_encryption(ffi));

    const std::string uid = "TPM policy auth <tpm-policy@rnp>";
    const char *      pol_auth = R"({"steps":[{"type":"auth-value"}]})";
    rnp_key_handle_t  key = NULL;
    rnp_result_t      ret = rnp_generate_key_tpm_ex(
      ffi, uid.c_str(), RNP_ALGNAME_RSA, 2048, NULL, tpm_auth_good, pol_auth, &key);
    if ((ret == RNP_ERROR_KEY_ON_TOKEN) && !getenv("RNP_TEST_TPM_TCTI")) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable";
    }
    assert_rnp_success(ret);
    assert_non_null(key);

    char *tinfo = NULL;
    assert_rnp_success(rnp_key_get_tpm_info(key, &tinfo));
    assert_non_null(tinfo);
    {
        auto jso = nlohmann::ordered_json::parse(tinfo);
        assert_string_equal(jso.at("protection").get<std::string>().c_str(), "TPM");
        assert_string_equal(jso.at("authorization").get<std::string>().c_str(), "policy");
        assert_string_equal(
          jso.at("policy").at("steps").at(0).at("type").get<std::string>().c_str(),
          "auth-value");
    }
    rnp_buffer_destroy(tinfo);

    char *fprint = NULL;
    assert_rnp_success(rnp_key_get_fprint(key, &fprint));
    assert_non_null(fprint);
    std::string fpr = fprint;
    rnp_buffer_destroy(fprint);

    const std::string    msg = "message signed with a policy session";
    std::vector<uint8_t> sig;
    assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
    assert_rnp_success(tpm_verify_detached(ffi, msg, sig));

    const std::string    emsg = "message decrypted with a policy session";
    std::vector<uint8_t> ciphertext;
    assert_rnp_success(tpm_encrypt_memory(ffi, key, emsg, ciphertext));
    std::string plaintext;
    assert_rnp_success(tpm_decrypt_memory(ffi, ciphertext, plaintext));
    assert_string_equal(plaintext.c_str(), emsg.c_str());

    /* failed policy authorizations must flush their sessions */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_bad));
    for (int i = 0; i < 8; i++) {
        sig.clear();
        assert_int_equal(tpm_sign_detached(ffi, key, msg, sig), RNP_ERROR_BAD_PASSWORD);
        plaintext.clear();
        assert_int_equal(tpm_decrypt_memory(ffi, ciphertext, plaintext),
                         RNP_ERROR_BAD_PASSWORD);
    }
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));
    sig.clear();
    assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
    assert_rnp_success(tpm_verify_detached(ffi, msg, sig));

    /* the policy configuration is stored in the stub and survives reload */
    std::vector<uint8_t> pubdata;
    std::vector<uint8_t> secdata;
    assert_rnp_success(tpm_export_key(key, RNP_KEY_EXPORT_PUBLIC, pubdata));
    assert_rnp_success(tpm_export_key(key, RNP_KEY_EXPORT_SECRET, secdata));
    rnp_key_handle_destroy(key);
    {
        rnp_ffi_t sffi = NULL;
        assert_rnp_success(rnp_ffi_create(&sffi, "GPG", "GPG"));
        assert_true(tpm_test_configure(sffi));
        assert_rnp_success(tpm_import_key(sffi, pubdata, RNP_LOAD_SAVE_PUBLIC_KEYS));
        assert_rnp_success(tpm_import_key(sffi, secdata, RNP_LOAD_SAVE_SECRET_KEYS));
        assert_rnp_success(rnp_ffi_set_pass_provider(
          sffi, ffi_string_password_provider, (void *) tpm_auth_good));
        rnp_key_handle_t skey = NULL;
        assert_rnp_success(rnp_locate_key(sffi, "fingerprint", fpr.c_str(), &skey));
        assert_non_null(skey);
        char *sinfo = NULL;
        assert_rnp_success(rnp_key_get_tpm_info(skey, &sinfo));
        assert_non_null(sinfo);
        {
            auto jso = nlohmann::ordered_json::parse(sinfo);
            assert_string_equal(jso.at("authorization").get<std::string>().c_str(), "policy");
            assert_string_equal(
              jso.at("policy").at("steps").at(0).at("type").get<std::string>().c_str(),
              "auth-value");
        }
        rnp_buffer_destroy(sinfo);
        std::vector<uint8_t> sig2;
        assert_rnp_success(tpm_sign_detached(sffi, skey, msg, sig2));
        assert_rnp_success(tpm_verify_detached(sffi, msg, sig2));
        plaintext.clear();
        assert_rnp_success(tpm_decrypt_memory(sffi, ciphertext, plaintext));
        assert_string_equal(plaintext.c_str(), emsg.c_str());
        rnp_key_handle_destroy(skey);
        assert_rnp_success(rnp_ffi_destroy(sffi));
    }

    /* PolicyPassword: the auth value is supplied as a policy password */
    const char *pol_password = R"({"steps":[{"type":"password"}]})";
    key = NULL;
    assert_rnp_success(rnp_generate_key_tpm_ex(ffi,
                                               "TPM policy password <tpm-policy@rnp>",
                                               RNP_ALGNAME_RSA,
                                               2048,
                                               NULL,
                                               tpm_auth_good,
                                               pol_password,
                                               &key));
    assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
    assert_rnp_success(tpm_verify_detached(ffi, msg, sig));
    ciphertext.clear();
    assert_rnp_success(tpm_encrypt_memory(ffi, key, emsg, ciphertext));
    plaintext.clear();
    assert_rnp_success(tpm_decrypt_memory(ffi, ciphertext, plaintext));
    assert_string_equal(plaintext.c_str(), emsg.c_str());
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_bad));
    sig.clear();
    assert_int_equal(tpm_sign_detached(ffi, key, msg, sig), RNP_ERROR_BAD_PASSWORD);
    plaintext.clear();
    assert_int_equal(tpm_decrypt_memory(ffi, ciphertext, plaintext), RNP_ERROR_BAD_PASSWORD);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));
    rnp_key_handle_destroy(key);

    /* PolicyCommandCode: a key restricted to signing can sign but not decrypt */
    const char *pol_sign = R"({"steps":[{"type":"command-code","command":"sign"}]})";
    key = NULL;
    assert_rnp_success(rnp_generate_key_tpm_ex(ffi,
                                               "TPM policy sign <tpm-policy@rnp>",
                                               RNP_ALGNAME_RSA,
                                               2048,
                                               NULL,
                                               tpm_auth_good,
                                               pol_sign,
                                               &key));
    /* the command-code policy does not require the auth value */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_bad));
    sig.clear();
    assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
    assert_rnp_success(tpm_verify_detached(ffi, msg, sig));
    ciphertext.clear();
    assert_rnp_success(tpm_encrypt_memory(ffi, key, emsg, ciphertext));
    plaintext.clear();
    assert_int_equal(tpm_decrypt_memory(ffi, ciphertext, plaintext), RNP_ERROR_BAD_PASSWORD);
    rnp_key_handle_destroy(key);

    /* a decrypt-only command policy cannot certify the primary key, and the
     * TPM key objects created for the failed key are released */
    size_t handles_before = 0;
    size_t handles_after = 0;
    tpm_count_persistent_handles(handles_before);
    const char *pol_dec = R"({"steps":[{"type":"command-code","command":"rsa-decrypt"}]})";
    rnp_key_handle_t failkey = NULL;
    assert_int_equal(rnp_generate_key_tpm_ex(ffi,
                                             "TPM policy decrypt <tpm-policy@rnp>",
                                             RNP_ALGNAME_RSA,
                                             2048,
                                             NULL,
                                             tpm_auth_good,
                                             pol_dec,
                                             &failkey),
                     RNP_ERROR_BAD_PASSWORD);
    assert_null(failkey);
    tpm_count_persistent_handles(handles_after);
    assert_int_equal(handles_after, handles_before);

    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_tpm_policy_pcr)
{
    const char *tcti = getenv("RNP_TEST_TPM_TCTI");
    if (!tcti || !*tcti) {
        GTEST_SKIP() << "The PCR policy test requires RNP_TEST_TPM_TCTI";
    }
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    if (!tpm_test_configure(ffi)) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable";
    }
    assert_true(allow_legacy_encryption(ffi));

    /* A PCR-only policy needs no password provider at all. */
    const char *     pol_pcr = R"({"steps":[{"type":"pcr","hash":"sha256","pcr":16}]})";
    rnp_key_handle_t key = NULL;
    rnp_result_t     ret = rnp_generate_key_tpm_ex(ffi,
                                               "TPM policy pcr <tpm-policy@rnp>",
                                               RNP_ALGNAME_RSA,
                                               2048,
                                               NULL,
                                               NULL,
                                               pol_pcr,
                                               &key);
    assert_rnp_success(ret);
    assert_non_null(key);
    const std::string    msg = "message signed under a PCR policy";
    std::vector<uint8_t> sig;
    assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
    assert_rnp_success(tpm_verify_detached(ffi, msg, sig));
    const std::string    emsg = "message decrypted under a PCR policy";
    std::vector<uint8_t> ciphertext;
    assert_rnp_success(tpm_encrypt_memory(ffi, key, emsg, ciphertext));
    std::string plaintext;
    assert_rnp_success(tpm_decrypt_memory(ffi, ciphertext, plaintext));
    assert_string_equal(plaintext.c_str(), emsg.c_str());

    /* changing the bound PCR invalidates the policy */
    tpm_extend_pcr(16, std::string(32, 'A'));
    sig.clear();
    assert_int_equal(tpm_sign_detached(ffi, key, msg, sig), RNP_ERROR_BAD_PASSWORD);
    plaintext.clear();
    assert_int_equal(tpm_decrypt_memory(ffi, ciphertext, plaintext), RNP_ERROR_BAD_PASSWORD);
    rnp_key_handle_destroy(key);

    /* PCR binding combined with the key auth value */
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));
    const char *pol_pcr_auth =
      R"({"steps":[{"type":"pcr","hash":"sha256","pcr":16},{"type":"auth-value"}]})";
    key = NULL;
    ret = rnp_generate_key_tpm_ex(ffi,
                                  "TPM policy pcr auth <tpm-policy@rnp>",
                                  RNP_ALGNAME_RSA,
                                  2048,
                                  NULL,
                                  tpm_auth_good,
                                  pol_pcr_auth,
                                  &key);
    assert_rnp_success(ret);
    assert_non_null(key);
    assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
    assert_rnp_success(tpm_verify_detached(ffi, msg, sig));
    ciphertext.clear();
    assert_rnp_success(tpm_encrypt_memory(ffi, key, emsg, ciphertext));
    plaintext.clear();
    assert_rnp_success(tpm_decrypt_memory(ffi, ciphertext, plaintext));
    assert_string_equal(plaintext.c_str(), emsg.c_str());
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_bad));
    sig.clear();
    assert_int_equal(tpm_sign_detached(ffi, key, msg, sig), RNP_ERROR_BAD_PASSWORD);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));
    tpm_extend_pcr(16, std::string(32, 'B'));
    sig.clear();
    assert_int_equal(tpm_sign_detached(ffi, key, msg, sig), RNP_ERROR_BAD_PASSWORD);
    plaintext.clear();
    assert_int_equal(tpm_decrypt_memory(ffi, ciphertext, plaintext), RNP_ERROR_BAD_PASSWORD);
    rnp_key_handle_destroy(key);

    /* an explicit PCR digest that does not match the current PCR value fails
     * policy authorization during key certification */
    size_t handles_before = 0;
    size_t handles_after = 0;
    tpm_count_persistent_handles(handles_before);
    const char *pol_bad_digest =
      R"({"steps":[{"type":"pcr","hash":"sha256","pcr":16,"digest":"0000000000000000000000000000000000000000000000000000000000000000"}]})";
    rnp_key_handle_t failkey = NULL;
    assert_int_equal(rnp_generate_key_tpm_ex(ffi,
                                             "TPM policy bad pcr <tpm-policy@rnp>",
                                             RNP_ALGNAME_RSA,
                                             2048,
                                             NULL,
                                             NULL,
                                             pol_bad_digest,
                                             &failkey),
                     RNP_ERROR_BAD_PASSWORD);
    assert_null(failkey);
    tpm_count_persistent_handles(handles_after);
    assert_int_equal(handles_after, handles_before);
    assert_rnp_success(rnp_ffi_destroy(ffi));
}

TEST_F(rnp_tests, test_ffi_tpm_policy_ec)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    if (!tpm_test_configure(ffi)) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable and RNP_TEST_TPM_TCTI is not set";
    }
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));
    assert_true(allow_legacy_encryption(ffi));

    const char *     pol_auth = R"({"steps":[{"type":"auth-value"}]})";
    rnp_key_handle_t key = NULL;
    rnp_result_t     ret = rnp_generate_key_tpm_ex(ffi,
                                               "TPM policy ECDSA <tpm-policy@rnp>",
                                               RNP_ALGNAME_ECDSA,
                                               0,
                                               "NIST P-256",
                                               tpm_auth_good,
                                               pol_auth,
                                               &key);
    if ((ret == RNP_ERROR_KEY_ON_TOKEN) && !getenv("RNP_TEST_TPM_TCTI")) {
        rnp_ffi_destroy(ffi);
        GTEST_SKIP() << "No TPM reachable";
    }
    assert_rnp_success(ret);
    assert_non_null(key);

    rnp_key_handle_t sub = NULL;
    assert_rnp_success(rnp_key_get_subkey_at(key, 0, &sub));
    assert_non_null(sub);
    char *subinfo = NULL;
    assert_rnp_success(rnp_key_get_tpm_info(sub, &subinfo));
    assert_non_null(subinfo);
    {
        auto jso = nlohmann::ordered_json::parse(subinfo);
        assert_string_equal(jso.at("authorization").get<std::string>().c_str(), "policy");
        assert_string_equal(
          jso.at("policy").at("steps").at(0).at("type").get<std::string>().c_str(),
          "auth-value");
    }
    rnp_buffer_destroy(subinfo);

    const std::string    msg = "message signed by a policy ECDSA key";
    std::vector<uint8_t> sig;
    assert_rnp_success(tpm_sign_detached(ffi, key, msg, sig));
    assert_rnp_success(tpm_verify_detached(ffi, msg, sig));
    const std::string    emsg = "message decrypted by a policy ECDH subkey";
    std::vector<uint8_t> ciphertext;
    assert_rnp_success(tpm_encrypt_memory(ffi, key, emsg, ciphertext));
    std::string plaintext;
    assert_rnp_success(tpm_decrypt_memory(ffi, ciphertext, plaintext));
    assert_string_equal(plaintext.c_str(), emsg.c_str());

    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_bad));
    sig.clear();
    assert_int_equal(tpm_sign_detached(ffi, key, msg, sig), RNP_ERROR_BAD_PASSWORD);
    plaintext.clear();
    assert_int_equal(tpm_decrypt_memory(ffi, ciphertext, plaintext), RNP_ERROR_BAD_PASSWORD);
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) tpm_auth_good));
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(key);
    assert_rnp_success(rnp_ffi_destroy(ffi));
}
