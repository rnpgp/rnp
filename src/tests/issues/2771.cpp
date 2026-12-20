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
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "../rnp_tests.h"
#include "../support.h"
#include <algorithm>
#include <librepgp/stream-ctx.h>
#include "key.hpp"
#include "ffi-priv-types.h"

/* Issue #2771: canonical text signatures must convert only LF and CRLF line
 * endings to CRLF. Extra CRs before LF, lone CRs and a trailing CR at EOF are
 * content and must not be stripped.
 */

static void
issue2771_init_ffi(rnp_ffi_t &ffi)
{
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(
      load_keys_gpg(ffi, "data/keyrings/1/pubring.gpg", "data/keyrings/1/secring.gpg"));
    assert_rnp_success(
      rnp_ffi_set_pass_provider(ffi, ffi_string_password_provider, (void *) "password"));
}

static void
sign_text_detached(rnp_ffi_t             ffi,
                   rnp_key_handle_t      signer,
                   const std::string &   msg,
                   std::vector<uint8_t> &sig)
{
    rnp_input_t   in = NULL;
    rnp_output_t  out = NULL;
    rnp_op_sign_t op = NULL;
    uint8_t *     buf = NULL;
    size_t        len = 0;
    assert_rnp_success(
      rnp_input_from_memory(&in, (const uint8_t *) msg.data(), msg.size(), true));
    assert_rnp_success(rnp_output_to_memory(&out, 0));
    assert_rnp_success(rnp_op_sign_detached_create(&op, ffi, in, out));
    assert_rnp_success(rnp_op_sign_set_text(op, true));
    assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
    assert_rnp_success(rnp_op_sign_add_signature(op, signer, NULL));
    assert_rnp_success(rnp_op_sign_execute(op));
    assert_rnp_success(rnp_output_memory_get_buf(out, &buf, &len, true));
    sig.assign(buf, buf + len);
    rnp_buffer_destroy(buf);
    rnp_op_sign_destroy(op);
    rnp_input_destroy(in);
    rnp_output_destroy(out);
}

static rnp_result_t
verify_text_detached(rnp_ffi_t ffi, const std::string &msg, const std::vector<uint8_t> &sig)
{
    rnp_input_t     in = NULL;
    rnp_input_t     sig_in = NULL;
    rnp_op_verify_t verify = NULL;
    rnp_result_t    ret = RNP_ERROR_BAD_STATE;
    if (!rnp_input_from_memory(&in, (const uint8_t *) msg.data(), msg.size(), true) &&
        !rnp_input_from_memory(&sig_in, sig.data(), sig.size(), true) &&
        !rnp_op_verify_detached_create(&verify, ffi, in, sig_in)) {
        ret = rnp_op_verify_execute(verify);
    }
    if (verify) {
        rnp_op_verify_destroy(verify);
    }
    if (in) {
        rnp_input_destroy(in);
    }
    if (sig_in) {
        rnp_input_destroy(sig_in);
    }
    return ret;
}

static void
sign_text_attached(rnp_ffi_t             ffi,
                   rnp_key_handle_t      signer,
                   const std::string &   msg,
                   std::vector<uint8_t> &signed_msg)
{
    rnp_input_t   in = NULL;
    rnp_output_t  out = NULL;
    rnp_op_sign_t op = NULL;
    uint8_t *     buf = NULL;
    size_t        len = 0;
    assert_rnp_success(
      rnp_input_from_memory(&in, (const uint8_t *) msg.data(), msg.size(), true));
    assert_rnp_success(rnp_output_to_memory(&out, 0));
    assert_rnp_success(rnp_op_sign_create(&op, ffi, in, out));
    assert_rnp_success(rnp_op_sign_set_text(op, true));
    assert_rnp_success(rnp_op_sign_set_hash(op, "SHA256"));
    assert_rnp_success(rnp_op_sign_add_signature(op, signer, NULL));
    assert_rnp_success(rnp_op_sign_execute(op));
    assert_rnp_success(rnp_output_memory_get_buf(out, &buf, &len, true));
    signed_msg.assign(buf, buf + len);
    rnp_buffer_destroy(buf);
    rnp_op_sign_destroy(op);
    rnp_input_destroy(in);
    rnp_output_destroy(out);
}

static rnp_result_t
verify_attached(rnp_ffi_t ffi, const std::vector<uint8_t> &signed_msg)
{
    rnp_input_t     in = NULL;
    rnp_output_t    out = NULL;
    rnp_op_verify_t verify = NULL;
    rnp_result_t    ret = RNP_ERROR_BAD_STATE;
    if (!rnp_input_from_memory(&in, signed_msg.data(), signed_msg.size(), true) &&
        !rnp_output_to_memory(&out, 0) && !rnp_op_verify_create(&verify, ffi, in, out)) {
        ret = rnp_op_verify_execute(verify);
    }
    if (verify) {
        rnp_op_verify_destroy(verify);
    }
    if (in) {
        rnp_input_destroy(in);
    }
    if (out) {
        rnp_output_destroy(out);
    }
    return ret;
}

TEST_F(rnp_tests, test_issue_2771_text_cr_canonicalization)
{
    rnp_ffi_t ffi = NULL;
    issue2771_init_ffi(ffi);
    rnp_key_handle_t signer = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "userid", "key0-uid2", &signer));
    assert_non_null(signer);

    auto check_distinct = [&](const std::string &a, const std::string &b) {
        std::vector<uint8_t> sig_a;
        std::vector<uint8_t> sig_b;
        sign_text_detached(ffi, signer, a, sig_a);
        assert_rnp_success(verify_text_detached(ffi, a, sig_a));
        assert_int_equal(verify_text_detached(ffi, b, sig_a), RNP_ERROR_SIGNATURE_INVALID);
        sign_text_detached(ffi, signer, b, sig_b);
        assert_rnp_success(verify_text_detached(ffi, b, sig_b));
        assert_int_equal(verify_text_detached(ffi, a, sig_b), RNP_ERROR_SIGNATURE_INVALID);
    };

    /* Extra CRs before LF are content */
    check_distinct("a\r\r\na", "a\r\na");
    check_distinct("a\r\r\r\na", "a\r\r\na");
    /* A trailing CR without LF is content */
    check_distinct("abc\r", "abc");
    check_distinct("abc\r\r", "abc\r");
    /* A lone CR in the middle of a line is content, not a line ending */
    check_distinct("a\rb\n", "ab\n");
    check_distinct("a\rb\n", "a\r\nb\r\n");
    /* Text-mode signatures do not strip trailing spaces */
    check_distinct("a \n", "a\n");
    /* Empty lines with extra CRs are distinct */
    check_distinct("\r\r\n", "\r\n");

    /* LF and CRLF denote the same line ending */
    std::vector<uint8_t> sig_lf;
    sign_text_detached(ffi, signer, "line1\nline2\n", sig_lf);
    assert_rnp_success(verify_text_detached(ffi, "line1\nline2\n", sig_lf));
    assert_rnp_success(verify_text_detached(ffi, "line1\r\nline2\r\n", sig_lf));
    std::vector<uint8_t> sig_mixed;
    sign_text_detached(ffi, signer, "a\nb\r\nc\n", sig_mixed);
    assert_rnp_success(verify_text_detached(ffi, "a\nb\r\nc\n", sig_mixed));
    assert_rnp_success(verify_text_detached(ffi, "a\r\nb\r\nc\r\n", sig_mixed));

    /* No trailing LF: the final line is hashed as-is */
    std::vector<uint8_t> sig_noeol;
    sign_text_detached(ffi, signer, "no trailing newline", sig_noeol);
    assert_rnp_success(verify_text_detached(ffi, "no trailing newline", sig_noeol));
    assert_int_equal(verify_text_detached(ffi, "no trailing newline\r", sig_noeol),
                     RNP_ERROR_SIGNATURE_INVALID);

    /* Chunk boundary (PGP_INPUT_CACHE_SIZE is 32 KiB) */
    std::string crcr(32766, 'a');
    crcr += "\r\r\ntail\n";
    std::string crlf(32766, 'a');
    crlf += "\r\ntail\n";
    check_distinct(crcr, crlf);

    std::string cr_at_boundary(32767, 'b');
    cr_at_boundary += "\r\n";
    std::string lf_at_boundary(32767, 'b');
    lf_at_boundary += "\n";
    std::vector<uint8_t> sig_boundary;
    sign_text_detached(ffi, signer, cr_at_boundary, sig_boundary);
    assert_rnp_success(verify_text_detached(ffi, cr_at_boundary, sig_boundary));
    assert_rnp_success(verify_text_detached(ffi, lf_at_boundary, sig_boundary));

    /* CR at the end of a chunk followed by a non-LF byte */
    std::string cr_then_char(32767, 'e');
    cr_then_char += "\rX\n";
    std::vector<uint8_t> sig_cr_char;
    sign_text_detached(ffi, signer, cr_then_char, sig_cr_char);
    assert_rnp_success(verify_text_detached(ffi, cr_then_char, sig_cr_char));
    assert_int_equal(verify_text_detached(ffi, std::string(32767, 'e') + "X\n", sig_cr_char),
                     RNP_ERROR_SIGNATURE_INVALID);

    /* A CR at EOF where it is the last byte of a full input chunk */
    std::string chunk_eof_cr(32767, 'd');
    chunk_eof_cr += "\r";
    std::vector<uint8_t> sig_chunk_eof_cr;
    sign_text_detached(ffi, signer, chunk_eof_cr, sig_chunk_eof_cr);
    assert_rnp_success(verify_text_detached(ffi, chunk_eof_cr, sig_chunk_eof_cr));
    assert_int_equal(
      verify_text_detached(ffi, chunk_eof_cr.substr(0, 32767), sig_chunk_eof_cr),
      RNP_ERROR_SIGNATURE_INVALID);

    std::string eof_cr(32768, 'c');
    eof_cr += "\r";
    std::vector<uint8_t> sig_eof_cr;
    sign_text_detached(ffi, signer, eof_cr, sig_eof_cr);
    assert_rnp_success(verify_text_detached(ffi, eof_cr, sig_eof_cr));
    assert_int_equal(
      verify_text_detached(ffi, eof_cr.substr(0, eof_cr.size() - 1), sig_eof_cr),
      RNP_ERROR_SIGNATURE_INVALID);

    /* Attached text-mode signatures use the same canonicalization */
    std::vector<uint8_t> attached;
    std::vector<uint8_t> attached_lf;
    sign_text_attached(ffi, signer, "a\r\r\na", attached);
    assert_rnp_success(verify_attached(ffi, attached));
    sign_text_attached(ffi, signer, "a\r\na", attached_lf);
    assert_rnp_success(verify_attached(ffi, attached_lf));

    /* Replacing the literal bytes with the old-canonically-equivalent
     * a\r\na\r must invalidate the attached signature. */
    std::vector<uint8_t> attached_mut(attached);
    const std::string    from = "a\r\r\na";
    const std::string    to = "a\r\na\r";
    auto lit = std::search(attached_mut.begin(), attached_mut.end(), from.begin(), from.end());
    assert_true(lit != attached_mut.end());
    std::copy(to.begin(), to.end(), lit);
    assert_int_equal(verify_attached(ffi, attached_mut), RNP_ERROR_SIGNATURE_INVALID);

    rnp_key_handle_destroy(signer);
    rnp_ffi_destroy(ffi);
}

#if defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_issue_2771_v6_text_cr_canonicalization)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_op_generate_t keygen = NULL;
    assert_rnp_success(rnp_op_generate_create(&keygen, ffi, "EDDSA"));
    assert_rnp_success(rnp_op_generate_set_v6_key(keygen));
    assert_rnp_success(rnp_op_generate_execute(keygen));
    rnp_key_handle_t signer = NULL;
    assert_rnp_success(rnp_op_generate_get_key(keygen, &signer));
    rnp_op_generate_destroy(keygen);
    assert_non_null(signer);

    std::vector<uint8_t> sig0;
    std::vector<uint8_t> sig1;
    sign_text_detached(ffi, signer, "a\r\r\na", sig0);
    assert_rnp_success(verify_text_detached(ffi, "a\r\r\na", sig0));
    assert_int_equal(verify_text_detached(ffi, "a\r\na", sig0), RNP_ERROR_SIGNATURE_INVALID);
    sign_text_detached(ffi, signer, "a\r\na", sig1);
    assert_rnp_success(verify_text_detached(ffi, "a\r\na", sig1));
    assert_int_equal(verify_text_detached(ffi, "a\r\r\na", sig1), RNP_ERROR_SIGNATURE_INVALID);

    rnp_key_handle_destroy(signer);
    rnp_ffi_destroy(ffi);
}
#endif
