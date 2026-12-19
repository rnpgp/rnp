/*
 * Copyright (c) 2026, Ribose Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <sopv.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                       \
        }                                                                   \
    } while (0)

static int
read_file(const char *data_dir, const char *rel, uint8_t **out, size_t *out_len)
{
    char     path[1024];
    FILE *   fp;
    long     fsize;
    uint8_t *buf;

    snprintf(path, sizeof(path), "%s/%s", data_dir, rel);
    fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "cannot open %s\n", path);
        return 0;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 0;
    }
    fsize = ftell(fp);
    if (fsize < 0) {
        fclose(fp);
        return 0;
    }
    rewind(fp);
    buf = (uint8_t *) malloc((size_t) fsize ? (size_t) fsize : 1);
    if (!buf) {
        fclose(fp);
        return 0;
    }
    if (fread(buf, 1, (size_t) fsize, fp) != (size_t) fsize) {
        free(buf);
        fclose(fp);
        return 0;
    }
    fclose(fp);
    *out = buf;
    *out_len = (size_t) fsize;
    return 1;
}

static char *
to_cstring(const sop_buf *buf)
{
    size_t size = sop_buf_size(buf);
    char * str = (char *) malloc(size + 1);
    if (!str) {
        return NULL;
    }
    if (size) {
        memcpy(str, sop_buf_data(buf), size);
    }
    str[size] = '\0';
    return str;
}

static int log_events = 0;

static void
capture_log(sop_log_level level, void *passthrough, const char *message)
{
    (void) level;
    (void) passthrough;
    (void) message;
    log_events++;
}

int
main(int argc, char **argv)
{
    const char *       data_dir;
    uint8_t *          cert_data = NULL, *sig_data = NULL, *msg_data = NULL;
    uint8_t *          inline_data = NULL, *tampered = NULL;
    size_t             cert_len = 0, sig_len = 0, msg_len = 0, inline_len = 0;
    sop_ctx *          ctx = NULL;
    sop_ctx *          ctx2 = NULL;
    sop_certs *        certs = NULL;
    sop_certs *        nolabel = NULL;
    sop_certs *        other_certs = NULL;
    sop_sigs *         sigs = NULL;
    sop_sigs *         badsigs = NULL;
    sop_op_verify *    op = NULL;
    sop_op_verify *    op2 = NULL;
    sop_verifications *verifs = NULL;
    sop_inlinesigned * inlinesigned = NULL;
    sop_buf *          text = NULL, *body = NULL;
    const char *       label = NULL;
    size_t             count = 0, signer_count = 0;
    sop_time           stamp = 0;
    sop_sign_as        mode = SOP_SIGN_AS_BINARY;
    const sop_certs *  signer = NULL;
    char *             text_str = NULL;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <test-data-dir>\n", argv[0]);
        return 2;
    }
    data_dir = argv[1];

    CHECK(read_file(data_dir, "keyrings/1/pubring.gpg", &cert_data, &cert_len));
    CHECK(read_file(data_dir, "test_messages/message.txt.sig", &sig_data, &sig_len));
    CHECK(read_file(data_dir, "test_messages/message.txt", &msg_data, &msg_len));
    CHECK(read_file(data_dir, "test_messages/message.txt.signed", &inline_data, &inline_len));

    ctx = sop_ctx_new();
    CHECK(ctx != NULL);
    CHECK(sop_version(ctx) != NULL);
    CHECK(strstr(sop_version(ctx), "RNP") != NULL);
    CHECK(sop_version_backend(ctx) != NULL);
    CHECK(sop_version_extended(ctx) != NULL);
    CHECK(sop_set_log_function(ctx, capture_log, NULL) == SOP_OK);
    CHECK(sop_set_log_level(ctx, SOP_LOG_DEBUG) == SOP_OK);

    /* invalid certificate input is rejected */
    CHECK(sop_certs_from_bytes(
            ctx, (const uint8_t *) "not an OpenPGP certificate", 26, NULL, &certs) ==
          SOP_BAD_DATA);
    CHECK(certs == NULL);

    CHECK(sop_certs_from_bytes(ctx, cert_data, cert_len, "keyring.gpg", &certs) == SOP_OK);
    CHECK(sop_certs_get_label(certs, &label) == SOP_OK);
    CHECK(label != NULL && strcmp(label, "keyring.gpg") == 0);
    CHECK(sop_sigs_from_bytes(ctx, sig_data, sig_len, &sigs) == SOP_OK);
    CHECK(sop_sigs_from_bytes(ctx, NULL, 0, &badsigs) == SOP_BAD_DATA);
    CHECK(badsigs == NULL);

    /* a certificate object without a label reports a NULL label */
    CHECK(sop_certs_from_bytes(ctx, cert_data, cert_len, NULL, &nolabel) == SOP_OK);
    label = (const char *) "sentinel";
    CHECK(sop_certs_get_label(nolabel, &label) == SOP_OK && label == NULL);
    sop_certs_free(nolabel);
    nolabel = NULL;

    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) == SOP_OK);
    CHECK(verifs != NULL);
    CHECK(sop_verifications_count(verifs, &count) == SOP_OK && count >= 1);
    CHECK(sop_verifications_get_time(verifs, 0, &stamp) == SOP_OK && stamp > 0);
    CHECK(sop_verifications_get_time(verifs, count, &stamp) == SOP_INTERNAL_ERROR);
    CHECK(sop_verifications_get_mode(verifs, 0, &mode) == SOP_OK &&
          mode == SOP_SIGN_AS_BINARY);
    CHECK(sop_verifications_get_mode(verifs, count, &mode) == SOP_INTERNAL_ERROR);
    CHECK(sop_verifications_get_signer_count(verifs, 0, &signer_count) == SOP_OK &&
          signer_count >= 1);
    CHECK(sop_verifications_get_signer_count(verifs, count, &signer_count) ==
          SOP_INTERNAL_ERROR);
    CHECK(sop_verifications_get_signer(verifs, 0, 0, &signer) == SOP_OK && signer == certs);
    CHECK(sop_verifications_get_signer(verifs, 0, signer_count, &signer) ==
          SOP_INTERNAL_ERROR);
    CHECK(sop_verifications_to_text(verifs, &text) == SOP_OK);
    CHECK(sop_buf_size(text) > 0);
    text_str = to_cstring(text);
    CHECK(text_str != NULL);
    CHECK(strstr(text_str, "mode:binary ") != NULL);
    CHECK(strstr(text_str, "\"signers\": [\"keyring.gpg\"]") != NULL);
    free(text_str);
    text_str = NULL;

    /* operations are single-use */
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) ==
          SOP_OPERATION_ALREADY_EXECUTED);
    sop_op_verify_free(op);
    op = NULL;
    sop_verifications_free(verifs);
    verifs = NULL;
    sop_buf_free(text);
    text = NULL;

    /* operation objects are bound to the context that created them */
    ctx2 = sop_ctx_new();
    CHECK(ctx2 != NULL);
    CHECK(sop_certs_from_bytes(ctx2, cert_data, cert_len, "ctx2", &other_certs) == SOP_OK);
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, other_certs) == SOP_INVALID_ARG);
    sop_op_verify_free(op);
    op = NULL;
    sop_certs_free(other_certs);
    other_certs = NULL;
    sop_ctx_free(ctx2);
    ctx2 = NULL;

    /* tampered data produces no verification */
    tampered = (uint8_t *) malloc(msg_len ? msg_len : 1);
    CHECK(tampered != NULL);
    memcpy(tampered, msg_data, msg_len);
    if (msg_len) {
        tampered[0] ^= 0x01;
    }
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
    verifs = NULL;
    CHECK(sop_op_verify_detached_execute(op, sigs, tampered, msg_len, &verifs) ==
          SOP_NO_SIGNATURE);
    CHECK(verifs == NULL);
    CHECK(log_events > 0);
    sop_op_verify_free(op);
    op = NULL;

    /* time-window filtering */
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_not_before(op, (sop_time) time(NULL) + 1000) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) ==
          SOP_NO_SIGNATURE);
    CHECK(verifs == NULL);
    sop_op_verify_free(op);
    op = NULL;
    /* exact boundary is inclusive */
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_not_before(op, stamp) == SOP_OK);
    CHECK(sop_op_verify_not_after(op, stamp) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) == SOP_OK);
    CHECK(verifs != NULL);
    sop_verifications_free(verifs);
    verifs = NULL;
    sop_op_verify_free(op);
    op = NULL;
    /* not-after before the signature time rejects it */
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_not_after(op, stamp - 1) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) ==
          SOP_NO_SIGNATURE);
    CHECK(verifs == NULL);
    sop_op_verify_free(op);
    op = NULL;

    /* inline verification returns the message body */
    CHECK(sop_inlinesigned_from_bytes(ctx, inline_data, inline_len, &inlinesigned) == SOP_OK);
    verifs = NULL;
    body = NULL;
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
    CHECK(sop_op_verify_inline_execute(op, inlinesigned, &verifs, &body) == SOP_OK);
    CHECK(verifs != NULL && body != NULL);
    CHECK(sop_buf_size(body) == msg_len);
    CHECK(memcmp(sop_buf_data(body), msg_data, msg_len) == 0);
    CHECK(sop_verifications_count(verifs, &count) == SOP_OK && count >= 1);
    CHECK(sop_op_verify_inline_execute(op, inlinesigned, &verifs, &body) ==
          SOP_OPERATION_ALREADY_EXECUTED);

    sop_buf_free(body);
    body = NULL;
    sop_verifications_free(verifs);
    verifs = NULL;
    sop_inlinesigned_free(inlinesigned);
    inlinesigned = NULL;
    sop_op_verify_free(op);
    op = NULL;
    sop_sigs_free(sigs);
    sigs = NULL;
    sop_certs_free(certs);
    certs = NULL;
    sop_ctx_free(ctx);
    ctx = NULL;
    free(tampered);
    free(inline_data);
    free(msg_data);
    free(sig_data);
    free(cert_data);
    return 0;
}
