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

static int
load_cert(sop_ctx *ctx, const char *data_dir, const char *rel, sop_certs **out)
{
    uint8_t *data = NULL;
    size_t   len = 0;
    if (!read_file(data_dir, rel, &data, &len)) {
        fprintf(stderr, "cannot read %s\n", rel);
        return 0;
    }
    sop_err err = sop_certs_from_bytes(ctx, data, len, rel, out);
    free(data);
    return err == SOP_OK;
}

static int
test_validate_userid(const char *data_dir)
{
    sop_ctx *               ctx = NULL;
    sop_ctx *               ctx2 = NULL;
    sop_certs *             alice = NULL;
    sop_certs *             bob = NULL;
    sop_certs *             carol = NULL;
    sop_certs *             alice_exp = NULL;
    sop_certs *             bob_exp = NULL;
    sop_certs *             other = NULL;
    sop_certs *             combined = NULL;
    sop_certs *             eq_pair = NULL;
    sop_op_validate_userid *v = NULL;
    const char *            uid = "Alice Lovelace <alice@openpgp.example>";
    bool                    ok = false;

    ctx = sop_ctx_new();
    CHECK(ctx != NULL);
    CHECK(load_cert(ctx, data_dir, "rnpsop/alice_certified.asc", &alice));
    CHECK(load_cert(ctx, data_dir, "rnpsop/bob_authority.asc", &bob));
    CHECK(load_cert(ctx, data_dir, "rnpsop/carol_authority.asc", &carol));
    CHECK(load_cert(ctx, data_dir, "rnpsop/alice_expiring.asc", &alice_exp));
    CHECK(load_cert(ctx, data_dir, "rnpsop/bob_expiring.asc", &bob_exp));

    /* argument checking */
    CHECK(sop_op_validate_userid_new(NULL, &v) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_new(ctx, NULL) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(v != NULL);
    CHECK(sop_op_validate_userid_add_authority(NULL, bob) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_add_authority(v, NULL) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_add_certs(NULL, alice) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_add_certs(v, NULL) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_at(v, (sop_time) -5) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_at(v, sop_time_none) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_at(NULL, (sop_time) 1767225600) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_addr_spec_only(NULL, true) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_execute(NULL, uid, &ok) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_execute(v, NULL, &ok) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_execute(v, uid, NULL) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_MISSING_ARG);
    sop_op_validate_userid_free(v);
    v = NULL;
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_MISSING_ARG);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* a valid authority certification */
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_OK);
    CHECK(ok);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_OPERATION_ALREADY_EXECUTED);
    CHECK(sop_op_validate_userid_add_authority(v, carol) == SOP_OPERATION_ALREADY_EXECUTED);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OPERATION_ALREADY_EXECUTED);
    CHECK(sop_op_validate_userid_at(v, (sop_time) 1767225600) ==
          SOP_OPERATION_ALREADY_EXECUTED);
    CHECK(sop_op_validate_userid_addr_spec_only(v, true) == SOP_OPERATION_ALREADY_EXECUTED);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* any one of multiple authorities is enough */
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, carol) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_OK);
    CHECK(ok);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* the operation keeps authority and target references alive */
    {
        sop_certs *tmp_authority = NULL;
        sop_certs *tmp_target = NULL;
        CHECK(load_cert(ctx, data_dir, "rnpsop/bob_authority.asc", &tmp_authority));
        CHECK(load_cert(ctx, data_dir, "rnpsop/alice_certified.asc", &tmp_target));
        CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
        CHECK(sop_op_validate_userid_add_authority(v, tmp_authority) == SOP_OK);
        CHECK(sop_op_validate_userid_add_certs(v, tmp_target) == SOP_OK);
        sop_certs_free(tmp_authority);
        sop_certs_free(tmp_target);
        CHECK(sop_op_validate_userid_at(v, sop_time_now) == SOP_OK);
        CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_OK);
        CHECK(ok);
        sop_op_validate_userid_free(v);
        v = NULL;
    }

    /* second UID with a comment, exact match */
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, "Alice Work (team) <alice@work.example>", &ok) ==
          SOP_OK);
    CHECK(ok);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* non-conventional UID matches literally */
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, "Alice NonConventional", &ok) == SOP_OK);
    CHECK(ok);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* --addr-spec-only extracts the e-mail address part */
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_addr_spec_only(v, true) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, "alice@work.example", &ok) == SOP_OK);
    CHECK(ok);
    sop_op_validate_userid_free(v);
    v = NULL;
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_addr_spec_only(v, true) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, "Alice NonConventional", &ok) == SOP_OK);
    CHECK(!ok);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* evaluation time */
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_at(v, (sop_time) 1735689600) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_OK);
    CHECK(!ok);
    sop_op_validate_userid_free(v);
    v = NULL;
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_at(v, (sop_time) 1767225600) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_OK);
    CHECK(ok);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* uncertified UID and wrong authority */
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, "Unbound Alice <unbound@openpgp.example>", &ok) ==
          SOP_OK);
    CHECK(!ok);
    sop_op_validate_userid_free(v);
    v = NULL;
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, carol) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_OK);
    CHECK(!ok);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* expiring authority */
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob_exp) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice_exp) == SOP_OK);
    CHECK(sop_op_validate_userid_at(v, (sop_time) 1780272000) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(
            v, "Alice Expiring <alice.expiring@openpgp.example>", &ok) == SOP_OK);
    CHECK(ok);
    sop_op_validate_userid_free(v);
    v = NULL;
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob_exp) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice_exp) == SOP_OK);
    CHECK(sop_op_validate_userid_at(v, (sop_time) 1811808000) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(
            v, "Alice Expiring <alice.expiring@openpgp.example>", &ok) == SOP_OK);
    CHECK(!ok);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* every certificate added as a target must match */
    {
        uint8_t *alice_data = NULL, *bob_data = NULL;
        size_t   alice_len = 0, bob_len = 0;
        CHECK(read_file(data_dir, "rnpsop/alice_certified.asc", &alice_data, &alice_len));
        CHECK(read_file(data_dir, "rnpsop/bob_authority.asc", &bob_data, &bob_len));
        uint8_t *both = (uint8_t *) malloc(alice_len + bob_len);
        CHECK(both != NULL);
        memcpy(both, alice_data, alice_len);
        memcpy(both + alice_len, bob_data, bob_len);
        CHECK(sop_certs_from_bytes(ctx, both, alice_len + bob_len, "both", &combined) ==
              SOP_OK);
        free(both);
        free(alice_data);
        free(bob_data);
    }
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, combined) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_OK);
    CHECK(!ok);
    sop_op_validate_userid_free(v);
    v = NULL;
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, alice) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, bob) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, uid, &ok) == SOP_OK);
    CHECK(!ok);
    sop_op_validate_userid_free(v);
    v = NULL;

    /* operation objects are bound to their context */
    ctx2 = sop_ctx_new();
    CHECK(ctx2 != NULL);
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    {
        uint8_t *data = NULL;
        size_t   len = 0;
        CHECK(read_file(data_dir, "rnpsop/bob_authority.asc", &data, &len));
        CHECK(sop_certs_from_bytes(ctx2, data, len, NULL, &other) == SOP_OK);
        free(data);
    }
    CHECK(sop_op_validate_userid_add_authority(v, other) == SOP_INVALID_ARG);
    CHECK(sop_op_validate_userid_add_certs(v, other) == SOP_INVALID_ARG);
    sop_op_validate_userid_free(v);
    v = NULL;
    sop_certs_free(other);
    other = NULL;
    sop_ctx_free(ctx2);
    ctx2 = NULL;

    /* Identity Equivalence Set support */
#if defined(SOPV_TEST_CRYPTO_REFRESH)
    CHECK(load_cert(ctx, data_dir, "rnpsop/equiv_authority.asc", &other));
    CHECK(load_cert(ctx, data_dir, "rnpsop/equiv_targets.asc", &eq_pair));
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, other) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, eq_pair) == SOP_OK);
    CHECK(sop_op_validate_userid_at(v, (sop_time) 1798761600) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, "Bob Babbage <bob@openpgp.example>", &ok) ==
          SOP_OK);
    CHECK(ok);
    sop_op_validate_userid_free(v);
    v = NULL;
    sop_certs_free(eq_pair);
    eq_pair = NULL;
    /* an equivalent certificate alone does not have the UID */
    CHECK(load_cert(ctx, data_dir, "rnpsop/equiv_david.asc", &eq_pair));
    CHECK(sop_op_validate_userid_new(ctx, &v) == SOP_OK);
    CHECK(sop_op_validate_userid_add_authority(v, other) == SOP_OK);
    CHECK(sop_op_validate_userid_add_certs(v, eq_pair) == SOP_OK);
    CHECK(sop_op_validate_userid_at(v, (sop_time) 1798761600) == SOP_OK);
    CHECK(sop_op_validate_userid_execute(v, "Bob Babbage <bob@openpgp.example>", &ok) ==
          SOP_OK);
    CHECK(!ok);
    sop_op_validate_userid_free(v);
    v = NULL;
#endif

    sop_certs_free(alice);
    sop_certs_free(bob);
    sop_certs_free(carol);
    sop_certs_free(alice_exp);
    sop_certs_free(bob_exp);
    sop_certs_free(other);
    sop_certs_free(combined);
    sop_certs_free(eq_pair);
    sop_ctx_free(ctx);
    return 0;
}

#ifndef SOPV_TEST_DATA_DIR
#define SOPV_TEST_DATA_DIR "."
#endif

int
main(void)
{
    const char *       data_dir = SOPV_TEST_DATA_DIR;
    uint8_t *          cert_data = NULL, *sig_data = NULL, *msg_data = NULL;
    uint8_t *          inline_data = NULL, *tampered = NULL;
    uint8_t *          cert2_data = NULL, *revoked_soft_data = NULL, *revoked_hard_data = NULL;
    size_t             cert_len = 0, sig_len = 0, msg_len = 0, inline_len = 0;
    size_t             cert2_len = 0, revoked_soft_len = 0, revoked_hard_len = 0;
    sop_ctx *          ctx = NULL;
    sop_ctx *          ctx2 = NULL;
    sop_certs *        certs = NULL;
    sop_certs *        certs2 = NULL;
    sop_certs *        revoked_soft_certs = NULL;
    sop_certs *        revoked_hard_certs = NULL;
    sop_certs *        nolabel = NULL;
    sop_certs *        other_certs = NULL;
    sop_sigs *         sigs = NULL;
    sop_sigs *         badsigs = NULL;
    sop_op_verify *    op = NULL;
    sop_verifications *verifs = NULL;
    sop_inlinesigned * inlinesigned = NULL;
    sop_buf *          text = NULL, *body = NULL;
    const char *       label = NULL;
    size_t             count = 0, signer_count = 0;
    sop_time           stamp = 0;
    sop_sign_as        mode = SOP_SIGN_AS_BINARY;
    const sop_certs *  signer = NULL;
    char *             text_str = NULL;

    CHECK(read_file(data_dir, "test_key_validity/alice-pub.asc", &cert_data, &cert_len));
    CHECK(read_file(data_dir, "test_key_validity/alice-source.txt.sig", &sig_data, &sig_len));
    CHECK(read_file(data_dir, "test_stream_signatures/source.txt", &msg_data, &msg_len));
#if defined(SOPV_TEST_CRYPTO_REFRESH)
    CHECK(
      read_file(data_dir, "RFC9580/A.3.transferable-pubkey-v6.asc", &cert2_data, &cert2_len));
    CHECK(read_file(
      data_dir, "RFC9580/A.7.-sample-inline-signed-message.asc", &inline_data, &inline_len));
#else
    CHECK(read_file(data_dir, "test_key_validity/alice-pub.asc", &cert2_data, &cert2_len));
    CHECK(read_file(
      data_dir, "test_key_validity/alice-source.txt.signed", &inline_data, &inline_len));
#endif
    CHECK(read_file(data_dir,
                    "test_key_validity/alice-superseded-cert.pgp",
                    &revoked_soft_data,
                    &revoked_soft_len));
    CHECK(read_file(data_dir,
                    "test_key_edge_cases/alice-rev-no-reason.pgp",
                    &revoked_hard_data,
                    &revoked_hard_len));

    ctx = sop_ctx_new();
    CHECK(ctx != NULL);
    CHECK(sop_version(ctx) != NULL);
    CHECK(strstr(sop_version(ctx), "RNP") != NULL);
    CHECK(sop_version_backend(ctx) != NULL);
    CHECK(sop_version_extended(ctx) != NULL);
    CHECK(strstr(sop_version_extended(ctx), "sopv interface version: 1.2") != NULL);
    CHECK(sop_set_log_function(ctx, capture_log, NULL) == SOP_OK);
    CHECK(sop_set_log_level(ctx, SOP_LOG_DEBUG) == SOP_OK);

    /* invalid certificate input is rejected */
    CHECK(sop_certs_from_bytes(
            ctx, (const uint8_t *) "not an OpenPGP certificate", 26, NULL, &certs) ==
          SOP_BAD_DATA);
    CHECK(certs == NULL);

    CHECK(sop_certs_from_bytes(ctx, cert_data, cert_len, "alice.asc", &certs) == SOP_OK);
    CHECK(sop_certs_get_label(certs, &label) == SOP_OK);
    CHECK(label != NULL && strcmp(label, "alice.asc") == 0);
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
    CHECK(sop_verifications_count(verifs, &count) == SOP_OK && count == 1);
    CHECK(sop_verifications_get_time(verifs, 0, &stamp) == SOP_OK &&
          stamp == (sop_time) 1577664000);
    CHECK(sop_verifications_get_time(verifs, count, &stamp) == SOP_INTERNAL_ERROR);
    CHECK(sop_verifications_get_mode(verifs, 0, &mode) == SOP_OK &&
          mode == SOP_SIGN_AS_BINARY);
    CHECK(sop_verifications_get_mode(verifs, count, &mode) == SOP_INTERNAL_ERROR);
    CHECK(sop_verifications_get_signer_count(verifs, 0, &signer_count) == SOP_OK &&
          signer_count == 1);
    CHECK(sop_verifications_get_signer_count(verifs, count, &signer_count) ==
          SOP_INTERNAL_ERROR);
    CHECK(sop_verifications_get_signer(verifs, 0, 0, &signer) == SOP_OK && signer == certs);
    CHECK(sop_verifications_get_signer(verifs, 0, signer_count, &signer) ==
          SOP_INTERNAL_ERROR);
    CHECK(sop_verifications_to_text(verifs, &text) == SOP_OK);
    CHECK(sop_buf_size(text) > 0);
    text_str = to_cstring(text);
    CHECK(text_str != NULL);
    CHECK(strstr(text_str, "2019-12-30T00:00:00Z ") != NULL);
    CHECK(strstr(text_str, "mode:binary ") != NULL);
    CHECK(strstr(text_str, "\"signers\": [\"alice.asc\"]") != NULL);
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
    /* end-of-time upper bound */
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_not_after(op, sop_time_none) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) == SOP_OK);
    CHECK(verifs != NULL);
    sop_verifications_free(verifs);
    verifs = NULL;
    sop_op_verify_free(op);
    op = NULL;
    /* future upper bound */
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_not_after(op, (sop_time) 2000000000) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) == SOP_OK);
    CHECK(verifs != NULL);
    sop_verifications_free(verifs);
    verifs = NULL;
    sop_op_verify_free(op);
    op = NULL;
    /* historical window around the signature */
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_not_before(op, stamp - 100) == SOP_OK);
    CHECK(sop_op_verify_not_after(op, stamp + 100) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) == SOP_OK);
    CHECK(verifs != NULL);
    sop_verifications_free(verifs);
    verifs = NULL;
    sop_op_verify_free(op);
    op = NULL;
    /* negative times are invalid */
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_not_before(op, -5) == SOP_INVALID_ARG);
    CHECK(sop_op_verify_not_after(op, -5) == SOP_INVALID_ARG);
    /* no signers supplied */
    verifs = (sop_verifications *) (uintptr_t) 1;
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) ==
          SOP_MISSING_ARG);
    CHECK(verifs == NULL);
    sop_op_verify_free(op);
    op = NULL;

    /* inline verification returns the message body */
#if defined(SOPV_TEST_CRYPTO_REFRESH)
    static const char expected_body[] =
      "What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n";
    CHECK(sop_certs_from_bytes(ctx, cert2_data, cert2_len, "a3.asc", &certs2) == SOP_OK);
    CHECK(sop_inlinesigned_from_bytes(ctx, inline_data, inline_len, &inlinesigned) == SOP_OK);
    verifs = NULL;
    body = NULL;
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs2) == SOP_OK);
    CHECK(sop_op_verify_inline_execute(op, inlinesigned, &verifs, &body) == SOP_OK);
    CHECK(verifs != NULL && body != NULL);
    CHECK(sop_buf_size(body) == sizeof(expected_body) - 1);
    CHECK(memcmp(sop_buf_data(body), expected_body, sizeof(expected_body) - 1) == 0);
#else
    CHECK(sop_certs_from_bytes(ctx, cert2_data, cert2_len, "alice.asc", &certs2) == SOP_OK);
    CHECK(sop_inlinesigned_from_bytes(ctx, inline_data, inline_len, &inlinesigned) == SOP_OK);
    verifs = NULL;
    body = NULL;
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, certs2) == SOP_OK);
    CHECK(sop_op_verify_inline_execute(op, inlinesigned, &verifs, &body) == SOP_OK);
    CHECK(verifs != NULL && body != NULL);
    CHECK(sop_buf_size(body) == msg_len);
    CHECK(memcmp(sop_buf_data(body), msg_data, msg_len) == 0);
#endif
    CHECK(sop_verifications_count(verifs, &count) == SOP_OK && count >= 1);
    CHECK(sop_op_verify_inline_execute(op, inlinesigned, &verifs, &body) ==
          SOP_OPERATION_ALREADY_EXECUTED);
    sop_verifications_free(verifs);
    verifs = NULL;
    sop_op_verify_free(op);
    op = NULL;

    /* invalid packet headers and malformed cleartext headers are rejected */
    {
        sop_sigs *           badsigs3 = NULL;
        sop_inlinesigned *   badinline3 = NULL;
        static const uint8_t bad_packet[] = {'B', 0x00};
        static const char    bad_cleartext[] = "-----BEGIN PGP SIGNED MESSAGE-----garbage";
        CHECK(sop_sigs_from_bytes(ctx, bad_packet, sizeof(bad_packet), &badsigs3) ==
              SOP_BAD_DATA);
        CHECK(badsigs3 == NULL);
        CHECK(sop_inlinesigned_from_bytes(
                ctx, (const uint8_t *) bad_cleartext, strlen(bad_cleartext), &badinline3) ==
              SOP_BAD_DATA);
        CHECK(badinline3 == NULL);
    }

    /* a cleartext-signed message whose armor trailer is the last line, with no
     * line terminator after it, is still accepted; the buffer is sized to the
     * message exactly so that reading past the trailer is an out-of-bounds
     * access */
    {
        uint8_t *         csf = NULL;
        uint8_t *         csf_exact = NULL;
        size_t            csf_len = 0;
        sop_inlinesigned *csf_inline = NULL;
        CHECK(
          read_file(data_dir, "test_messages/message.txt.cleartext-signed", &csf, &csf_len));
        CHECK(sop_inlinesigned_from_bytes(ctx, csf, csf_len, &csf_inline) == SOP_OK);
        sop_inlinesigned_free(csf_inline);
        csf_inline = NULL;
        while (csf_len && ((csf[csf_len - 1] == '\n') || (csf[csf_len - 1] == '\r'))) {
            csf_len--;
        }
        csf_exact = (uint8_t *) malloc(csf_len);
        CHECK(csf_exact != NULL);
        memcpy(csf_exact, csf, csf_len);
        CHECK(sop_inlinesigned_from_bytes(ctx, csf_exact, csf_len, &csf_inline) == SOP_OK);
        sop_inlinesigned_free(csf_inline);
        free(csf_exact);
        free(csf);
    }

    /* trailing garbage is rejected for signatures and inline-signed messages */
    {
        uint8_t *         bad = NULL;
        sop_sigs *        badsigs2 = NULL;
        sop_inlinesigned *badinline = NULL;
        bad = (uint8_t *) malloc(sig_len + 1);
        CHECK(bad != NULL);
        memcpy(bad, sig_data, sig_len);
        bad[sig_len] = 0x01;
        CHECK(sop_sigs_from_bytes(ctx, bad, sig_len + 1, &badsigs2) == SOP_BAD_DATA);
        CHECK(badsigs2 == NULL);
        free(bad);
        bad = (uint8_t *) malloc(inline_len + 1);
        CHECK(bad != NULL);
        memcpy(bad, inline_data, inline_len);
        bad[inline_len] = 'X';
        CHECK(sop_inlinesigned_from_bytes(ctx, bad, inline_len + 1, &badinline) ==
              SOP_BAD_DATA);
        CHECK(badinline == NULL);
        free(bad);
    }

    /* adding the same certificate twice does not duplicate signers */
    {
        sop_verifications *dup_verifs = NULL;
        sop_buf *          dup_text = NULL;
        char *             dup_str = NULL;
        CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
        CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
        CHECK(sop_op_verify_add_signers(op, certs) == SOP_OK);
        CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &dup_verifs) ==
              SOP_OK);
        CHECK(dup_verifs != NULL);
        CHECK(sop_verifications_get_signer_count(dup_verifs, 0, &signer_count) == SOP_OK &&
              signer_count == 1);
        CHECK(sop_verifications_to_text(dup_verifs, &dup_text) == SOP_OK);
        dup_str = to_cstring(dup_text);
        CHECK(dup_str != NULL);
        CHECK(strstr(dup_str, "\"signers\": [\"alice.asc\"]") != NULL);
        {
            const char *label_pos = strstr(dup_str, "alice.asc");
            CHECK(label_pos != NULL && strstr(label_pos + 1, "alice.asc") == NULL);
        }
        free(dup_str);
        sop_buf_free(dup_text);
        sop_verifications_free(dup_verifs);
        sop_op_verify_free(op);
        op = NULL;
    }

    /* soft revocation (superseded) accepts signatures made before revocation */
    CHECK(
      sop_certs_from_bytes(
        ctx, revoked_soft_data, revoked_soft_len, "alice-superseded", &revoked_soft_certs) ==
      SOP_OK);
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, revoked_soft_certs) == SOP_OK);
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) == SOP_OK);
    CHECK(verifs != NULL);
    sop_verifications_free(verifs);
    verifs = NULL;
    sop_op_verify_free(op);
    op = NULL;

    /* hard revocation without a reason code rejects all signatures */
    CHECK(sop_certs_from_bytes(
            ctx, revoked_hard_data, revoked_hard_len, "alice-revoked", &revoked_hard_certs) ==
          SOP_OK);
    CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
    CHECK(sop_op_verify_add_signers(op, revoked_hard_certs) == SOP_OK);
    CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &verifs) ==
          SOP_NO_SIGNATURE);
    CHECK(verifs == NULL);
    sop_op_verify_free(op);
    op = NULL;

    /* verifications keep their certificate references alive */
    {
        sop_certs *        tmpcerts = NULL;
        sop_verifications *tmpverifs = NULL;
        sop_buf *          tmp_text = NULL;
        CHECK(sop_certs_from_bytes(ctx, cert_data, cert_len, "tmp", &tmpcerts) == SOP_OK);
        CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
        CHECK(sop_op_verify_add_signers(op, tmpcerts) == SOP_OK);
        CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &tmpverifs) ==
              SOP_OK);
        sop_certs_free(tmpcerts);
        tmpcerts = NULL;
        CHECK(tmpverifs != NULL);
        CHECK(sop_verifications_get_signer_count(tmpverifs, 0, &signer_count) == SOP_OK &&
              signer_count == 1);
        CHECK(sop_verifications_to_text(tmpverifs, &tmp_text) == SOP_OK);
        sop_buf_free(tmp_text);
        sop_verifications_free(tmpverifs);
        sop_op_verify_free(op);
        op = NULL;
    }

    /* operation keeps signers alive after add_signers() */
    {
        sop_certs *        tmpcerts = NULL;
        sop_verifications *tmpverifs = NULL;
        CHECK(sop_certs_from_bytes(ctx, cert_data, cert_len, "tmp2", &tmpcerts) == SOP_OK);
        CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
        CHECK(sop_op_verify_add_signers(op, tmpcerts) == SOP_OK);
        sop_certs_free(tmpcerts);
        tmpcerts = NULL;
        CHECK(sop_op_verify_detached_execute(op, sigs, msg_data, msg_len, &tmpverifs) ==
              SOP_OK);
        CHECK(tmpverifs != NULL);
        sop_verifications_free(tmpverifs);
        sop_op_verify_free(op);
        op = NULL;
    }

    /* weak legacy keys and hashes are rejected by the verification policy */
    {
        uint8_t *  weak_cert = NULL, *weak_sig = NULL, *weak_msg = NULL;
        size_t     weak_cert_len = 0, weak_sig_len = 0, weak_msg_len = 0;
        sop_certs *weak_certs = NULL;
        sop_sigs * weak_sigs = NULL;
        CHECK(read_file(data_dir, "keyrings/1/pubring.gpg", &weak_cert, &weak_cert_len));
        CHECK(read_file(data_dir, "test_messages/message.txt.sig", &weak_sig, &weak_sig_len));
        CHECK(read_file(data_dir, "test_messages/message.txt", &weak_msg, &weak_msg_len));
        CHECK(sop_certs_from_bytes(ctx, weak_cert, weak_cert_len, NULL, &weak_certs) ==
              SOP_OK);
        CHECK(sop_sigs_from_bytes(ctx, weak_sig, weak_sig_len, &weak_sigs) == SOP_OK);
        CHECK(sop_op_verify_new(ctx, &op) == SOP_OK);
        CHECK(sop_op_verify_add_signers(op, weak_certs) == SOP_OK);
        CHECK(sop_op_verify_detached_execute(op, weak_sigs, weak_msg, weak_msg_len, &verifs) ==
              SOP_NO_SIGNATURE);
        CHECK(verifs == NULL);
        sop_op_verify_free(op);
        op = NULL;
        sop_sigs_free(weak_sigs);
        sop_certs_free(weak_certs);
        free(weak_cert);
        free(weak_sig);
        free(weak_msg);
    }

    /* secret key material is not accepted as a certificate */
    {
        uint8_t *  seckey = NULL;
        size_t     seckey_len = 0;
        sop_certs *sec_certs = NULL;
        CHECK(read_file(data_dir, "keyrings/1/secring.gpg", &seckey, &seckey_len));
        CHECK(sop_certs_from_bytes(ctx, seckey, seckey_len, NULL, &sec_certs) == SOP_BAD_DATA);
        CHECK(sec_certs == NULL);
        free(seckey);
    }

    CHECK(test_validate_userid(data_dir) == 0);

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
    sop_certs_free(certs2);
    certs2 = NULL;
    sop_certs_free(revoked_soft_certs);
    revoked_soft_certs = NULL;
    sop_certs_free(revoked_hard_certs);
    revoked_hard_certs = NULL;
    sop_ctx_free(ctx);
    ctx = NULL;
    free(tampered);
    free(inline_data);
    free(cert2_data);
    free(revoked_soft_data);
    free(revoked_hard_data);
    free(msg_data);
    free(sig_data);
    free(cert_data);
    return 0;
}
