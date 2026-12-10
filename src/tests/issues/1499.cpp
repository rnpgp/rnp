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

#include <rnp/rnp.h>
#include <librepgp/stream-ctx.h>

#include "key.hpp"
#include "ffi-priv-types.h"
#include "../rnp_tests.h"
#include "../support.h"

#define KEYSIG_PATH "data/test_key_validity/"

static void
add_uid_revocation(rnp_ffi_t ffi, rnp_key_handle_t handle, uint64_t time)
{
    auto *signer = handle->sec;
    auto *target = handle->pub;
    assert_non_null(signer);
    assert_non_null(target);
    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    assert_true(signer->unlock(pprov));
    pgp::pkt::Signature rev;
    signer->sign_init(ffi->rng(), rev, PGP_HASH_SHA256, time, signer->version());
    rev.set_type(PGP_SIG_REV_CERT);
    rev.set_revocation_reason(PGP_REVOCATION_NO_LONGER_VALID, "issue 1499");
    auto uidpkt = target->get_uid(0).pkt;
    signer->sign_cert(target->pkt(), uidpkt, rev, ffi->context);
    signer->lock();
    assert_non_null(ffi->pubring->add_key_sig(target->fp(), rev, &uidpkt, false));
}

static void
add_uid_selfcert(rnp_ffi_t ffi, rnp_key_handle_t handle, uint64_t time)
{
    auto *signer = handle->sec;
    auto *target = handle->pub;
    assert_non_null(signer);
    assert_non_null(target);
    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    assert_true(signer->unlock(pprov));
    pgp::pkt::Signature cert;
    signer->sign_init(ffi->rng(), cert, PGP_HASH_SHA256, time, signer->version());
    cert.set_type(PGP_CERT_CASUAL);
    auto uidpkt = target->get_uid(0).pkt;
    signer->sign_cert(target->pkt(), uidpkt, cert, ffi->context);
    signer->lock();
    assert_non_null(ffi->pubring->add_key_sig(target->fp(), cert, &uidpkt, false));
}

static void
assert_uid_revoked(rnp_key_handle_t key, bool revoked)
{
    rnp_uid_handle_t uid = NULL;
    assert_rnp_success(rnp_key_get_uid_handle_at(key, 0, &uid));
    bool isrev = !revoked;
    assert_rnp_success(rnp_uid_is_revoked(uid, &isrev));
    rnp_uid_handle_destroy(uid);
    assert_true(isrev == revoked);
}

/* Corner case from the issue #1499: userid is revoked by the certification revocation
 * signature, but then self-certified again afterwards. Since the key itself was not
 * compromised, such userid must not be marked as revoked. */

TEST_F(rnp_tests, issue_1499_revoked_uid_selfcertified_afterwards)
{
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_all_keys(ffi, KEYSIG_PATH "alice-sec.asc"));
    rnp_key_handle_t alice = get_key_by_uid(ffi, "Alice <alice@rnp>");
    assert_non_null(alice);
    assert_true(check_uid_valid(alice, 0, true));
    assert_uid_revoked(alice, false);
    assert_true(check_key_valid(alice, true));

    /* revoke Alice's userid */
    uint64_t rev_time = ffi->context.time() + 100;
    ffi->context.set_time(rev_time);
    add_uid_revocation(ffi, alice, rev_time);
    assert_true(check_uid_valid(alice, 0, false));
    assert_uid_revoked(alice, true);
    assert_true(check_key_valid(alice, true));

    /* self-certify the userid again: this must override the revocation */
    uint64_t cert_time = rev_time + 100;
    ffi->context.set_time(cert_time);
    add_uid_selfcert(ffi, alice, cert_time);
    assert_true(check_uid_valid(alice, 0, true));
    assert_uid_revoked(alice, false);
    assert_true(check_key_valid(alice, true));

    /* revoke the userid once again: revocation issued after the certification wins */
    uint64_t rev2_time = cert_time + 100;
    ffi->context.set_time(rev2_time);
    add_uid_revocation(ffi, alice, rev2_time);
    assert_true(check_uid_valid(alice, 0, false));
    assert_uid_revoked(alice, true);
    assert_true(check_key_valid(alice, true));

    rnp_key_handle_destroy(alice);
    rnp_ffi_destroy(ffi);
}
