/*
 * Copyright (c) 2025 [Ribose Inc](https://www.ribose.com).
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

/* Issue #1478: importing a key with third-party certifications and certification
 * revocations made by foreign keys (the PGP Global Directory key carries thousands of
 * them, made with DSA and RSA keys of other people) reported
 * "Signature and key do not agree on algorithm type: 17 vs 1" and
 * "issuer fingerprint doesn't match signer's one", since foreign signatures were
 * validated with the primary key's material as if they were self-signatures.
 * See also issue #2353, the same warnings on the signature validation. */

#include <algorithm>
#include <vector>

#include "../rnp_tests.h"
#include "../support.h"
#include "key.hpp"
#include <librepgp/stream-key.h>

static bool
has_error(const std::vector<int> &errors, int err)
{
    return std::find(errors.begin(), errors.end(), err) != errors.end();
}

/* Craft a certification of the given type which claims to be issued by the foreign
 * key. Signature material (copied from the donor signature so that the packet is
 * parseable) doesn't verify, which is exactly the case which used to run the crypto
 * validation against the wrong key's material, reporting the algorithm type mismatch
 * and issuer fingerprint mismatch. */
static pgp::pkt::Signature
make_foreign_cert(pgp_sig_type_t             type,
                  const rnp::Key &           issuer,
                  const pgp::pkt::Signature &donor)
{
    pgp::pkt::Signature sig = {};
    sig.version = PGP_V4;
    sig.halg = donor.halg;
    sig.palg = donor.palg;
    sig.set_type(type);
    sig.set_creation(1600000000);
    sig.set_keyfp(issuer.fp());
    sig.set_keyid(issuer.keyid());
    sig.lbits = donor.lbits;
    sig.material_buf = donor.material_buf;
    sig.fill_hashed_data();
    return sig;
}

/* donor signature with the parseable signature material */
static void
donor_sig(const std::string &path, pgp::pkt::Signature &donor)
{
    pgp_source_t           src = {};
    pgp_transferable_key_t tkey;
    assert_rnp_success(init_file_src(&src, path.c_str()));
    assert_rnp_success(process_pgp_key(src, tkey, false));
    src.close();
    assert_false(tkey.userids.empty());
    assert_false(tkey.userids[0].signatures.empty());
    donor = tkey.userids[0].signatures[0];
}

TEST_F(rnp_tests, test_issue_1478_third_party_cert_is_not_self_signature)
{
    /* RSA primary key with uids, as in the PGP Global Directory certificate */
    auto rsa_ring = new rnp::KeyStore("data/keyrings/1/pubring.gpg", global_ctx);
    assert_true(rsa_ring->load());
    rnp::Key *rsa = nullptr;
    assert_non_null(rsa = rnp_tests_get_key_by_id(rsa_ring, "7BC6709B15C23A4A"));
    assert_true(rsa->valid());

    /* foreign DSA primary key (algorithm 17) */
    auto dsa_ring =
      new rnp::KeyStore("data/test_key_edge_cases/key-eg-4096-pub.pgp", global_ctx);
    assert_true(dsa_ring->load());
    rnp::Key *dsa = nullptr;
    assert_non_null(dsa = rnp_tests_get_key_by_id(dsa_ring, "A8F0408EB3369D8E"));
    assert_int_equal(dsa->alg(), PGP_PKA_DSA);
    assert_true(dsa->valid());

    pgp::pkt::Signature rsa_donor;
    pgp::pkt::Signature dsa_donor;
    donor_sig("data/keyrings/1/pubring.gpg", rsa_donor);
    donor_sig("data/test_key_edge_cases/key-eg-4096-pub.pgp", dsa_donor);
    assert_int_equal(dsa_donor.palg, PGP_PKA_DSA);
    assert_int_equal(rsa_donor.palg, PGP_PKA_RSA);

    /* foreign DSA certification of the RSA key's uid: must not be validated as a
     * self-signature (17 vs 1 case of the issue) */
    auto &cert = rsa->add_sig(make_foreign_cert(PGP_CERT_GENERIC, *dsa, dsa_donor), 0);
    rsa->validate_self_signatures(global_ctx);
    assert_false(cert.validity.validated());
    assert_false(cert.validity.valid());

    /* it must not be validated against the primary key's material either */
    rsa->validate_sig(*rsa, cert, global_ctx);
    assert_true(cert.validity.validated());
    assert_false(cert.validity.valid());
    assert_true(has_error(cert.validity.errors(), RNP_ERROR_SIG_WRONG_SIGNER));
    assert_false(has_error(cert.validity.errors(), RNP_ERROR_SIG_PUB_ALG_MISMATCH));
    assert_false(has_error(cert.validity.errors(), RNP_ERROR_SIG_FP_MISMATCH));
    assert_true(rsa->valid());

    /* foreign certification revocation made by the RSA key, added to the DSA key
     * (1 vs 17 case of the issue #2353) */
    auto &rev = dsa->add_sig(make_foreign_cert(PGP_SIG_REV_CERT, *rsa, rsa_donor), 0);
    dsa->validate_self_signatures(global_ctx);
    assert_false(rev.validity.validated());
    dsa->validate_sig(*dsa, rev, global_ctx);
    assert_true(has_error(rev.validity.errors(), RNP_ERROR_SIG_WRONG_SIGNER));
    assert_false(has_error(rev.validity.errors(), RNP_ERROR_SIG_PUB_ALG_MISMATCH));
    assert_false(has_error(rev.validity.errors(), RNP_ERROR_SIG_FP_MISMATCH));
    /* the DSA key must not be revoked by the foreign signature */
    dsa->validate(*dsa_ring);
    assert_true(dsa->valid());
    assert_false(dsa->revoked());

    delete rsa_ring;
    delete dsa_ring;
}

TEST_F(rnp_tests, test_issue_1478_import_key_with_foreign_sigs)
{
    /* End-to-end import of the certificate with third-party certifications and a
     * certification revocation, as reported in the issue. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));

    pgp_source_t           src = {};
    pgp_transferable_key_t key;
    assert_rnp_success(init_file_src(&src, "data/keyrings/1/pubring.gpg"));
    assert_rnp_success(process_pgp_key(src, key, false));
    src.close();

    auto rsa_ring = new rnp::KeyStore("data/keyrings/1/pubring.gpg", global_ctx);
    assert_true(rsa_ring->load());
    rnp::Key *rsa = rnp_tests_get_key_by_id(rsa_ring, "7BC6709B15C23A4A");
    assert_non_null(rsa);
    auto dsa_ring =
      new rnp::KeyStore("data/test_key_edge_cases/key-eg-4096-pub.pgp", global_ctx);
    assert_true(dsa_ring->load());
    rnp::Key *dsa = rnp_tests_get_key_by_id(dsa_ring, "A8F0408EB3369D8E");
    assert_non_null(dsa);

    pgp::pkt::Signature dsa_donor;
    pgp::pkt::Signature rsa_donor;
    donor_sig("data/test_key_edge_cases/key-eg-4096-pub.pgp", dsa_donor);
    donor_sig("data/keyrings/1/pubring.gpg", rsa_donor);
    assert_int_equal(dsa_donor.palg, PGP_PKA_DSA);
    assert_int_equal(rsa_donor.palg, PGP_PKA_RSA);

    /* add foreign certifications and certification revocation of the first uid */
    assert_int_equal(key.userids.size(), 3);
    key.userids[0].signatures.push_back(make_foreign_cert(PGP_CERT_GENERIC, *dsa, dsa_donor));
    key.userids[0].signatures.push_back(make_foreign_cert(PGP_CERT_POSITIVE, *dsa, dsa_donor));
    key.userids[0].signatures.push_back(make_foreign_cert(PGP_SIG_REV_CERT, *rsa, rsa_donor));

    /* serialize and import */
    pgp_dest_t keydst = {};
    assert_rnp_success(init_mem_dest(&keydst, NULL, 0));
    assert_true(write_transferable_key(key, keydst, false));
    assert_true(
      import_pub_keys(ffi, (const uint8_t *) mem_dest_get_memory(&keydst), keydst.writeb));
    dst_close(&keydst, false);
    delete rsa_ring;
    delete dsa_ring;

    /* key must be imported, valid and not revoked */
    rnp_key_handle_t handle = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "7BC6709B15C23A4A", &handle));
    assert_non_null(handle);
    bool valid = false;
    assert_rnp_success(rnp_key_is_valid(handle, &valid));
    assert_true(valid);
    bool revoked = true;
    assert_rnp_success(rnp_key_is_revoked(handle, &revoked));
    assert_false(revoked);

    /* foreign signatures must not be reported as valid */
    rnp_uid_handle_t uid = NULL;
    assert_rnp_success(rnp_key_get_uid_handle_at(handle, 0, &uid));
    size_t sigcount = 0;
    assert_rnp_success(rnp_uid_get_signature_count(uid, &sigcount));
    assert_int_equal(sigcount, 4); /* self-sig + 2 foreign certs + foreign revocation */
    for (size_t i = 1; i < sigcount; i++) {
        rnp_signature_handle_t sigh = NULL;
        assert_rnp_success(rnp_uid_get_signature_at(uid, i, &sigh));
        /* foreign signer's key is not available, and the signature must not be
         * treated as valid one anyway */
        assert_rnp_failure(rnp_signature_is_valid(sigh, 0));
        rnp_signature_handle_destroy(sigh);
    }

    rnp_uid_handle_destroy(uid);
    rnp_key_handle_destroy(handle);
    rnp_ffi_destroy(ffi);
}
