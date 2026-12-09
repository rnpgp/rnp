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

/* Issue #2353: "Signature and key do not agree on algorithm type: 1 vs 17" and
 * "issuer fingerprint doesn't match signer's one" during the verification/key lookup.
 * Two crafted cases are covered here:
 * - a subkey binding with an embedded primary key binding signature issued by another
 *   key (RFC 9580, Section 5.2.1.9 requires it to be issued by the subkey itself);
 * - a signature with the all-zero issuer key id, which must not be attributed to an
 *   arbitrary key from the keyring (the all-zero key id is the hidden recipient marker,
 *   RFC 9580, Section 5.1.8, and does not identify any key). */

#include <algorithm>
#include <vector>

#include "../rnp_tests.h"
#include "../support.h"
#include "key.hpp"
#include "key-provider.h"
#include <librepgp/stream-key.h>

static bool
has_error(const std::vector<int> &errors, int err)
{
    return std::find(errors.begin(), errors.end(), err) != errors.end();
}

TEST_F(rnp_tests, test_issue_2353_primary_key_binding_signer)
{
    /* load Alice's secret key to make a valid subkey binding signature */
    auto secring =
      new rnp::KeyStore("data/test_key_validity/alice-sign-sub-sec.pgp", global_ctx);
    assert_true(secring->load());
    rnp::Key *prim = nullptr;
    rnp::Key *subkey = nullptr;
    assert_non_null(prim = rnp_tests_get_key_by_id(secring, "0451409669FFDE3C"));
    assert_non_null(subkey = rnp_tests_get_key_by_id(secring, "22F3A217C0E439CB"));
    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    assert_true(prim->unlock(pprov));

    /* foreign DSA key which will 'issue' the primary key binding signature */
    auto dsa_ring =
      new rnp::KeyStore("data/test_key_edge_cases/key-eg-4096-pub.pgp", global_ctx);
    assert_true(dsa_ring->load());
    rnp::Key *dsa = rnp_tests_get_key_by_id(dsa_ring, "A8F0408EB3369D8E");
    assert_non_null(dsa);

    /* valid subkey binding signature, made by Alice's primary key */
    pgp::pkt::Signature binding;
    prim->sign_init(
      global_ctx.rng, binding, PGP_HASH_SHA256, global_ctx.time(), prim->pkt().version);
    binding.set_type(PGP_SIG_SUBKEY);
    prim->sign_binding(subkey->pkt(), binding, global_ctx);

    /* embedded primary key binding signature issued by the foreign DSA key instead of
     * the subkey: wrong algorithm (17 vs subkey's 19) and wrong issuer fingerprint.
     * Signature material is taken from the DSA key's self-signature so that the packet
     * is parseable. */
    pgp_source_t           dsrc = {};
    pgp_transferable_key_t dkey;
    assert_rnp_success(init_file_src(&dsrc, "data/test_key_edge_cases/key-eg-4096-pub.pgp"));
    assert_rnp_success(process_pgp_key(dsrc, dkey, false));
    dsrc.close();
    assert_false(dkey.userids.empty());
    assert_false(dkey.userids[0].signatures.empty());
    auto &dsig = dkey.userids[0].signatures[0];
    assert_int_equal(dsig.palg, PGP_PKA_DSA);

    pgp::pkt::Signature bogus = {};
    bogus.version = PGP_V4;
    bogus.halg = dsig.halg;
    bogus.palg = dsig.palg;
    bogus.set_type(PGP_SIG_PRIMARY);
    bogus.set_creation(1600000000);
    bogus.set_keyfp(dsa->fp());
    bogus.set_keyid(dsa->keyid());
    bogus.lbits = dsig.lbits;
    bogus.material_buf = dsig.material_buf;
    bogus.fill_hashed_data();
    binding.set_embedded_sig(bogus);

    /* build the certificate with our binding on the subkey */
    pgp_source_t src = {};
    assert_rnp_success(init_file_src(&src, "data/test_key_validity/alice-sign-sub-pub.pgp"));
    pgp_transferable_key_t forged;
    assert_rnp_success(process_pgp_key(src, forged, false));
    src.close();
    assert_int_equal(forged.subkeys.size(), 1);
    forged.subkeys[0].signatures.clear();
    forged.subkeys[0].signatures.push_back(binding);

    auto pubring = new rnp::KeyStore(global_ctx);
    assert_true(pubring->add_ts_key(forged));
    rnp::Key *fsub = nullptr;
    assert_non_null(fsub = rnp_tests_get_key_by_id(pubring, "22F3A217C0E439CB"));
    /* the binding must not be valid, so as the subkey */
    assert_false(fsub->valid());
    assert_int_equal(fsub->sig_count(), 1);
    auto &bsig = fsub->get_sig(0);
    assert_true(bsig.validity.validated());
    assert_false(bsig.validity.valid());
    /* the embedded signature must not be validated against the subkey's material */
    assert_true(has_error(bsig.validity.errors(), RNP_ERROR_SIG_INVALID_BINDING));
    assert_false(has_error(bsig.validity.errors(), RNP_ERROR_SIG_PUB_ALG_MISMATCH));
    assert_false(has_error(bsig.validity.errors(), RNP_ERROR_SIG_FP_MISMATCH));

    delete pubring;
    delete dsa_ring;
    delete secring;
}

TEST_F(rnp_tests, test_issue_2353_zero_keyid_lookup)
{
    auto pubring = new rnp::KeyStore("data/keyrings/1/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    rnp::Key *key = nullptr;
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "7BC6709B15C23A4A"));

    /* signature with the all-zero issuer key id and no issuer fingerprint */
    pgp::pkt::Signature sig = {};
    sig.version = PGP_V4;
    sig.halg = PGP_HASH_SHA256;
    sig.palg = PGP_PKA_RSA;
    sig.set_type(PGP_SIG_BINARY);
    sig.set_creation(1600000000);
    sig.set_keyid(pgp::KeyID{});
    assert_true(sig.has_keyid());
    assert_false(sig.has_keyfp());
    /* must not be attributed to an arbitrary key from the keyring */
    assert_null(pubring->get_signer(sig));

    /* the wildcard search matches any key, the plain one - only the exact key id */
    auto search = rnp::KeySearch::create(pgp::KeyID{});
    assert_false(search->matches(*key));
    assert_false(static_cast<rnp::KeyIDSearch *>(search.get())->hidden());
    auto hidden = rnp::KeySearch::create_hidden();
    assert_true(hidden->matches(*key));
    assert_true(static_cast<rnp::KeyIDSearch *>(hidden.get())->hidden());

    delete pubring;

    /* the same on the FFI level: all-zero keyid must not locate any key */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_true(import_pub_keys(ffi, "data/keyrings/1/pubring.gpg"));
    rnp_key_handle_t handle = NULL;
    assert_rnp_success(rnp_locate_key(ffi, "keyid", "0000000000000000", &handle));
    assert_null(handle);
    rnp_ffi_destroy(ffi);
}
