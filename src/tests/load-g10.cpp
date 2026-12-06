/*
 * Copyright (c) 2017-2019 [Ribose Inc](https://www.ribose.com).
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

#include <sstream>

#include "key.hpp"

#include "rnp_tests.h"
#include "support.h"
#include "keygen.hpp"
#include <librekey/g23_sexp.hpp>
#include <librekey/key_store_g10.h>

/* count non-zero bytes in all strings of the s-expression tree */
static size_t
sexp_nonzero_bytes(const sexp::sexp_list_t &list)
{
    size_t res = 0;
    for (size_t i = 0; i < list.size(); i++) {
        if (auto *sub = list.sexp_list_at(i)) {
            res += sexp_nonzero_bytes(*sub);
        } else if (auto *str = list.sexp_string_at(i)) {
            for (auto b : str->get_string()) {
                res += b != 0;
            }
        }
    }
    return res;
}

TEST_F(rnp_tests, test_invalid_g10)
{
    rnp::KeyProvider key_provider(rnp_key_provider_store);
    // load pubring
    auto pub_store =
      new rnp::KeyStore("data/keyrings/3/pubring.kbx", global_ctx, rnp::KeyFormat::KBX);
    assert_true(pub_store->load());
    // trigger "Unsupported public key algorithm:" error message
    auto sec_store = new rnp::KeyStore(
      "data/test_invalid_g10/private-keys-v1.d", global_ctx, rnp::KeyFormat::G10);
    key_provider.userdata = pub_store;
    assert_true(sec_store->load(&key_provider));
    // NULL key_provider
    assert_true(sec_store->load());

    delete pub_store;
    delete sec_store;
}

/* This test loads G10 keyrings and verifies certain properties
 * of the keys are correct.
 */
TEST_F(rnp_tests, test_load_g10)
{
    rnp::KeyProvider key_provider(rnp_key_provider_store);

    // load pubring
    auto pub_store =
      new rnp::KeyStore("data/keyrings/3/pubring.kbx", global_ctx, rnp::KeyFormat::KBX);
    assert_true(pub_store->load());
    // load secring
    auto sec_store =
      new rnp::KeyStore("data/keyrings/3/private-keys-v1.d", global_ctx, rnp::KeyFormat::G10);
    key_provider.userdata = pub_store;
    assert_true(sec_store->load(&key_provider));

    /* check primary key and subkey */
    test_load_gpg_check_key(pub_store, sec_store, "4BE147BB22DF1E60");
    test_load_gpg_check_key(pub_store, sec_store, "A49BAE05C16E8BC8");

    // cleanup
    delete pub_store;
    delete sec_store;

    /* another store */
    pub_store = new rnp::KeyStore(
      "data/test_stream_key_load/g10/pubring.kbx", global_ctx, rnp::KeyFormat::KBX);
    assert_true(pub_store->load());
    sec_store = new rnp::KeyStore(
      "data/test_stream_key_load/g10/private-keys-v1.d", global_ctx, rnp::KeyFormat::G10);
    key_provider.userdata = pub_store;
    assert_true(sec_store->load(&key_provider));

    /* dsa/eg key */
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "C8A10A7D78273E10"));
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "02A5715C3537717E"));

    /* rsa/rsa key */
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "2FB9179118898E8B"));
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "6E2F73008F8B8D6E"));

#ifdef CRYPTO_BACKEND_BOTAN
    /*  GnuPG extended key format requires AEAD support that is available for BOTAN backend
       only https://github.com/rnpgp/rnp/issues/1642 (???)
    */
    /* rsa/rsa new key */
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "BD860A52D1899C0F"));
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "8E08D46A37414996"));
#endif

    /* ed25519 key */
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "CC786278981B0728"));

    /* ed25519/x25519 key */
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "941822A0FC1B30A5"));
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "C711187E594376AF"));

    /* p-256/p-256 key */
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "23674F21B2441527"));
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "37E285E9E9851491"));

    /* p-384/p-384 key */
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "242A3AA5EA85F44A"));
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "E210E3D554A4FAD9"));

    /* p-521/p-521 key */
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "2092CA8324263B6A"));
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "9853DF2F6D297442"));

    /* p256k1/p156k1 key */
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "3EA5BB6F9692C1A0"));
    assert_true(test_load_gpg_check_key(pub_store, sec_store, "7635401F90D3E533"));

    delete pub_store;
    delete sec_store;
}

TEST_F(rnp_tests, test_g10_sexp_write_parse)
{
    /* Canonical serialization and parsing must produce exactly the same bytes as a direct
     * std::stringstream-based implementation. */
    static const uint8_t bytes[] = {0x01, 0x02, 0x03, 0x80, 0x00, 0xff, 0x7f};
    gnupg_sexp_t         s_exp;
    s_exp.add("private-key");
    auto pkey = s_exp.add_sub();
    pkey->add("rsa");
    pkey->add("n");
    pkey->add(bytes, sizeof(bytes));
    auto psub = pkey->add_sub();
    psub->add("protected-at");
    psub->add(bytes, 3);

    rnp::MemoryDest dst;
    assert_true(s_exp.write(dst.dst()));

    /* reference output: the same tree printed to a std::ostringstream */
    std::ostringstream         oss(std::ios_base::binary);
    sexp::sexp_output_stream_t os(&oss);
    s_exp.print_canonical(&os);
    const std::string &ref = oss.str();
    assert_int_equal(dst.writeb(), ref.size());
    assert_memory_equal(dst.memory(), ref.data(), ref.size());

    /* parse the serialized s-expression back and write it once again */
    gnupg_sexp_t parsed;
    assert_true(parsed.parse((const char *) dst.memory(), dst.writeb(), SXP_MAX_DEPTH));
    assert_int_equal(parsed.size(), s_exp.size());
    rnp::MemoryDest dst2;
    assert_true(parsed.write(dst2.dst()));
    assert_int_equal(dst2.writeb(), dst.writeb());
    assert_memory_equal(dst2.memory(), dst.memory(), dst.writeb());

    /* reference parser: the same bytes read via a std::istringstream */
    std::istringstream        iss(ref);
    sexp::sexp_list_t         reflist;
    sexp::sexp_input_stream_t sis(&iss, SXP_MAX_DEPTH);
    reflist.parse(sis.set_byte_size(8)->get_char());
    assert_int_equal(reflist.size(), s_exp.size());
    std::ostringstream         oss2(std::ios_base::binary);
    sexp::sexp_output_stream_t os2(&oss2);
    reflist.print_canonical(&os2);
    assert_true(oss2.str() == ref);
}

TEST_F(rnp_tests, test_g10_sexp_wipe_sec_data)
{
    rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
    dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params()).set_bits(1024);
    pgp_key_pkt_t seckey;
    assert_true(keygen.generate(seckey, true));

    /* Build the s-expression with the cleartext secret fields, as g10_write_seckey() does for
     * an unprotected key. Keep the algorithm sub-tree alive after the tree is released, so its
     * strings can be checked. */
    p_gnupg_sexp pkey;
    {
        gnupg_sexp_t s_exp;
        pkey = s_exp.add_sub();
        pkey->add_pubkey(seckey);
        pkey->add_seckey(seckey);
        assert_true(sexp_nonzero_bytes(*pkey) > 0);
    }
    /* the tree is released, so all of its strings must be wiped */
    assert_int_equal(sexp_nonzero_bytes(*pkey), 0);

    /* the same for the parsed key: keep a part of the parsed tree alive */
    rnp::MemoryDest dst;
    assert_true(g10_write_seckey(&dst.dst(), &seckey, NULL, global_ctx));
    std::shared_ptr<sexp::sexp_object_t> alg;
    {
        gnupg_extended_private_key_t g23key;
        assert_true(g23key.parse((const char *) dst.memory(), dst.writeb(), SXP_MAX_DEPTH));
        alg = g23key.key.at(1);
        assert_true(sexp_nonzero_bytes(*alg->sexp_list_view()) > 0);
    }
    assert_int_equal(sexp_nonzero_bytes(*alg->sexp_list_view()), 0);
}

TEST_F(rnp_tests, test_g10_write_unprotected_seckey)
{
    /* An unprotected G10 key has the secret fields in the clear. Make sure it is written and
     * parsed back correctly. */
    rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
    dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params()).set_bits(1024);
    pgp_key_pkt_t seckey;
    assert_true(keygen.generate(seckey, true));

    rnp::MemoryDest dst;
    assert_true(g10_write_seckey(&dst.dst(), &seckey, NULL, global_ctx));
    rnp::RawPacket raw((uint8_t *) dst.memory(), dst.writeb(), PGP_PKT_RESERVED);
    pgp_key_pkt_t  pub(seckey, true);
    /* password is not used for an unprotected key */
    pgp_key_pkt_t *parsed = g10_decrypt_seckey(raw, pub, "password");
    assert_non_null(parsed);
    assert_true(parsed->material->secret());
    assert_int_equal(parsed->sec_protection.s2k.usage, PGP_S2KU_NONE);
    auto &orig = dynamic_cast<pgp::RSAKeyMaterial &>(*seckey.material);
    auto &res = dynamic_cast<pgp::RSAKeyMaterial &>(*parsed->material);
    assert_true(res.d() == orig.d());
    assert_true(res.p() == orig.p());
    assert_true(res.q() == orig.q());
    assert_true(res.u() == orig.u());
    delete parsed;
}
