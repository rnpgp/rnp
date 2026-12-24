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
#include <string>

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

    /* rsa/rsa key, protected with the openpgp-s2k3-ocb-aes mode: the OCB mode is not
     * implemented by every backend */
    if (ocb_mode_supported()) {
        assert_true(test_load_gpg_check_key(pub_store, sec_store, "BD860A52D1899C0F"));
        assert_true(test_load_gpg_check_key(pub_store, sec_store, "8E08D46A37414996"));
    }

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

/* Flip the first byte of the value, stored at the position idx of the (name ...) element of
 * the s-expression */
static void
flip_sexp_byte(sexp::sexp_list_t &list, const std::string &name, size_t idx)
{
    for (auto &obj : list) {
        auto sub = obj->sexp_list_view();
        if (!sub || (sub->size() <= idx) || !(sub->sexp_string_at(0) == name)) {
            continue;
        }
        auto str = sub->at(idx)->sexp_string_view();
        assert_non_null(str);
        auto data = str->get_string();
        assert_false(data.empty());
        data[0] ^= 0xff;
        str->set_string(data);
        return;
    }
    assert_true(false);
}

/* Tamper the encrypted data: the 4th element of the (protected ...) sub-expression */
static void
tamper_protected_data(sexp::sexp_list_t &alg)
{
    flip_sexp_byte(alg, "protected", 3);
}

/* Tamper the public key material: it is not encrypted, so it is authenticated only via the
 * associated data */
static void
tamper_pubkey(sexp::sexp_list_t &alg)
{
    flip_sexp_byte(alg, "n", 1);
}

/* The G10 key, protected with the openpgp-s2k3-ocb-aes mode: the associated data must be used
 * for both encryption and decryption, otherwise the AEAD check would not detect a tampered key
 * or would fail for the correctly protected one, see issue #408. */
TEST_F(rnp_tests, test_g10_ocb_protected_seckey)
{
    const std::string password = "password";

    if (!ocb_mode_supported()) {
        /* the backend cannot decrypt the key this test writes, e.g. LibreSSL has no OCB */
        GTEST_SKIP() << "OCB mode is not supported by the backend";
    }

    rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
    dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params()).set_bits(1024);
    pgp_key_pkt_t seckey;
    assert_true(keygen.generate(seckey, true));

    /* g10_write_seckey() forces the CBC mode, so the s-expression is built here */
    seckey.sec_protection.s2k.usage = PGP_S2KU_ENCRYPTED_AND_HASHED;
    seckey.sec_protection.s2k.specifier = PGP_S2KS_ITERATED_AND_SALTED;
    seckey.sec_protection.s2k.hash_alg = PGP_HASH_SHA1;
    seckey.sec_protection.symm_alg = PGP_SA_AES_128;
    seckey.sec_protection.cipher_mode = PGP_CIPHER_MODE_OCB;
    seckey.sec_protection.s2k.iterations = 65536;

    /* Serialize the protected key, applying the tampering to the algorithm-level
     * s-expression first, if requested. The untampered serialization of the same tree is
     * compared against the tampered one, so the test makes sure the data did change. */
    auto write_key = [&](void (*tamper)(sexp::sexp_list_t &), std::string &keydata) {
        rnp::MemoryDest dst;
        gnupg_sexp_t    s_exp;
        s_exp.add("protected-private-key");
        auto pkey = s_exp.add_sub();
        pkey->add_pubkey(seckey);
        pkey->add_protected_seckey(seckey, password, global_ctx);
        if (tamper) {
            rnp::MemoryDest orig_dst;
            assert_true(s_exp.write(orig_dst.dst()));
            tamper(*pkey);
            assert_true(s_exp.write(dst.dst()));
            assert_memory_not_equal(
              dst.memory(), orig_dst.memory(), std::min(dst.writeb(), orig_dst.writeb()));
            keydata.assign((const char *) dst.memory(), dst.writeb());
            return;
        }
        assert_true(s_exp.write(dst.dst()));
        keydata.assign((const char *) dst.memory(), dst.writeb());
    };

    std::string keydata;
    write_key(NULL, keydata);
    assert_true(keydata.find("openpgp-s2k3-ocb-aes") != std::string::npos);

    pgp_key_pkt_t pub(seckey, true);
    auto          load = [&]() -> pgp_key_pkt_t * {
        rnp::RawPacket raw((uint8_t *) keydata.data(), keydata.size(), PGP_PKT_RESERVED);
        return g10_decrypt_seckey(raw, pub, password.c_str());
    };

    /* control: the key is read back and the secret fields are intact */
    pgp_key_pkt_t *parsed = load();
    assert_non_null(parsed);
    assert_int_equal(parsed->sec_protection.cipher_mode, PGP_CIPHER_MODE_OCB);
    auto &orig = dynamic_cast<pgp::RSAKeyMaterial &>(*seckey.material);
    auto &res = dynamic_cast<pgp::RSAKeyMaterial &>(*parsed->material);
    assert_true(res.d() == orig.d());
    assert_true(res.p() == orig.p());
    assert_true(res.q() == orig.q());
    assert_true(res.u() == orig.u());
    delete parsed;

    /* the encrypted data is authenticated via the AEAD tag */
    std::string tampered;
    write_key(tamper_protected_data, tampered);
    std::swap(keydata, tampered);
    assert_null(load());
    std::swap(keydata, tampered);

    /* A modified public key material must be rejected as well. Note that the sha1 checksum,
     * added to the protected data, does not detect this modification: it is calculated against
     * the public key of the packet, passed to g10_decrypt_seckey(), so only the associated
     * data check does. */
    write_key(tamper_pubkey, tampered);
    std::swap(keydata, tampered);
    assert_null(load());
    std::swap(keydata, tampered);

    /* the untouched key is still read back correctly */
    parsed = load();
    assert_non_null(parsed);
    delete parsed;
}
