/*
 * Copyright (c) 2023, [MTG AG](https://www.mtg.de).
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

#include "config.h"
#if defined(ENABLE_PQC)

#include "rnp_tests.h"
#include "keygen.hpp"
#include <array>
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
#include "crypto/dilithium.h"
#include "crypto/sphincsplus.h"
#endif
#include "crypto/kyber.h"

TEST_F(rnp_tests, test_kyber_key_function)
{
    kyber_parameter_e params[2] = {kyber_768, kyber_1024};
    for (kyber_parameter_e param : params) {
        auto public_and_private_key = kyber_generate_keypair(&global_ctx.rng, param);

        kyber_encap_result_t encap_res =
          public_and_private_key.first.encapsulate(&global_ctx.rng);

        std::vector<uint8_t> decrypted = public_and_private_key.second.decapsulate(
          &global_ctx.rng, encap_res.ciphertext.data(), encap_res.ciphertext.size());
        assert_int_equal(encap_res.symmetric_key.size(), decrypted.size());
        assert_memory_equal(
          encap_res.symmetric_key.data(), decrypted.data(), decrypted.size());
    }
}

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_dilithium_key_function)
{
    dilithium_parameter_e params[2] = {dilithium_L3, dilithium_L5};
    for (dilithium_parameter_e param : params) {
        auto public_and_private_key = dilithium_generate_keypair(&global_ctx.rng, param);

        std::array<uint8_t, 5> msg{'H', 'e', 'l', 'l', 'o'};

        std::vector<uint8_t> signature =
          public_and_private_key.second.sign(&global_ctx.rng, msg.data(), msg.size());

        assert_true(public_and_private_key.first.verify_signature(
          msg.data(), msg.size(), signature.data(), signature.size()));
    }
}

TEST_F(rnp_tests, test_sphincsplus_key_function)
{
    pgp_pubkey_alg_t algs[] = {PGP_PKA_SPHINCSPLUS_SHAKE_128f,
                               PGP_PKA_SPHINCSPLUS_SHAKE_128s,
                               PGP_PKA_SPHINCSPLUS_SHAKE_256s};

    for (pgp_pubkey_alg_t alg : algs) {
        auto public_and_private_key = sphincsplus_generate_keypair(&global_ctx.rng, alg);

        std::array<uint8_t, 5> msg{'H', 'e', 'l', 'l', 'o'};

        pgp_sphincsplus_signature_t sig;
        assert_rnp_success(
          public_and_private_key.second.sign(&global_ctx.rng, &sig, msg.data(), msg.size()));

        assert_rnp_success(public_and_private_key.first.verify(&sig, msg.data(), msg.size()));
    }
}

TEST_F(rnp_tests, test_dilithium_exdsa_direct)
{
    pgp_pubkey_alg_t algs[] = {PGP_PKA_DILITHIUM3_ED25519,
                               PGP_PKA_DILITHIUM5_ED448,
                               PGP_PKA_DILITHIUM3_P384,
                               PGP_PKA_DILITHIUM5_P521,
                               PGP_PKA_DILITHIUM3_BP384,
                               PGP_PKA_DILITHIUM5_BP512};

    for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
        uint8_t              message[64];
        const pgp_hash_alg_t hash_alg = PGP_HASH_SHA512;
        // Generate test data. Mainly to make valgrind not to complain about uninitialized data
        global_ctx.rng.get(message, sizeof(message));

        pgp_dilithium_exdsa_key_t       key;
        pgp_dilithium_exdsa_signature_t sig;

        assert_rnp_success(
          pgp_dilithium_exdsa_composite_key_t::gen_keypair(&global_ctx.rng, &key, algs[i]));

        assert_rnp_success(
          key.priv.sign(&global_ctx.rng, &sig, hash_alg, message, sizeof(message)));
        assert_rnp_success(key.pub.verify(&sig, hash_alg, message, sizeof(message)));

        // Fails because message won't verify
        message[0] = ~message[0];
        assert_rnp_failure(key.pub.verify(&sig, hash_alg, message, sizeof(message)));
        message[0] = ~message[0];

        // Fails because first sig won't verify
        sig.sig.data()[0] = ~sig.sig.data()[0];
        assert_rnp_failure(key.pub.verify(&sig, hash_alg, message, sizeof(message)));
        sig.sig.data()[0] = ~sig.sig.data()[0];

        // Fails because second sig won't verify
        sig.sig.data()[sig.sig.size() - 1] = ~sig.sig.data()[sig.sig.size() - 1];
        assert_rnp_failure(key.pub.verify(&sig, hash_alg, message, sizeof(message)));
        sig.sig.data()[sig.sig.size() - 1] = ~sig.sig.data()[sig.sig.size() - 1];

        // Fails because a component is missing (signature shorter than both components)
        size_t full_size = sig.sig.size();
        sig.sig.resize(full_size / 2);
        assert_rnp_failure(key.pub.verify(&sig, hash_alg, message, sizeof(message)));
        sig.sig.resize(full_size);
    }
}
#endif

TEST_F(rnp_tests, test_pqc_seckey_sec_data)
{
    /* The encoded private key is secret material, so it is handed out in secure memory, both
     * by the composite and by the component keys. This is a property of the types, hence it is
     * verified at compile time. */
    static_assert(
      std::is_same<decltype(pgp_kyber_ecdh_composite_private_key_t().get_encoded()),
                   rnp::SecureBytes>::value,
      "ML-KEM composite private key must be encoded to rnp::SecureBytes");
    static_assert(
      std::is_same<decltype(pgp_kyber_private_key_t().get_encoded()), rnp::SecureBytes>::value,
      "ML-KEM private key must be encoded to rnp::SecureBytes");
    static_assert(
      std::is_same<decltype(ecdh_kem_private_key_t().get_encoded()), rnp::SecureBytes>::value,
      "ECDH KEM private key must be encoded to rnp::SecureBytes");
#if defined(ENABLE_CRYPTO_REFRESH)
    static_assert(
      std::is_same<decltype(pgp_dilithium_exdsa_composite_private_key_t().get_encoded()),
                   rnp::SecureBytes>::value,
      "ML-DSA composite private key must be encoded to rnp::SecureBytes");
    static_assert(std::is_same<decltype(pgp_dilithium_private_key_t().get_encoded()),
                               rnp::SecureBytes>::value,
                  "ML-DSA private key must be encoded to rnp::SecureBytes");
    static_assert(
      std::is_same<decltype(exdsa_private_key_t().get_encoded()), rnp::SecureBytes>::value,
      "EdDSA/ECDSA private key must be encoded to rnp::SecureBytes");
    static_assert(std::is_same<decltype(pgp_sphincsplus_private_key_t().get_encoded()),
                               rnp::SecureBytes>::value,
                  "SLH-DSA private key must be encoded to rnp::SecureBytes");
#endif

    pgp_pubkey_alg_t algs[] = {
        PGP_PKA_KYBER768_X25519,
#if defined(ENABLE_CRYPTO_REFRESH)
        PGP_PKA_DILITHIUM3_ED25519,
        PGP_PKA_SPHINCSPLUS_SHAKE_128f,
#endif
    };
    for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
        rnp::KeygenParams keygen(algs[i], global_ctx);
#if defined(ENABLE_CRYPTO_REFRESH)
        /* the post-quantum algorithms require a v6 key packet */
        keygen.set_version(PGP_V6);
#endif
        pgp_key_pkt_t seckey;
        assert_true(keygen.generate(seckey, true));
        const std::vector<uint8_t> cleartext = seckey.sec_data;
        assert_false(cleartext.empty());
        assert_true(seckey.material->secret());

        /* the encoding of the private key is written to the packet body as is, and precedes
         * the checksum in the packet's secret data */
        pgp_packet_body_t body(seckey.tag);
        seckey.material->write_secret(body);
        assert_greater_than(body.size(), 0);
        assert_true(body.size() <= cleartext.size());
        assert_memory_equal(body.data(), cleartext.data(), body.size());

        /* copying the key packet re-encodes the component private keys */
        pgp_key_pkt_t copy(seckey);
        assert_true(copy.material->secret());
        pgp_packet_body_t copybody(seckey.tag);
        copy.material->write_secret(copybody);
        assert_int_equal(copybody.size(), body.size());
        assert_memory_equal(copybody.data(), body.data(), body.size());

        /* parsing the packet back splits the encoding to the component keys */
        seckey.fill_hashed_data();
        rnp::MemoryDest dst;
        seckey.write(dst.dst());
        pgp_key_pkt_t     parsed;
        rnp::MemorySource src(dst.memory(), dst.writeb(), false);
        assert_rnp_success(parsed.parse(src.src()));
        assert_rnp_success(decrypt_secret_key(&parsed, NULL));
        assert_true(parsed.material->secret());
        assert_true(parsed.sec_data == cleartext);
    }
}

#endif
