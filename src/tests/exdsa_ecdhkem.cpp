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

#if defined(ENABLE_CRYPTO_REFRESH)

#include "rnp_tests.h"
#include "crypto/exdsa_ecdhkem.h"
#include "crypto/x25519_x448.h"
#include "crypto/ed25519_ed448.h"

/* The Brainpool curves are optional (ENABLE_BRAINPOOL), so they are only
 * exercised when the build provides them. */
static std::vector<pgp_curve_t>
nist_and_brainpool_curves()
{
    std::vector<pgp_curve_t> curves = {
      PGP_CURVE_NIST_P_256, PGP_CURVE_NIST_P_384, PGP_CURVE_NIST_P_521};
#if defined(ENABLE_BRAINPOOL)
    curves.insert(curves.end(), {PGP_CURVE_BP256, PGP_CURVE_BP384, PGP_CURVE_BP512});
#endif
    return curves;
}

TEST_F(rnp_tests, test_ecdh_kem)
{
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> symmetric_key;
    std::vector<uint8_t> symmetric_key2;
    ecdh_kem_key_t       key_pair;
    auto                 curve_list = nist_and_brainpool_curves();
    curve_list.push_back(PGP_CURVE_25519);

    for (auto curve : curve_list) {
        /* keygen */
        assert_rnp_success(
          ec_key_t::generate_ecdh_kem_key_pair(&global_ctx.rng, &key_pair, curve));

        /* kem encaps / decaps */
        assert_rnp_success(
          key_pair.pub.encapsulate(&global_ctx.rng, ciphertext, symmetric_key));
        assert_rnp_success(
          key_pair.priv.decapsulate(&global_ctx.rng, ciphertext, symmetric_key2));

        /* both parties should have the same key share */
        assert_int_equal(symmetric_key.size(), symmetric_key2.size());
        assert_memory_equal(symmetric_key.data(), symmetric_key2.data(), symmetric_key.size());

        /* test invalid ciphertext */
        ciphertext.data()[4] += 1;
        if (curve != PGP_CURVE_25519) { // Curve25519 accepts any 32-byte array
            /* decapsulate reports the failure via the return code, not via an exception */
            assert_rnp_failure(
              key_pair.priv.decapsulate(&global_ctx.rng, ciphertext, symmetric_key));
        }
    }
}

TEST_F(rnp_tests, test_exdsa)
{
    pgp_hash_alg_t       hash_alg = PGP_HASH_SHA256;
    std::vector<uint8_t> msg(32);
    exdsa_key_t          key_pair;
    auto                 curve_list = nist_and_brainpool_curves();
    curve_list.push_back(PGP_CURVE_ED25519);

    for (auto curve : curve_list) {
        /* keygen */
        assert_rnp_success(
          ec_key_t::generate_exdsa_key_pair(&global_ctx.rng, &key_pair, curve));

        /* sign and verify */
        std::vector<uint8_t> sig;
        assert_rnp_success(
          key_pair.priv.sign(&global_ctx.rng, sig, msg.data(), msg.size(), hash_alg));
        assert_rnp_success(key_pair.pub.verify(sig, msg.data(), msg.size(), hash_alg));

        /* test invalid msg / hash */
        msg.data()[4] -= 1;
        assert_rnp_failure(key_pair.pub.verify(sig, msg.data(), msg.size(), hash_alg));

        /* test invalid sig */
        msg.data()[4] += 1;
        sig.data()[4] -= 1;
        assert_rnp_failure(key_pair.pub.verify(sig, msg.data(), msg.size(), hash_alg));
    }
}

TEST_F(rnp_tests, test_x25519_x448_native_kem)
{
    /* native X25519 KEM encryption roundtrip */
    {
        std::vector<uint8_t> priv, pub;
        assert_rnp_success(generate_x25519_native(&global_ctx.rng, priv, pub));
        assert_int_equal(pub.size(), X25519_KEY_LEN);

        const std::vector<uint8_t> plaintext(32, 0xa7);
        pgp_x25519_encrypted_t     enc;
        assert_rnp_success(x25519_native_encrypt(
          &global_ctx.rng, pub, plaintext.data(), plaintext.size(), &enc));
        assert_int_equal(enc.eph_key.size(), X25519_KEY_LEN);

        std::vector<uint8_t> dec(X25519_KEY_LEN);
        size_t               dec_len = dec.size();
        assert_rnp_success(
          x25519_native_decrypt(&global_ctx.rng, {pub, priv}, &enc, dec.data(), &dec_len));
        assert_int_equal(dec_len, plaintext.size());
        assert_memory_equal(dec.data(), plaintext.data(), dec_len);

        /* decryption with the shared secret already derived (PKCS#11 / smartcard) */
        std::vector<uint8_t>   shared;
        ecdh_kem_private_key_t privkey(priv, PGP_CURVE_25519);
        assert_rnp_success(privkey.decapsulate(&global_ctx.rng, enc.eph_key, shared));
        rnp::secure_bytes dec_secret;
        assert_rnp_success(
          x25519_decrypt_with_secret(dec_secret, pub, enc, shared.data(), shared.size()));
        assert_int_equal(dec_secret.size(), plaintext.size());
        assert_memory_equal(dec_secret.data(), plaintext.data(), dec_secret.size());

        /* public-only key material validates without the secret scalar */
        pgp_x25519_key_t pub_only{pub, {}};
        assert_rnp_success(x25519_validate_key_native(&global_ctx.rng, &pub_only, false));
        assert_rnp_failure(x25519_validate_key_native(&global_ctx.rng, &pub_only, true));
        pgp_x25519_key_t full_key{pub, priv};
        assert_rnp_success(x25519_validate_key_native(&global_ctx.rng, &full_key, true));

        /* a public key which does not match the secret key must be rejected */
        std::vector<uint8_t> priv2, pub2;
        assert_rnp_success(generate_x25519_native(&global_ctx.rng, priv2, pub2));
        pgp_x25519_key_t wrong_key{pub2, priv};
        assert_rnp_failure(x25519_validate_key_native(&global_ctx.rng, &wrong_key, true));
        pgp_x25519_key_t wrong_pub_only{pub2, {}};
        assert_rnp_success(
          x25519_validate_key_native(&global_ctx.rng, &wrong_pub_only, false));
    }

    /* native X448 KEM encryption roundtrip: the ephemeral key is 56 bytes,
     * regression test for the wrong X448 size check in x448_native_decrypt */
    {
        std::vector<uint8_t> priv, pub;
        assert_rnp_success(generate_x448_native(&global_ctx.rng, priv, pub));
        assert_int_equal(pub.size(), X448_KEY_LEN);

        const std::vector<uint8_t> plaintext(32, 0x5a);
        pgp_x448_encrypted_t       enc;
        assert_rnp_success(
          x448_native_encrypt(&global_ctx.rng, pub, plaintext.data(), plaintext.size(), &enc));
        assert_int_equal(enc.eph_key.size(), X448_KEY_LEN);

        std::vector<uint8_t> dec(X448_KEY_LEN);
        size_t               dec_len = dec.size();
        assert_rnp_success(
          x448_native_decrypt(&global_ctx.rng, {pub, priv}, &enc, dec.data(), &dec_len));
        assert_int_equal(dec_len, plaintext.size());
        assert_memory_equal(dec.data(), plaintext.data(), dec_len);

        std::vector<uint8_t>   shared;
        ecdh_kem_private_key_t privkey(priv, PGP_CURVE_448);
        assert_rnp_success(privkey.decapsulate(&global_ctx.rng, enc.eph_key, shared));
        rnp::secure_bytes dec_secret;
        assert_rnp_success(
          x448_decrypt_with_secret(dec_secret, pub, enc, shared.data(), shared.size()));
        assert_int_equal(dec_secret.size(), plaintext.size());
        assert_memory_equal(dec_secret.data(), plaintext.data(), dec_secret.size());

        pgp_x448_key_t pub_only{pub, {}};
        assert_rnp_success(x448_validate_key_native(&global_ctx.rng, &pub_only, false));
        assert_rnp_failure(x448_validate_key_native(&global_ctx.rng, &pub_only, true));
        pgp_x448_key_t full_key{pub, priv};
        assert_rnp_success(x448_validate_key_native(&global_ctx.rng, &full_key, true));

        /* a public key which does not match the secret key must be rejected */
        std::vector<uint8_t> priv2, pub2;
        assert_rnp_success(generate_x448_native(&global_ctx.rng, priv2, pub2));
        pgp_x448_key_t wrong_key{pub2, priv};
        assert_rnp_failure(x448_validate_key_native(&global_ctx.rng, &wrong_key, true));
        pgp_x448_key_t wrong_pub_only{pub2, {}};
        assert_rnp_success(x448_validate_key_native(&global_ctx.rng, &wrong_pub_only, false));
    }
}

TEST_F(rnp_tests, test_ed25519_ed448_native_validate_key)
{
    {
        std::vector<uint8_t> priv, pub;
        assert_rnp_success(generate_ed25519_native(&global_ctx.rng, priv, pub));
        assert_int_equal(priv.size(), ED25519_KEY_LEN);
        assert_int_equal(pub.size(), ED25519_KEY_LEN);

        pgp_ed25519_key_t pub_only{pub, {}};
        assert_rnp_success(ed25519_validate_key_native(&global_ctx.rng, &pub_only, false));
        assert_rnp_failure(ed25519_validate_key_native(&global_ctx.rng, &pub_only, true));
        pgp_ed25519_key_t full_key{pub, priv};
        assert_rnp_success(ed25519_validate_key_native(&global_ctx.rng, &full_key, true));

        /* a public key which does not match the secret key must be rejected */
        std::vector<uint8_t> priv2, pub2;
        assert_rnp_success(generate_ed25519_native(&global_ctx.rng, priv2, pub2));
        pgp_ed25519_key_t wrong_key{pub2, priv};
        assert_rnp_failure(ed25519_validate_key_native(&global_ctx.rng, &wrong_key, true));
    }
    {
        std::vector<uint8_t> priv, pub;
        assert_rnp_success(generate_ed448_native(&global_ctx.rng, priv, pub));
        assert_int_equal(priv.size(), ED448_KEY_LEN);
        assert_int_equal(pub.size(), ED448_KEY_LEN);

        pgp_ed448_key_t pub_only{pub, {}};
        assert_rnp_success(ed448_validate_key_native(&global_ctx.rng, &pub_only, false));
        assert_rnp_failure(ed448_validate_key_native(&global_ctx.rng, &pub_only, true));
        pgp_ed448_key_t full_key{pub, priv};
        assert_rnp_success(ed448_validate_key_native(&global_ctx.rng, &full_key, true));

        /* a public key which does not match the secret key must be rejected */
        std::vector<uint8_t> priv2, pub2;
        assert_rnp_success(generate_ed448_native(&global_ctx.rng, priv2, pub2));
        pgp_ed448_key_t wrong_key{pub2, priv};
        assert_rnp_failure(ed448_validate_key_native(&global_ctx.rng, &wrong_key, true));
    }
}

#endif
