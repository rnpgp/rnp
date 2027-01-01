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

#include "key.hpp"

#include "rnp_tests.h"
#include "support.h"
#include "keygen.hpp"
#include "key_material.hpp"
#include "crypto/s2k.h"

bool
rsa_sec_empty(const pgp::KeyMaterial &key)
{
    auto &rsa = dynamic_cast<const pgp::RSAKeyMaterial &>(key);
    return mpi_empty(rsa.d()) && mpi_empty(rsa.p()) && mpi_empty(rsa.q()) &&
           mpi_empty(rsa.u());
}

bool
rsa_sec_filled(const pgp::KeyMaterial &key)
{
    auto &rsa = dynamic_cast<const pgp::RSAKeyMaterial &>(key);
    return !mpi_empty(rsa.d()) && !mpi_empty(rsa.p()) && !mpi_empty(rsa.q()) &&
           !mpi_empty(rsa.u());
}

/* This test loads a .gpg keyring and tests protect/unprotect functionality.
 * There is also some lock/unlock testing in here, since the two are
 * somewhat related.
 */
TEST_F(rnp_tests, test_key_protect_load_pgp)
{
    rnp::Key *         key = nullptr;
    static const char *keyids[] = {"7bc6709b15c23a4a", // primary
                                   "1ed63ee56fadc34d",
                                   "1d7e8a5393c997a8",
                                   "8a05b89fad5aded1",
                                   "2fcadf05ffa501bb", // primary
                                   "54505a936a4a970e",
                                   "326ef111425d14a5"};

    // load our keyring and do some quick checks
    {
        pgp_source_t src = {};
        auto         ks = new rnp::KeyStore(global_ctx);

        assert_rnp_success(init_file_src(&src, "data/keyrings/1/secring.gpg"));
        assert_rnp_success(ks->load_pgp(src));
        src.close();

        for (size_t i = 0; i < ARRAY_SIZE(keyids); i++) {
            rnp::Key *tmp = rnp_tests_get_key_by_id(ks, keyids[i]);
            assert_non_null(tmp);
            // all keys in this keyring are encrypted and thus should be both protected and
            // locked initially
            assert_true(tmp->is_protected());
            assert_true(tmp->is_locked());
        }

        rnp::Key *tmp = rnp_tests_get_key_by_id(ks, keyids[0]);
        assert_non_null(tmp);

        // steal this key from the store
        key = new rnp::Key(*tmp);
        assert_non_null(key);
        delete ks;
    }

    // confirm that this key is indeed RSA
    assert_int_equal(key->alg(), PGP_PKA_RSA);

    // confirm key material is currently all NULL (in other words, the key is locked)
    assert_true(rsa_sec_empty(*key->material()));

    // try to unprotect with a failing password provider
    pgp_password_provider_t pprov(failing_password_callback);
    assert_false(key->unprotect(pprov, global_ctx));

    // try to unprotect with an incorrect password
    pprov = {string_copy_password_callback, (void *) "badpass"};
    assert_false(key->unprotect(pprov, global_ctx));

    // unprotect with the correct password
    pprov = {string_copy_password_callback, (void *) "password"};
    assert_true(key->unprotect(pprov, global_ctx));
    assert_false(key->is_protected());

    // should still be locked
    assert_true(key->is_locked());

    // confirm secret key material is still NULL
    assert_true(rsa_sec_empty(*key->material()));

    // unlock (no password required since the key is not protected)
    pprov = {asserting_password_callback};
    assert_true(key->unlock(pprov));
    assert_false(key->is_locked());

    // secret key material should be available
    assert_true(rsa_sec_filled(*key->material()));

    // save the secret MPIs for some later comparisons
    auto &rsa = dynamic_cast<const pgp::RSAKeyMaterial &>(*key->material());
    auto  d = rsa.d();
    auto  p = rsa.p();
    auto  q = rsa.q();
    auto  u = rsa.u();

    // confirm that packets[0] is no longer encrypted
    {
        auto                     ks = new rnp::KeyStore(global_ctx);
        const rnp::secure_bytes &raw = key->rawpkt().data();
        rnp::MemorySource        memsrc(raw.data(), raw.size(), false);

        assert_rnp_success(ks->load_pgp(memsrc.src()));

        // grab the first key
        rnp::Key *reloaded_key = NULL;
        assert_non_null(reloaded_key = rnp_tests_get_key_by_id(ks, keyids[0]));
        assert_non_null(reloaded_key);

        // should not be locked, nor protected
        assert_false(reloaded_key->is_locked());
        assert_false(reloaded_key->is_protected());
        // secret key material should not be NULL
        auto &rsar = dynamic_cast<const pgp::RSAKeyMaterial &>(*reloaded_key->material());
        assert_false(mpi_empty(rsar.d()));
        assert_false(mpi_empty(rsar.p()));
        assert_false(mpi_empty(rsar.q()));
        assert_false(mpi_empty(rsar.u()));

        // compare MPIs of the reloaded key, with the unlocked key from earlier
        assert_true(rsa.d() == rsar.d());
        assert_true(rsa.p() == rsar.p());
        assert_true(rsa.q() == rsar.q());
        assert_true(rsa.u() == rsar.u());
        // negative test to try to ensure the above is a valid test
        assert_false(rsa.d() == rsar.p());

        // lock it
        assert_true(reloaded_key->lock());
        assert_true(reloaded_key->is_locked());
        // confirm that secret MPIs are NULL again
        assert_true(rsa_sec_empty(*reloaded_key->material()));
        // unlock it (no password, since it's not protected)
        pgp_password_provider_t pprov(asserting_password_callback);
        assert_true(reloaded_key->unlock(pprov));
        assert_false(reloaded_key->is_locked());
        // compare MPIs of the reloaded key, with the unlocked key from earlier
        auto &rsar2 = dynamic_cast<const pgp::RSAKeyMaterial &>(*reloaded_key->material());
        assert_true(rsa.d() == rsar2.d());
        assert_true(rsa.p() == rsar2.p());
        assert_true(rsa.q() == rsar2.q());
        assert_true(rsa.u() == rsar2.u());

        delete ks;
    }

    // lock
    assert_true(key->lock());

    // try to protect (will fail when key is locked)
    assert_false(key->protect({}, "newpass", global_ctx));
    assert_false(key->is_protected());

    // unlock
    pprov = {asserting_password_callback};
    assert_true(key->unlock(pprov));
    assert_false(key->is_locked());

    // protect with an explicit new password; the provider is not consulted
    pprov = {failing_password_callback};
    assert_true(key->protect({}, "newpass", global_ctx));
    assert_true(key->is_protected());

    // lock
    assert_true(key->lock());
    assert_true(key->is_locked());

    // try to unlock with old password
    pprov = {string_copy_password_callback, (void *) "password"};
    assert_false(key->unlock(pprov));
    assert_true(key->is_locked());

    // unlock with new password
    pprov = {string_copy_password_callback, (void *) "newpass"};
    assert_true(key->unlock(pprov));
    assert_false(key->is_locked());

    // compare secret MPIs with those from earlier
    auto &rsa2 = dynamic_cast<const pgp::RSAKeyMaterial &>(*key->material());
    assert_true(rsa2.d() == d);
    assert_true(rsa2.p() == p);
    assert_true(rsa2.q() == q);
    assert_true(rsa2.u() == u);

    // cleanup
    delete key;
}

TEST_F(rnp_tests, test_key_protect_sec_data)
{
    rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
    auto &            rsa = dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params());
    rsa.set_bits(1024);

    rnp::CertParams cert;
    cert.userid = "test";

    rnp::BindingParams binding;

    /* generate raw unprotected keypair */
    rnp::Key                skey, pkey, ssub, psub;
    pgp_password_provider_t prov = {};
    assert_true(keygen.generate(cert, skey, pkey));
    assert_true(keygen.generate(binding, skey, pkey, ssub, psub, prov));
    assert_false(skey.pkt().sec_data.empty());
    assert_false(ssub.pkt().sec_data.empty());
    assert_true(pkey.pkt().sec_data.empty());
    assert_true(psub.pkt().sec_data.empty());
    /* copy part of the cleartext secret key and save pointers for later checks */
    assert_true(skey.pkt().sec_data.size() >= 32);
    assert_true(ssub.pkt().sec_data.size() >= 32);
    uint8_t raw_skey[32];
    uint8_t raw_ssub[32];
    memcpy(raw_skey, skey.pkt().sec_data.data(), 32);
    memcpy(raw_ssub, ssub.pkt().sec_data.data(), 32);
    pgp_key_pkt_t *skeypkt;
    pgp_key_pkt_t *ssubpkt;
    /* protect key and subkey */
    pgp_password_provider_t     pprov(string_copy_password_callback, (void *) "password");
    rnp_key_protection_params_t prot = {};
    assert_true(skey.protect(prot, "password", global_ctx));
    assert_true(ssub.protect(prot, "password", global_ctx));
    assert_int_not_equal(memcmp(raw_skey, skey.pkt().sec_data.data(), 32), 0);
    assert_int_not_equal(memcmp(raw_ssub, ssub.pkt().sec_data.data(), 32), 0);
    /* make sure rawpkt is also protected */
    skeypkt = new pgp_key_pkt_t();
    {
        const rnp::secure_bytes &raw = skey.rawpkt().data();
        rnp::MemorySource        skeysrc(raw.data(), raw.size(), false);
        assert_rnp_success(skeypkt->parse(skeysrc.src()));
    }
    assert_int_not_equal(memcmp(raw_skey, skeypkt->sec_data.data(), 32), 0);
    assert_int_equal(skeypkt->sec_protection.s2k.specifier, PGP_S2KS_ITERATED_AND_SALTED);
    delete skeypkt;
    ssubpkt = new pgp_key_pkt_t();
    {
        const rnp::secure_bytes &raw = ssub.rawpkt().data();
        rnp::MemorySource        ssubsrc(raw.data(), raw.size(), false);
        assert_rnp_success(ssubpkt->parse(ssubsrc.src()));
    }
    assert_int_not_equal(memcmp(raw_ssub, ssubpkt->sec_data.data(), 32), 0);
    assert_int_equal(ssubpkt->sec_protection.s2k.specifier, PGP_S2KS_ITERATED_AND_SALTED);
    delete ssubpkt;

    /* unlock and make sure sec_data is not decrypted */
    assert_true(skey.unlock(pprov));
    assert_true(ssub.unlock(pprov));
    assert_int_not_equal(memcmp(raw_skey, skey.pkt().sec_data.data(), 32), 0);
    assert_int_not_equal(memcmp(raw_ssub, ssub.pkt().sec_data.data(), 32), 0);
    /* unprotect key */
    assert_true(skey.unprotect(pprov, global_ctx));
    assert_true(ssub.unprotect(pprov, global_ctx));
    assert_int_equal(memcmp(raw_skey, skey.pkt().sec_data.data(), 32), 0);
    assert_int_equal(memcmp(raw_ssub, ssub.pkt().sec_data.data(), 32), 0);
    /* protect it back  with another password */
    pgp_password_provider_t pprov2(string_copy_password_callback, (void *) "password2");
    assert_true(skey.protect(prot, "password2", global_ctx));
    assert_true(ssub.protect(prot, "password2", global_ctx));
    assert_int_not_equal(memcmp(raw_skey, skey.pkt().sec_data.data(), 32), 0);
    assert_int_not_equal(memcmp(raw_ssub, ssub.pkt().sec_data.data(), 32), 0);
    assert_false(skey.unlock(pprov));
    assert_false(ssub.unlock(pprov));
    assert_true(skey.unlock(pprov2));
    assert_true(ssub.unlock(pprov2));
    assert_true(skey.lock());
    assert_true(ssub.lock());
    /* make sure rawpkt is also protected */
    skeypkt = new pgp_key_pkt_t();
    {
        const rnp::secure_bytes &raw = skey.rawpkt().data();
        rnp::MemorySource        skey2src(raw.data(), raw.size(), false);
        assert_rnp_success(skeypkt->parse(skey2src.src()));
    }
    assert_int_not_equal(memcmp(raw_skey, skeypkt->sec_data.data(), 32), 0);
    assert_int_equal(skeypkt->sec_protection.s2k.specifier, PGP_S2KS_ITERATED_AND_SALTED);
    delete skeypkt;
    ssubpkt = new pgp_key_pkt_t();
    {
        const rnp::secure_bytes &raw = ssub.rawpkt().data();
        rnp::MemorySource        ssub2src(raw.data(), raw.size(), false);
        assert_rnp_success(ssubpkt->parse(ssub2src.src()));
    }
    assert_int_not_equal(memcmp(raw_ssub, ssubpkt->sec_data.data(), 32), 0);
    assert_int_equal(ssubpkt->sec_protection.s2k.specifier, PGP_S2KS_ITERATED_AND_SALTED);
    delete ssubpkt;
}

TEST_F(rnp_tests, test_key_protect_sec_data_algs)
{
    /* secret key fields are written to and parsed from the packet bodies: check that they are
     * kept as is over protect/unprotect for each algorithm */
    struct {
        pgp_pubkey_alg_t alg;
        bool             primary;
    } keys[] = {
        {PGP_PKA_RSA, true},
#if defined(ENABLE_CRYPTO_REFRESH)
        {PGP_PKA_ED25519, true},
        {PGP_PKA_X25519, false},
        {PGP_PKA_X448, false},
        {PGP_PKA_ED448, true},
#endif
#if defined(ENABLE_PQC)
        {PGP_PKA_KYBER768_X25519, false},
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
        {PGP_PKA_KYBER1024_X448, false},
        {PGP_PKA_DILITHIUM3_ED25519, true},
        {PGP_PKA_DILITHIUM5_ED448, true},
        {PGP_PKA_SPHINCSPLUS_SHAKE_128f, true},
#endif
    };

    for (size_t i = 0; i < ARRAY_SIZE(keys); i++) {
        rnp::KeygenParams keygen(keys[i].alg, global_ctx);
        if (keys[i].alg == PGP_PKA_RSA) {
            auto &rsa = dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params());
            rsa.set_bits(1024);
        }
        pgp_key_pkt_t seckey;
        assert_true(keygen.generate(seckey, keys[i].primary));
        auto cleartext = seckey.sec_data;
        assert_false(cleartext.empty());
        /* protect */
        seckey.sec_protection.s2k.usage = PGP_S2KU_ENCRYPTED_AND_HASHED;
        seckey.sec_protection.s2k.specifier = PGP_S2KS_ITERATED_AND_SALTED;
        seckey.sec_protection.s2k.hash_alg = PGP_HASH_SHA256;
        seckey.sec_protection.s2k.iterations = pgp_s2k_round_iterations(1024);
        seckey.sec_protection.symm_alg = PGP_SA_AES_256;
        seckey.sec_protection.cipher_mode = PGP_CIPHER_MODE_CFB;
        assert_rnp_success(encrypt_secret_key(&seckey, "password", global_ctx.rng));
        assert_false(seckey.material->secret());
        assert_true(seckey.sec_data != cleartext);
        /* unprotect */
        assert_rnp_failure(decrypt_secret_key(&seckey, "wrong"));
        assert_false(seckey.material->secret());
        assert_rnp_success(decrypt_secret_key(&seckey, "password"));
        assert_true(seckey.material->secret());
        /* write cleartext secret fields once again and parse them back */
        seckey.sec_protection.s2k.usage = PGP_S2KU_NONE;
        assert_rnp_success(encrypt_secret_key(&seckey, NULL, global_ctx.rng));
        assert_true(seckey.sec_data == cleartext);
        seckey.material->clear_secret();
        assert_false(seckey.material->secret());
        assert_rnp_success(decrypt_secret_key(&seckey, NULL));
        assert_true(seckey.material->secret());
        assert_rnp_success(encrypt_secret_key(&seckey, NULL, global_ctx.rng));
        assert_true(seckey.sec_data == cleartext);
    }
}

TEST_F(rnp_tests, test_key_rawpkt_sec_data)
{
    /* For an unprotected key the raw packet keeps the secret key fields in the clear, so its
     * storage must be released securely. This is a property of the type, hence it is verified
     * at compile time. */
    static_assert(std::is_same<decltype(std::declval<rnp::Key &>().rawpkt().data()),
                               const rnp::secure_bytes &>::value,
                  "Key's raw packet must be kept in rnp::secure_bytes");

    rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
    auto &            rsa = dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params());
    rsa.set_bits(1024);

    rnp::CertParams cert;
    cert.userid = "test";
    rnp::Key skey, pkey;
    assert_true(keygen.generate(cert, skey, pkey));
    assert_false(skey.is_protected());

    /* parse the raw packet and fill the secret fields from it, as the key constructor does */
    auto parse_rawpkt = [&skey](pgp_key_pkt_t &pkt) {
        const rnp::secure_bytes &raw = skey.rawpkt().data();
        rnp::MemorySource        src(raw.data(), raw.size(), false);
        assert_rnp_success(pkt.parse(src.src()));
        if (pkt.sec_protection.s2k.usage == PGP_S2KU_NONE) {
            assert_rnp_success(decrypt_secret_key(&pkt, NULL));
        }
    };
    {
        pgp_key_pkt_t pkt;
        parse_rawpkt(pkt);
        assert_true(pkt.material->secret());
        assert_true(pkt.sec_data == skey.pkt().sec_data);
    }

    /* protect the key: the raw packet is replaced with the protected one */
    pgp_password_provider_t     pprov(string_copy_password_callback, (void *) "password");
    rnp_key_protection_params_t prot = {};
    assert_true(skey.protect(prot, "password", global_ctx));
    assert_true(skey.is_protected());
    {
        pgp_key_pkt_t pkt;
        parse_rawpkt(pkt);
        assert_false(pkt.material->secret());
        assert_true(pkt.sec_protection.s2k.usage != PGP_S2KU_NONE);
    }

    /* unprotect it back: write_sec_rawpkt() stores the cleartext fields once again */
    assert_true(skey.unprotect(pprov, global_ctx));
    assert_false(skey.is_protected());
    {
        pgp_key_pkt_t pkt;
        parse_rawpkt(pkt);
        assert_true(pkt.material->secret());
        assert_true(pkt.sec_protection.s2k.usage == PGP_S2KU_NONE);
        assert_true(pkt.sec_data == skey.pkt().sec_data);
    }

    /* a copy of the key has the same raw packet */
    rnp::Key copy(skey);
    assert_true(copy.rawpkt().data() == skey.rawpkt().data());
}

TEST_F(rnp_tests, test_hardware_key_strength_policy)
{
    /* A 1024-bit RSA key is below the FIPS 112-bit strength floor. Software
     * keys are left to the OpenSSL FIPS provider, but hardware-backed keys
     * bypass it and must be rejected by the profile at use time. */
    rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
    auto &            rsap = dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params());
    rsap.set_bits(1024);
    keygen.set_version(PGP_V4);
    rnp::CertParams cert;
    cert.userid = "weak <weak@rnp>";
    rnp::Key skey, pkey;
    assert_true(keygen.generate(cert, skey, pkey));

    auto     fips = rnp::compile_security_profile(rnp::BuiltinProfile::Fips);
    uint64_t now = 1800000000; /* 2027-01-15, before the 2031 transition rules */

    assert_true(rnp::check_hardware_key_strength(fips, pkey, now) ==
                rnp::SecurityVerdict::Allow);
    assert_true(rnp::check_key_use_policy(fips, pkey, rnp::SecurityAction::SignData, now) ==
                rnp::SecurityVerdict::Allow);

    pkey.set_external(true);
    assert_true(rnp::check_hardware_key_strength(fips, pkey, now) ==
                rnp::SecurityVerdict::Deny);
    assert_true(rnp::check_key_use_policy(fips, pkey, rnp::SecurityAction::SignData, now) ==
                rnp::SecurityVerdict::Deny);
    assert_true(rnp::check_key_use_policy(fips, pkey, rnp::SecurityAction::GenerateKey, now) ==
                rnp::SecurityVerdict::Deny);
}

#if defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_key_protect_v6_argon2)
{
    /* generate an unprotected v6 secret key */
    rnp::KeygenParams keygen(PGP_PKA_EDDSA, global_ctx);
    keygen.set_version(PGP_V6);
    rnp::CertParams cert;
    cert.userid = "v6 <v6@rnp>";
    rnp::Key skey, pkey;
    assert_true(keygen.generate(cert, skey, pkey));
    assert_int_equal(skey.pkt().version, PGP_V6);

    /* default protection must use the second recommended Argon2id parameter
     * set (RFC 9106): t=3, p=4, m=2^16 (64 MiB) - fast and memory-friendly */
    pgp_password_provider_t     pprov(string_copy_password_callback, (void *) "password");
    rnp_key_protection_params_t prot = {};
    assert_true(skey.protect(prot, "password", global_ctx));
    {
        pgp_key_pkt_t pkt;
        {
            const rnp::secure_bytes &raw = skey.rawpkt().data();
            rnp::MemorySource        src(raw.data(), raw.size(), false);
            assert_rnp_success(pkt.parse(src.src()));
        }
        assert_int_equal(pkt.sec_protection.s2k.usage, PGP_S2KU_AEAD);
        assert_int_equal(pkt.sec_protection.s2k.specifier, PGP_S2KS_ARGON2);
        assert_int_equal(pkt.sec_protection.s2k.argon2_t, PGP_S2K_ARGON2_DEFAULT_T);
        assert_int_equal(pkt.sec_protection.s2k.argon2_p, PGP_S2K_ARGON2_DEFAULT_P);
        assert_int_equal(pkt.sec_protection.s2k.argon2_encoded_m, PGP_S2K_ARGON2_DEFAULT_M);
    }
    assert_true(skey.unlock(pprov));
    assert_true(skey.lock());

    /* caller-supplied parameters must be respected */
    assert_true(skey.unlock(pprov));
    rnp_key_protection_params_t prot2 = {};
    prot2.argon2_t = 1;
    prot2.argon2_p = 2;
    prot2.argon2_m_kib = 8192; /* 8 MiB */
    assert_true(skey.protect(prot2, "password", global_ctx));
    {
        pgp_key_pkt_t pkt;
        {
            const rnp::secure_bytes &raw = skey.rawpkt().data();
            rnp::MemorySource        src(raw.data(), raw.size(), false);
            assert_rnp_success(pkt.parse(src.src()));
        }
        assert_int_equal(pkt.sec_protection.s2k.usage, PGP_S2KU_AEAD);
        assert_int_equal(pkt.sec_protection.s2k.specifier, PGP_S2KS_ARGON2);
        assert_int_equal(pkt.sec_protection.s2k.argon2_t, 1);
        assert_int_equal(pkt.sec_protection.s2k.argon2_p, 2);
        assert_int_equal(pkt.sec_protection.s2k.argon2_encoded_m, 13); /* log2(8192 KiB) */
    }
    assert_true(skey.unlock(pprov));

    /* invalid parameter combinations must be rejected instead of producing a
     * key which cannot be unlocked: m below the 8 * p KiB minimum, and values
     * which are truncated to zero when narrowed down to the on-wire type */
    assert_true(skey.unlock(pprov));
    rnp_key_protection_params_t protbad = {};
    protbad.argon2_t = 1;
    protbad.argon2_p = 4;
    protbad.argon2_m_kib = 16; /* below 8 * p = 32 KiB */
    assert_false(skey.protect(protbad, "password", global_ctx));
    protbad.argon2_p = 256; /* truncated to zero */
    assert_false(skey.protect(protbad, "password", global_ctx));
    protbad.argon2_p = 4;
    protbad.argon2_m_kib = (size_t) 1 << (PGP_S2K_ARGON2_MAX_M + 1); /* 4 GiB, above cap */
    assert_false(skey.protect(protbad, "password", global_ctx));
    /* the failed protection attempts did not touch the key */
    {
        pgp_key_pkt_t pkt;
        {
            const rnp::secure_bytes &raw = skey.rawpkt().data();
            rnp::MemorySource        src(raw.data(), raw.size(), false);
            assert_rnp_success(pkt.parse(src.src()));
        }
        assert_int_equal(pkt.sec_protection.s2k.argon2_t, 1);
        assert_int_equal(pkt.sec_protection.s2k.argon2_p, 2);
        assert_int_equal(pkt.sec_protection.s2k.argon2_encoded_m, 13);
    }
    assert_true(skey.unlock(pprov));

    /* parameter validity constraints, shared with the key derivation */
    assert_true(pgp_s2k_argon2_params_valid(1, 4, 21)); /* RFC 9106 first set */
    assert_true(pgp_s2k_argon2_params_valid(3, 4, PGP_S2K_ARGON2_DEFAULT_M));
    assert_true(pgp_s2k_argon2_params_valid(1, 1, PGP_S2K_ARGON2_MAX_M));
    assert_false(pgp_s2k_argon2_params_valid(1, 1, PGP_S2K_ARGON2_MAX_M + 1));
    assert_false(pgp_s2k_argon2_params_valid(0, 4, 16));
    assert_false(pgp_s2k_argon2_params_valid(3, 0, 16));
    assert_true(pgp_s2k_argon2_params_valid(PGP_S2K_ARGON2_MAX_T, 4, 16));
    assert_false(pgp_s2k_argon2_params_valid(PGP_S2K_ARGON2_MAX_T + 1, 4, 16));
    assert_true(pgp_s2k_argon2_params_valid(3, PGP_S2K_ARGON2_MAX_P, 16));
    assert_false(pgp_s2k_argon2_params_valid(3, PGP_S2K_ARGON2_MAX_P + 1, 16));
    assert_false(pgp_s2k_argon2_params_valid(1, 4, 4));  /* below 3 + ceil(log2(4)) */
    assert_false(pgp_s2k_argon2_params_valid(3, 4, 32)); /* over the wire maximum */
}

TEST_F(rnp_tests, test_s2k_argon2_oversized_rejected)
{
    /* Oversized on-wire parameters are rejected at parse time (the path used
     * for SKESK, secret-key and persistent-symmetric-key protection) and
     * again before derivation allocates any memory. */
    std::vector<uint8_t> body = {PGP_S2KS_ARGON2};
    body.insert(body.end(), 16, 0x11); /* salt */
    body.push_back(1);                 /* t */
    body.push_back(1);                 /* p */
    body.push_back(PGP_S2K_ARGON2_MAX_M + 1);
    pgp_packet_body_t pkt(body);
    pgp_s2k_t         s2k;
    assert_false(pkt.get(s2k));

    body.back() = PGP_S2K_ARGON2_MAX_M;
    pgp_packet_body_t pkt_ok(body);
    assert_true(pkt_ok.get(s2k));
    assert_int_equal(s2k.argon2_encoded_m, PGP_S2K_ARGON2_MAX_M);
    pgp_s2k_t valid_s2k = s2k;

    body[17] = PGP_S2K_ARGON2_MAX_T + 1;
    pgp_packet_body_t pkt_bad_t(body);
    assert_false(pkt_bad_t.get(s2k));

    body[17] = 1;
    body[18] = PGP_S2K_ARGON2_MAX_P + 1;
    pgp_packet_body_t pkt_bad_p(body);
    assert_false(pkt_bad_p.get(s2k));

    s2k = valid_s2k;
    s2k.argon2_encoded_m = PGP_S2K_ARGON2_MAX_M + 1;
    uint8_t key[32] = {0};
    assert_false(pgp_s2k_derive_key(&s2k, "password", key, sizeof(key)));
}
#endif
