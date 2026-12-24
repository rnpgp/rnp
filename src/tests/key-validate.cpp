/*
 * Copyright (c) 2018-2019 [Ribose Inc](https://www.ribose.com).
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
#include "../librepgp/stream-packet.h"
#include "../librepgp/stream-armor.h"
#include "keygen.hpp"
#include "crypto/signatures.h"
#include "crypto/mem.h"

static bool
all_keys_valid(const rnp::KeyStore *keyring, rnp::Key *except = NULL)
{
    char keyid[PGP_KEY_ID_SIZE * 2 + 3] = {0};

    for (auto &key : keyring->keys) {
        if ((!key.valid() || key.expired()) && (&key != except)) {
            if (!rnp::hex_encode(key.keyid().data(),
                                 key.keyid().size(),
                                 keyid,
                                 sizeof(keyid),
                                 rnp::HexFormat::Lowercase)) {
                throw std::exception();
            }
            RNP_LOG("key %s is not valid", keyid);
            return false;
        }
    }
    return true;
}

TEST_F(rnp_tests, test_key_validate)
{
    rnp::Key *key = nullptr;

    auto pubring = new rnp::KeyStore("data/keyrings/1/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    /* this keyring has one expired subkey */
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "1d7e8a5393c997a8"));
    assert_false(key->valid());
    assert_true(key->expired());
    assert_true(all_keys_valid(pubring, key));
    delete pubring;

    /* secret key is marked is expired as well */
    auto secring = new rnp::KeyStore("data/keyrings/1/secring.gpg", global_ctx);
    assert_true(secring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(secring, "1d7e8a5393c997a8"));
    assert_false(key->valid());
    assert_true(key->expired());
    assert_true(all_keys_valid(secring, key));
    delete secring;

    pubring = new rnp::KeyStore("data/keyrings/2/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_true(all_keys_valid(pubring));

    /* secret keyring doesn't have signatures - so keys are marked as invalid */
    secring = new rnp::KeyStore("data/keyrings/2/secring.gpg", global_ctx);
    assert_true(secring->load());
    assert_false(all_keys_valid(secring));
    /* but after adding signatures from public it is marked as valid */
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "dc70c124a50283f1"));
    assert_non_null(secring->import_key(*key, true));
    assert_true(all_keys_valid(secring));
    delete pubring;
    delete secring;

    pubring =
      new rnp::KeyStore("data/keyrings/3/pubring.kbx", global_ctx, rnp::KeyFormat::KBX);
    assert_true(pubring->load());
    assert_true(all_keys_valid(pubring));

    if (g10_enabled()) {
        secring = new rnp::KeyStore(
          "data/keyrings/3/private-keys-v1.d", global_ctx, rnp::KeyFormat::G10);
        rnp::KeyProvider key_provider(rnp_key_provider_store, pubring);
        assert_true(secring->load(&key_provider));
        assert_true(all_keys_valid(secring));
        delete secring;
    }
    delete pubring;

    pubring = new rnp::KeyStore("data/keyrings/4/pubring.pgp", global_ctx);
    assert_true(pubring->load());
    /* certification has signature with MD5 hash algorithm */
    assert_false(all_keys_valid(pubring));

    pubring->clear();
    /* add rule which allows MD5 */
    rnp::SecurityRule allow_md5(
      rnp::FeatureType::Hash, PGP_HASH_MD5, rnp::SecurityLevel::Default);
    allow_md5.override = true;
    global_ctx.profile.add_rule(allow_md5);
    assert_true(pubring->load());
    assert_true(all_keys_valid(pubring));
    pubring->clear();
    /* remove rule */
    assert_true(global_ctx.profile.del_rule(allow_md5));
    assert_true(pubring->load());
    assert_false(all_keys_valid(pubring));
    delete pubring;

    /* secret keyring doesn't have certifications - so marked as invalid */
    secring = new rnp::KeyStore("data/keyrings/4/secring.pgp", global_ctx);
    assert_true(secring->load());
    assert_false(all_keys_valid(secring));
    delete secring;

    pubring = new rnp::KeyStore("data/keyrings/5/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_true(all_keys_valid(pubring));
    delete pubring;

    secring = new rnp::KeyStore("data/keyrings/5/secring.gpg", global_ctx);
    assert_true(secring->load());
    assert_true(all_keys_valid(secring));
    delete secring;
}

#define DATA_PATH "data/test_forged_keys/"

static void
key_store_add(rnp::KeyStore *keyring, const char *keypath)
{
    pgp_source_t           keysrc = {};
    pgp_transferable_key_t tkey = {};

    assert_rnp_success(init_file_src(&keysrc, keypath));
    assert_rnp_success(process_pgp_key(keysrc, tkey, false));
    assert_true(keyring->add_ts_key(tkey));
    keysrc.close();
}

static bool
key_check(rnp::KeyStore *keyring, const std::string &keyid, bool valid, bool expired = false)
{
    rnp::Key *key = rnp_tests_get_key_by_id(keyring, keyid);
    return key && (key->validated()) && (key->valid() == valid) && (key->expired() == expired);
}

TEST_F(rnp_tests, test_forged_key_validate)
{
    auto pubring = new rnp::KeyStore("", global_ctx);

    /* load valid dsa-eg key */
    key_store_add(pubring, DATA_PATH "dsa-eg-pub.pgp");
    assert_true(key_check(pubring, "C8A10A7D78273E10", true));
    pubring->clear();

    /* load dsa-eg key with forged self-signature and binding. Subkey will not be valid as
     * well. */
    key_store_add(pubring, DATA_PATH "dsa-eg-pub-forged-key.pgp");
    assert_true(key_check(pubring, "C8A10A7D78273E10", false));
    assert_true(key_check(pubring, "02A5715C3537717E", false));
    pubring->clear();

    /* load dsa-eg key with forged key material */
    key_store_add(pubring, DATA_PATH "dsa-eg-pub-forged-material.pgp");
    rnp::Key *key = rnp_tests_get_key_by_id(pubring, "C8A10A7D78273E10");
    assert_null(key);
    /* malformed key material causes keyid change */
    key = rnp_tests_get_key_by_id(pubring, "C258AB3B54097B9B");
    assert_non_null(key);
    assert_false(key->valid());
    assert_false(key->expired());
    pubring->clear();

    /* load dsa-eg keypair with forged subkey binding signature */
    key_store_add(pubring, DATA_PATH "dsa-eg-pub-forged-subkey.pgp");
    assert_true(key_check(pubring, "02A5715C3537717E", false));
    assert_true(key_check(pubring, "C8A10A7D78273E10", true));
    pubring->clear();

    /* load valid eddsa key */
    key_store_add(pubring, DATA_PATH "ecc-25519-pub.pgp");
    assert_true(key_check(pubring, "CC786278981B0728", true));
    pubring->clear();

    /* load eddsa key with forged self-signature */
    key_store_add(pubring, DATA_PATH "ecc-25519-pub-forged-key.pgp");
    assert_true(key_check(pubring, "CC786278981B0728", false));
    pubring->clear();

    /* load eddsa key with forged key material */
    key_store_add(pubring, DATA_PATH "ecc-25519-pub-forged-material.pgp");
    key = rnp_tests_get_key_by_id(pubring, "1BEF78DF765B79A2");
    assert_non_null(key);
    assert_false(key->valid());
    assert_false(key->expired());
    pubring->clear();

    /* load valid ecdsa/ecdh p-256 keypair */
    key_store_add(pubring, DATA_PATH "ecc-p256-pub.pgp");
    assert_true(key_check(pubring, "23674F21B2441527", true));
    assert_true(key_check(pubring, "37E285E9E9851491", true));
    pubring->clear();

    /* load ecdsa/ecdh key with forged self-signature. Both valid since there is valid binding.
     */
    key_store_add(pubring, DATA_PATH "ecc-p256-pub-forged-key.pgp");
    assert_true(key_check(pubring, "23674F21B2441527", true));
    assert_true(key_check(pubring, "37E285E9E9851491", true));
    pubring->clear();

    /* load ecdsa/ecdh key with forged key material. Subkey is not valid as well. */
    key_store_add(pubring, DATA_PATH "ecc-p256-pub-forged-material.pgp");
    key = rnp_tests_get_key_by_id(pubring, "23674F21B2441527");
    assert_null(key);
    key = rnp_tests_get_key_by_id(pubring, "41DEA786D18E5184");
    assert_non_null(key);
    assert_false(key->valid());
    assert_false(key->expired());
    assert_true(key_check(pubring, "37E285E9E9851491", false));
    pubring->clear();

    /* load ecdsa/ecdh keypair with forged subkey binding signature */
    key_store_add(pubring, DATA_PATH "ecc-p256-pub-forged-subkey.pgp");
    assert_true(key_check(pubring, "37E285E9E9851491", false));
    assert_true(key_check(pubring, "23674F21B2441527", true));
    pubring->clear();

    /* load ecdsa/ecdh keypair without certification: valid since have binding */
    key_store_add(pubring, DATA_PATH "ecc-p256-pub-no-certification.pgp");
    assert_true(key_check(pubring, "23674F21B2441527", true));
    assert_true(key_check(pubring, "37E285E9E9851491", true));
    pubring->clear();

    /* load ecdsa/ecdh keypair without certification and invalid binding */
    key_store_add(pubring, DATA_PATH "ecc-p256-pub-no-cert-malf-binding.pgp");
    assert_true(key_check(pubring, "23674F21B2441527", false));
    assert_true(key_check(pubring, "37E285E9E9851491", false));
    pubring->clear();

    /* load ecdsa/ecdh keypair without subkey binding */
    key_store_add(pubring, DATA_PATH "ecc-p256-pub-no-binding.pgp");
    assert_true(key_check(pubring, "23674F21B2441527", true));
    assert_true(key_check(pubring, "37E285E9E9851491", false));
    pubring->clear();

    /* load valid rsa/rsa keypair */
    key_store_add(pubring, DATA_PATH "rsa-rsa-pub.pgp");
    /* it is valid only till year 2024 since SHA1 hash is used for signatures */
    assert_true(key_check(pubring, "2FB9179118898E8B", true));
    assert_true(key_check(pubring, "6E2F73008F8B8D6E", true));
    pubring->clear();
    /* load eddsa key which uses SHA1 signature and is created after the cutoff date */
    global_ctx.set_time(SHA1_KEY_FROM + 10);
    key_store_add(pubring, DATA_PATH "eddsa-2024-pub.pgp");
    assert_false(key_check(pubring, "980E3741F632212C", true));
    assert_false(key_check(pubring, "6DA00BF7F8B59B53", true));
    global_ctx.set_time(0);
    pubring->clear();

    /* load rsa/rsa key with forged self-signature. Valid because of valid binding. */
    key_store_add(pubring, DATA_PATH "rsa-rsa-pub-forged-key.pgp");
    assert_true(key_check(pubring, "2FB9179118898E8B", true));
    assert_true(key_check(pubring, "6E2F73008F8B8D6E", true));
    pubring->clear();

    /* load rsa/rsa key with forged key material. Subkey is not valid as well. */
    key_store_add(pubring, DATA_PATH "rsa-rsa-pub-forged-material.pgp");
    key = rnp_tests_get_key_by_id(pubring, "2FB9179118898E8B");
    assert_null(key);
    key = rnp_tests_get_key_by_id(pubring, "791B14952D8F906C");
    assert_non_null(key);
    assert_false(key->valid());
    assert_false(key->expired());
    assert_true(key_check(pubring, "6E2F73008F8B8D6E", false));
    pubring->clear();

    /* load rsa/rsa keypair with forged subkey binding signature */
    key_store_add(pubring, DATA_PATH "rsa-rsa-pub-forged-subkey.pgp");
    assert_true(key_check(pubring, "2FB9179118898E8B", true));
    assert_true(key_check(pubring, "6E2F73008F8B8D6E", false));
    pubring->clear();

    /* load rsa/rsa keypair with future creation date */
    key_store_add(pubring, DATA_PATH "rsa-rsa-pub-future-key.pgp");
    assert_true(key_check(pubring, "3D032D00EE1EC3F5", false));
    assert_true(key_check(pubring, "021085B640CE8DCE", false));
    pubring->clear();

    /* load eddsa/rsa keypair with certification with future creation date - valid because of
     * binding. */
    key_store_add(pubring, DATA_PATH "ecc-25519-pub-future-cert.pgp");
    assert_true(key_check(pubring, "D3B746FA852C2BE8", true));
    assert_true(key_check(pubring, "EB8C21ACDC15CA14", true));
    pubring->clear();

    /* load eddsa/rsa keypair with certification with future creation date - invalid because of
     * invalid binding. */
    key_store_add(pubring, DATA_PATH "ecc-25519-pub-future-cert-malf-bind.pgp");
    assert_true(key_check(pubring, "D3B746FA852C2BE8", false));
    assert_true(key_check(pubring, "EB8C21ACDC15CA14", false));
    pubring->clear();

    /* load ecdsa/rsa keypair with expired subkey */
    key_store_add(pubring, DATA_PATH "ecc-p256-pub-expired-subkey.pgp");
    assert_true(key_check(pubring, "23674F21B2441527", true));
    assert_true(key_check(pubring, "37E285E9E9851491", false, true));
    pubring->clear();

    /* load ecdsa/ecdh keypair with expired key */
    key_store_add(pubring, DATA_PATH "ecc-p256-pub-expired-key.pgp");
    assert_true(key_check(pubring, "23674F21B2441527", false, true));
    assert_true(key_check(pubring, "37E285E9E9851491", false));
    pubring->clear();

    delete pubring;
}

#define KEYSIG_PATH "data/test_key_validity/"

TEST_F(rnp_tests, test_forged_sign_subkey_no_backsig)
{
    /* Alice's ECDSA signing subkey bound to Basil's primary key. The binding signature has
     * no key flags, so the subkey is signing-capable by its algorithm, but it has no primary
     * key binding signature, which only Alice could make. Such binding must not be valid. */
    pgp_source_t           src = {};
    pgp_transferable_key_t alice;
    assert_rnp_success(init_file_src(&src, KEYSIG_PATH "alice-sign-sub-pub.pgp"));
    assert_rnp_success(process_pgp_key(src, alice, false));
    src.close();
    assert_int_equal(alice.subkeys.size(), 1);

    auto secring = new rnp::KeyStore(KEYSIG_PATH "basil-sec.asc", global_ctx);
    assert_true(secring->load());
    rnp::Key *basil = nullptr;
    assert_non_null(basil = rnp_tests_key_search(secring, "Basil <basil@rnp>"));
    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    assert_true(basil->unlock(pprov));

    pgp::pkt::Signature sig;
    basil->sign_init(
      global_ctx.rng, sig, PGP_HASH_SHA256, global_ctx.time(), basil->pkt().version);
    sig.set_type(PGP_SIG_SUBKEY);
    basil->sign_binding(alice.subkeys[0].subkey, sig, global_ctx);

    pgp_transferable_key_t forged;
    assert_rnp_success(init_file_src(&src, KEYSIG_PATH "basil-pub.asc"));
    assert_rnp_success(process_pgp_key(src, forged, false));
    src.close();
    forged.subkeys.push_back(alice.subkeys[0]);
    forged.subkeys[0].signatures.clear();
    forged.subkeys[0].signatures.push_back(sig);

    auto pubring = new rnp::KeyStore("", global_ctx);
    assert_true(pubring->add_ts_key(forged));
    rnp::Key *subkey = nullptr;
    assert_non_null(subkey = rnp_tests_get_key_by_id(pubring, "22F3A217C0E439CB"));
    assert_false(subkey->valid());

    delete pubring;
    delete secring;
}

TEST_F(rnp_tests, test_key_validity)
{
    /* Case1:
     * Keys: Alice [pub]
     * Alice is signed by Basil, but without the Basil's key.
     * Result: Alice [valid]
     */
    auto pubring = new rnp::KeyStore(KEYSIG_PATH "case1/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    rnp::Key *key = nullptr;
    assert_non_null(key = rnp_tests_key_search(pubring, "Alice <alice@rnp>"));
    assert_true(key->valid());
    assert_false(key->expired());
    delete pubring;

    /* Case2:
     * Keys: Alice [pub], Basil [pub]
     * Alice is signed by Basil, Basil is signed by Alice, but Alice's self-signature is
     * corrupted.
     * Result: Alice [invalid], Basil [valid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case2/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "0451409669FFDE3C"));
    assert_false(key->valid());
    assert_false(key->expired());
    assert_non_null(key = rnp_tests_key_search(pubring, "Basil <basil@rnp>"));
    assert_true(key->valid());
    assert_false(key->expired());
    delete pubring;

    /* Case3:
     * Keys: Alice [pub], Basil [pub]
     * Alice is signed by Basil, but doesn't have self-signature
     * Result: Alice [invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case3/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "0451409669FFDE3C"));
    assert_false(key->valid());
    assert_false(key->expired());
    assert_non_null(key = rnp_tests_key_search(pubring, "Basil <basil@rnp>"));
    assert_true(key->valid());
    assert_false(key->expired());
    delete pubring;

    /* Case4:
     * Keys Alice [pub, sub]
     * Alice subkey has invalid binding signature
     * Result: Alice [valid], Alice sub [invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case4/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_key_search(pubring, "Alice <alice@rnp>"));
    assert_true(key->valid());
    assert_false(key->expired());
    assert_int_equal(key->subkey_count(), 1);
    rnp::Key *subkey = nullptr;
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    delete pubring;

    /* Case5:
     * Keys Alice [pub, sub], Basil [pub]
     * Alice subkey has valid binding signature, but from the key Basil
     * Result: Alice [valid], Alice sub [invalid]
     *
     * Note: to re-generate keyring file, use generate.cpp from case5 folder.
     *       To build it, feed -DBUILD_TESTING_GENERATORS=On to the cmake.
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case5/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_key_search(pubring, "Alice <alice@rnp>"));
    assert_true(key->valid());
    assert_false(key->expired());
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    delete pubring;

    /* Case6:
     * Keys Alice [pub, sub]
     * Key Alice has revocation signature by Alice, and subkey doesn't
     * Result: Alice [invalid], Alice sub [invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case6/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_key_search(pubring, "Alice <alice@rnp>"));
    assert_false(key->valid());
    assert_false(key->expired());
    assert_true(key->revoked());
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    assert_false(subkey->revoked());
    delete pubring;

    /* Case7:
     * Keys Alice [pub, sub]
     * Alice subkey has revocation signature by Alice
     * Result: Alice [valid], Alice sub [invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case7/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_key_search(pubring, "Alice <alice@rnp>"));
    assert_true(key->valid());
    assert_false(key->expired());
    assert_false(key->revoked());
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    assert_true(subkey->revoked());
    delete pubring;

    /* Case8:
     * Keys Alice [pub, sub]
     * Userid is stripped from the key, but it still has valid subkey binding
     * Result: Alice [valid], Alice sub[valid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case8/pubring.gpg", global_ctx);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "0451409669FFDE3C"));
    assert_true(key->valid());
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_true(subkey->valid());
    delete pubring;

    /* Case9:
     * Keys Alice [pub, sub]
     * Alice key has two self-signatures, one which expires key and second without key
     * expiration.
     * Result: Alice [valid], Alice sub[valid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case9/pubring.gpg", global_ctx);
    assert_non_null(pubring);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "0451409669FFDE3C"));
    assert_true(key->valid());
    assert_false(key->expired());
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_true(subkey->valid());
    assert_false(subkey->expired());
    delete pubring;

    /* Case10:
     * Keys Alice [pub, sub]
     * Alice key has expiring direct-key signature and non-expiring self-certification.
     * Result: Alice [invalid], Alice sub[invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case10/pubring.gpg", global_ctx);
    assert_non_null(pubring);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "0451409669FFDE3C"));
    assert_false(key->valid());
    assert_true(key->expired());
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    delete pubring;

    /* Case11:
     * Keys Alice [pub, sub]
     * Alice key has expiring direct-key signature, non-expiring self-certification and
     * expiring primary userid certification. Result: Alice [invalid], Alice sub[invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case11/pubring.gpg", global_ctx);
    assert_non_null(pubring);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "0451409669FFDE3C"));
    assert_false(key->valid());
    assert_true(key->expired());
    assert_int_equal(key->expiration(), 100);
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    delete pubring;

    /* Case12:
     * Keys Alice [pub, sub]
     * Alice key has non-expiring direct-key signature, non-expiring self-certification and
     * expiring primary userid certification. Result: Alice [invalid], Alice sub[invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case12/pubring.gpg", global_ctx);
    assert_non_null(pubring);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "0451409669FFDE3C"));
    assert_false(key->valid());
    assert_true(key->expired());
    assert_int_equal(key->expiration(), 2000);
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    delete pubring;

    /* Case13:
     * Keys Alice [pub, sub]
     * Alice key has expiring direct-key signature, non-expiring self-certification and
     * non-expiring primary userid certification. Result: Alice [invalid], Alice sub[invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case13/pubring.gpg", global_ctx);
    assert_non_null(pubring);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "0451409669FFDE3C"));
    assert_false(key->valid());
    assert_true(key->expired());
    assert_int_equal(key->expiration(), 6);
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    delete pubring;

    /* Case14:
     * Keys Alice [pub, sub]
     * Alice key has expiring direct-key signature, non-expiring self-certification and
     * non-expiring primary userid certification (with 0 key expiration subpacket). Result:
     * Alice [invalid], Alice sub[invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case14/pubring.gpg", global_ctx);
    assert_non_null(pubring);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "0451409669FFDE3C"));
    assert_false(key->valid());
    assert_true(key->expired());
    assert_int_equal(key->expiration(), 6);
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    delete pubring;

    /* Case15:
     * Keys [pub, sub]
     * Signing subkey has expired primary-key signature embedded into the subkey binding.
     * Result: primary [valid], sub[invalid]
     */
    pubring = new rnp::KeyStore(KEYSIG_PATH "case15/pubring.gpg", global_ctx);
    assert_non_null(pubring);
    assert_true(pubring->load());
    assert_non_null(key = rnp_tests_get_key_by_id(pubring, "E863072D3E9042EE"));
    assert_true(key->valid());
    assert_false(key->expired());
    assert_int_equal(key->expiration(), 0);
    assert_int_equal(key->subkey_count(), 1);
    assert_non_null(subkey = pubring->get_subkey(*key, 0));
    assert_false(subkey->valid());
    assert_false(subkey->expired());
    delete pubring;
}

TEST_F(rnp_tests, test_key_expiry_direct_sig)
{
    /* this test was mainly used to generate test data for cases 10-12 in test_key_validity */
    auto secring = new rnp::KeyStore(KEYSIG_PATH "alice-sub-sec.pgp", global_ctx);
    assert_true(secring->load());
    rnp::Key *key = nullptr;
    assert_non_null(key = rnp_tests_key_search(secring, "Alice <alice@rnp>"));
    assert_true(key->valid());
    assert_false(key->expired());
    /* create direct-key signature */
    pgp::pkt::Signature sig;

    sig.version = PGP_V4;
    sig.halg = PGP_HASH_SHA256;
    sig.palg = key->alg();
    sig.set_type(PGP_SIG_DIRECT);
    sig.set_creation(key->creation());
    sig.set_key_expiration(1000);
    sig.set_keyfp(key->fp());
    sig.set_keyid(key->keyid());

    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    key->unlock(pprov);
    key->sign_direct(key->pkt(), sig, global_ctx);
    key->add_sig(sig, rnp::UserID::None);
    key->revalidate(*secring);

    /* key becomsed invalid even since it is secret */
    assert_int_equal(key->expiration(), 1000);
    assert_false(key->valid());
    assert_true(key->expired());

    auto pubring = new rnp::KeyStore(KEYSIG_PATH "alice-sub-pub.pgp", global_ctx);
    assert_true(pubring->load());
    rnp::Key *pubkey = nullptr;
    assert_non_null(pubkey = rnp_tests_key_search(pubring, "Alice <alice@rnp>"));
    assert_int_equal(pubkey->expiration(), 0);
    assert_true(pubkey->valid());
    assert_false(pubkey->expired());
    rnp::Key *subpub = nullptr;
    assert_non_null(subpub = rnp_tests_get_key_by_id(pubring, "dd23ceb7febeff17"));
    assert_int_equal(subpub->expiration(), 0);
    assert_true(subpub->valid());
    assert_false(subpub->expired());

    pubkey->add_sig(sig, rnp::UserID::None);
    pubkey->revalidate(*pubring);
    assert_int_equal(pubkey->expiration(), 1000);
    assert_false(pubkey->valid());
    assert_true(pubkey->expired());
    assert_int_equal(subpub->expiration(), 0);
    assert_false(subpub->valid());
    assert_false(subpub->expired());

    /* add primary userid with smaller expiration date */
    rnp::CertParams selfsig1 = {};
    const char *    boris = "Boris <boris@rnp>";
    selfsig1.userid = boris;
    selfsig1.key_expiration = 100;
    selfsig1.primary = true;
    key->add_uid_cert(selfsig1, PGP_HASH_SHA256, global_ctx);
    key->revalidate(*secring);
    /* key becomes invalid even it is secret */
    assert_int_equal(key->expiration(), 100);
    assert_false(key->valid());
    assert_true(key->expired());

    delete secring;
    delete pubring;

    secring = new rnp::KeyStore(KEYSIG_PATH "alice-sub-sec.pgp", global_ctx);
    assert_true(secring->load());
    assert_non_null(key = rnp_tests_key_search(secring, "Alice <alice@rnp>"));
    /* create direct-key signature */
    sig = {};
    sig.version = PGP_V4;
    sig.halg = PGP_HASH_SHA256;
    sig.palg = key->alg();
    sig.set_type(PGP_SIG_DIRECT);
    sig.set_creation(key->creation());
    sig.set_key_expiration(6);
    sig.set_keyfp(key->fp());
    sig.set_keyid(key->keyid());

    key->unlock(pprov);
    key->sign_direct(key->pkt(), sig, global_ctx);
    key->add_sig(sig, rnp::UserID::None);
    key->revalidate(*secring);
    assert_int_equal(key->expiration(), 6);
    /* add primary userid with 0 expiration */
    selfsig1 = {};
    selfsig1.userid = boris;
    selfsig1.key_expiration = 0;
    selfsig1.primary = true;
    key->add_uid_cert(selfsig1, PGP_HASH_SHA256, global_ctx);
    key->revalidate(*secring);
    assert_int_equal(key->expiration(), 6);

    pubring = new rnp::KeyStore(KEYSIG_PATH "alice-sub-pub.pgp", global_ctx);
    assert_true(pubring->load());
    assert_non_null(pubkey = rnp_tests_key_search(pubring, "Alice <alice@rnp>"));
    assert_non_null(subpub = rnp_tests_get_key_by_id(pubring, "dd23ceb7febeff17"));
    assert_int_equal(subpub->expiration(), 0);
    assert_true(subpub->valid());
    assert_false(subpub->expired());

    pubkey->add_sig(sig, rnp::UserID::None);
    pubkey->revalidate(*pubring);
    assert_int_equal(pubkey->expiration(), 6);
    assert_false(pubkey->valid());
    assert_true(pubkey->expired());

    pgp_transferable_userid_t truid = {};
    truid.uid = key->get_uid(1).pkt;
    truid.signatures.push_back(key->get_sig(key->get_uid(1).get_sig(0)).sig);
    pubkey->add_uid(truid);
    pubkey->revalidate(*pubring);

    assert_int_equal(pubkey->expiration(), 6);
    assert_false(pubkey->valid());
    assert_true(pubkey->expired());

    /* code below may be used to print out generated key to save it somewhere */
    /*
    pgp_dest_t out = {};
    pgp_dest_t armored = {};
    assert_rnp_success(init_stdout_dest(&out));
    assert_rnp_success(init_armored_dst(&armored, &out, PGP_ARMORED_PUBLIC_KEY));
    pubkey->write_xfer(armored, pubring);
    dst_close(&armored, false);
    dst_close(&out, false);
    */

    delete secring;
    delete pubring;
}

TEST_F(rnp_tests, test_key_validity_subkey_latest_binding)
{
    auto secring = new rnp::KeyStore(KEYSIG_PATH "alice-sub-sec.pgp", global_ctx);
    assert_true(secring->load());
    rnp::Key *key = nullptr;
    assert_non_null(key = rnp_tests_key_search(secring, "Alice <alice@rnp>"));
    rnp::Key *sub = nullptr;
    assert_non_null(sub = rnp_tests_get_key_by_id(secring, "dd23ceb7febeff17"));
    assert_true(sub->valid());
    assert_int_equal(sub->expiration(), 0);
    auto *oldbind = sub->latest_binding();
    assert_non_null(oldbind);

    /* add later binding which expires the subkey, old one without expiration stays */
    pgp::pkt::Signature sig;
    key->sign_init(
      global_ctx.rng, sig, PGP_HASH_SHA256, oldbind->sig.creation() + 1, key->version());
    sig.set_type(PGP_SIG_SUBKEY);
    sig.set_key_flags(oldbind->sig.key_flags());
    sig.set_key_expiration(100);
    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    assert_true(key->unlock(pprov));
    key->sign_binding(sub->pkt(), sig, global_ctx);
    key->lock();
    sub->add_sig(sig);
    key->revalidate(*secring);
    /* validity must be taken from the latest binding, as expiration is */
    assert_non_null(sub->latest_binding());
    assert_int_equal(sub->latest_binding()->sig.key_expiration(), 100);
    assert_int_equal(sub->expiration(), 100);
    assert_true(sub->expired());
    assert_false(sub->valid());
    assert_false(sub->usable_for(PGP_OP_ENCRYPT));
    delete secring;
}

static void
add_key_revocation(rnp::Key &            key,
                   rnp::Key &            target,
                   uint64_t              creation,
                   pgp_revocation_type_t code,
                   rnp::SecurityContext &ctx)
{
    pgp::pkt::Signature rev;
    key.sign_init(ctx.rng, rev, PGP_HASH_SHA256, creation, key.version());
    rev.set_revocation_reason(code, "");
    if (target.is_primary()) {
        rev.set_type(PGP_SIG_REV_KEY);
        key.sign_direct(target.pkt(), rev, ctx);
    } else {
        rev.set_type(PGP_SIG_REV_SUBKEY);
        key.sign_binding(target.pkt(), rev, ctx);
    }
    target.add_sig(rev);
}

TEST_F(rnp_tests, test_key_revocation_compromised_priority)
{
    auto secring = new rnp::KeyStore(KEYSIG_PATH "alice-sub-sec.pgp", global_ctx);
    assert_true(secring->load());
    rnp::Key *key = nullptr;
    assert_non_null(key = rnp_tests_key_search(secring, "Alice <alice@rnp>"));
    assert_true(key->valid());
    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    assert_true(key->unlock(pprov));

    /* key is revoked as superseded, and later added revocation is earlier one */
    uint64_t now = global_ctx.time();
    add_key_revocation(*key, *key, now - 100, PGP_REVOCATION_SUPERSEDED, global_ctx);
    add_key_revocation(*key, *key, now - 200, PGP_REVOCATION_RETIRED, global_ctx);
    key->revalidate(*secring);
    assert_true(key->revoked());
    assert_false(key->valid());
    assert_int_equal(key->revocation().code, PGP_REVOCATION_RETIRED);
    assert_int_equal(key->valid_till(), now - 200);
    /* compromised revocation takes priority whatever the order is */
    add_key_revocation(*key, *key, now - 50, PGP_REVOCATION_COMPROMISED, global_ctx);
    add_key_revocation(*key, *key, now - 10, PGP_REVOCATION_SUPERSEDED, global_ctx);
    key->revalidate(*secring);
    assert_true(key->revoked());
    assert_int_equal(key->revocation().code, PGP_REVOCATION_COMPROMISED);
    assert_int_equal(key->valid_till(), 0);
    key->lock();
    delete secring;
}

TEST_F(rnp_tests, test_subkey_revocation_compromised_priority)
{
    auto secring = new rnp::KeyStore(KEYSIG_PATH "alice-sub-sec.pgp", global_ctx);
    assert_true(secring->load());
    rnp::Key *key = nullptr;
    assert_non_null(key = rnp_tests_key_search(secring, "Alice <alice@rnp>"));
    rnp::Key *sub = nullptr;
    assert_non_null(sub = rnp_tests_get_key_by_id(secring, "dd23ceb7febeff17"));
    assert_true(sub->valid());
    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    assert_true(key->unlock(pprov));

    uint64_t now = global_ctx.time();
    add_key_revocation(*key, *sub, now - 100, PGP_REVOCATION_SUPERSEDED, global_ctx);
    add_key_revocation(*key, *sub, now - 50, PGP_REVOCATION_COMPROMISED, global_ctx);
    key->revalidate(*secring);
    assert_true(key->valid());
    assert_true(sub->revoked());
    assert_false(sub->valid());
    assert_int_equal(sub->revocation().code, PGP_REVOCATION_COMPROMISED);
    assert_int_equal(sub->valid_till(), 0);
    key->lock();
    delete secring;
}

/* Add certification revocation signature for the userid */
static void
add_uid_revocation(rnp::Key &            key,
                   uint32_t              uid,
                   uint64_t              creation,
                   pgp_revocation_type_t code,
                   rnp::SecurityContext &ctx)
{
    pgp::pkt::Signature rev;
    key.sign_init(ctx.rng, rev, PGP_HASH_SHA256, creation, key.version());
    rev.set_type(PGP_SIG_REV_CERT);
    rev.set_revocation_reason(code, "");
    key.sign_cert(key.pkt(), key.get_uid(uid).pkt, rev, ctx);
    key.add_sig(rev, uid);
}

/* Add userid self-certification signature, issued at the specified time */
static void
add_uid_certification(rnp::Key &            key,
                      uint32_t              uid,
                      uint64_t              creation,
                      uint32_t              expiration,
                      rnp::SecurityContext &ctx)
{
    pgp::pkt::Signature cert;
    key.sign_init(ctx.rng, cert, PGP_HASH_SHA256, creation, key.version());
    cert.set_type(PGP_CERT_POSITIVE);
    cert.set_key_flags(key.flags());
    cert.set_expiration(expiration);
    key.sign_cert(key.pkt(), key.get_uid(uid).pkt, cert, ctx);
    key.add_sig(cert, uid);
}

TEST_F(rnp_tests, test_uid_revocation_recertified)
{
    auto secring = new rnp::KeyStore(KEYSIG_PATH "alice-sub-sec.pgp", global_ctx);
    assert_true(secring->load());
    rnp::Key *key = nullptr;
    assert_non_null(key = rnp_tests_key_search(secring, "Alice <alice@rnp>"));
    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    assert_true(key->unlock(pprov));
    uint64_t       now = global_ctx.time();
    const uint32_t uid = 0;

    /* userid, certified after the revocation, is not considered as revoked anymore, see
     * issue #1499 */
    add_uid_revocation(*key, uid, now - 100, PGP_REVOCATION_NO_LONGER_VALID, global_ctx);
    key->revalidate(*secring);
    assert_true(key->get_uid(uid).revoked);
    assert_false(key->get_uid(uid).valid);

    add_uid_certification(*key, uid, now - 50, 0, global_ctx);
    key->revalidate(*secring);
    assert_false(key->get_uid(uid).revoked);
    assert_true(key->get_uid(uid).valid);
    assert_true(key->valid());
    assert_false(key->expired());

    /* revocation, issued after the certification, revokes userid again */
    add_uid_revocation(*key, uid, now - 10, PGP_REVOCATION_NO_LONGER_VALID, global_ctx);
    key->revalidate(*secring);
    assert_true(key->get_uid(uid).revoked);
    assert_false(key->get_uid(uid).valid);
    assert_int_equal(key->get_uid(uid).revocation.code, PGP_REVOCATION_NO_LONGER_VALID);

    /* expired certification does not make userid valid again */
    add_uid_certification(*key, uid, now - 5, 1, global_ctx);
    key->revalidate(*secring);
    assert_true(key->get_uid(uid).revoked);
    assert_false(key->get_uid(uid).valid);

    /* certification, issued after the revocation, makes userid valid again */
    add_uid_certification(*key, uid, now, 0, global_ctx);
    key->revalidate(*secring);
    assert_false(key->get_uid(uid).revoked);
    assert_true(key->get_uid(uid).valid);

    /* ... unless the key material was compromised: such a revocation could not be overridden
     * by the later self-signature since it could be issued by an attacker */
    add_uid_revocation(*key, uid, now + 1, PGP_REVOCATION_COMPROMISED, global_ctx);
    add_uid_certification(*key, uid, now + 2, 0, global_ctx);
    key->revalidate(*secring);
    assert_true(key->get_uid(uid).revoked);
    assert_false(key->get_uid(uid).valid);
    assert_int_equal(key->get_uid(uid).revocation.code, PGP_REVOCATION_COMPROMISED);

    key->lock();
    delete secring;
}

static pgp::pkt::sigsub::IssuerFingerprint *
hashed_issuer_fp(pgp::pkt::Signature &sig)
{
    return dynamic_cast<pgp::pkt::sigsub::IssuerFingerprint *>(
      sig.get_subpkt(pgp::pkt::sigsub::Type::IssuerFingerprint));
}

/* Sign a direct-key signature. issuer_version < 0 keeps the octet set_keyfp() wrote. */
static bool
sign_direct_at(rnp::Key &            signer,
               pgp_version_t         sigver,
               int                   issuer_version,
               rnp::SecurityContext &ctx,
               pgp::pkt::Signature & sig)
{
    sig = {};
    signer.sign_init(ctx.rng, sig, PGP_HASH_SHA256, signer.creation(), sigver);
    sig.set_type(PGP_SIG_DIRECT);
    if (issuer_version >= 0) {
        auto *sub = hashed_issuer_fp(sig);
        if (!sub) {
            return false;
        }
        sub->set_version(static_cast<uint8_t>(issuer_version));
    }
    signer.sign_direct(signer.pkt(), sig, ctx);
    return true;
}

static void
expect_direct(rnp::Key &            verifier,
              pgp::pkt::Signature & sig,
              bool                  accept,
              rnp::SecurityContext &ctx)
{
    auto crypto_hash = signature_hash_direct(sig, verifier.pkt());
    auto crypto = signature_validate(sig, *verifier.material(), *crypto_hash, ctx);
    assert_true(crypto.errors().empty());
    assert_true(sig.has_keyfp());
    assert_true(sig.keyfp() == verifier.fp());

    rnp::SignatureInfo info;
    info.sig = &sig;
    info.signer_valid = true;
    info.ignore_expiry = true;
    auto policy_hash = signature_hash_direct(sig, verifier.pkt());
    verifier.validate_sig(info, *policy_hash, ctx);
    rnp::Signature wrapped(sig);
    if (accept) {
        assert_true(info.validity.valid());
        assert_true(verifier.is_signer(wrapped));
        return;
    }
    assert_false(info.validity.valid());
    assert_false(verifier.is_signer(wrapped));
    assert_int_equal(info.validity.errors().size(), 1);
    /* Bytes still match, so this is not RNP_ERROR_SIG_FP_MISMATCH. */
    assert_int_equal(info.validity.errors().at(0), RNP_ERROR_SIG_ERROR);
}

static void
clear_key_sigs(rnp::Key &key)
{
    pgp::SigIDs ids;
    for (size_t i = 0; i < key.sig_count(); i++) {
        ids.push_back(key.get_sig(i).sigid);
    }
    key.del_sigs(ids);
}

static bool
generate_rsa(rnp::KeygenParams &keygen, rnp::Key &sec, rnp::Key &pub, const char *uid)
{
    auto &rsa = dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params());
    rsa.set_bits(1024);
    rnp::CertParams cert;
    cert.userid = uid;
    return keygen.generate(cert, sec, pub);
}

TEST_F(rnp_tests, test_issuer_fp_version_v4_rejected_when_resigned)
{
    rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
    rnp::Key          sec;
    rnp::Key          pub;
    assert_true(generate_rsa(keygen, sec, pub, "v4"));
    assert_int_equal(pub.version(), PGP_V4);

    pgp::pkt::Signature mismatch;
    assert_true(sign_direct_at(sec, PGP_V4, 6, global_ctx, mismatch));
    auto *sub = hashed_issuer_fp(mismatch);
    assert_non_null(sub);
    assert_int_equal(sub->version(), 6);
    expect_direct(pub, mismatch, false, global_ctx);

    pgp::pkt::Signature match;
    assert_true(sign_direct_at(sec, PGP_V4, -1, global_ctx, match));
    sub = hashed_issuer_fp(match);
    assert_non_null(sub);
    assert_int_equal(sub->version(), PGP_V4);
    expect_direct(pub, match, true, global_ctx);
}

static rnp::Key *
primary_key(rnp::KeyStore &store)
{
    for (auto &key : store.keys) {
        if (key.is_primary()) {
            return &key;
        }
    }
    return nullptr;
}

TEST_F(rnp_tests, test_issuer_fp_version_v5_writer_and_lookup)
{
    /* Fresh v5 RSA generation throws BAD_PARAMETERS while certifying, so use a real v5 key. */
    rnp::KeyStore pubring("data/test_stream_key_load/v5-rsa-pub.asc", global_ctx);
    assert_true(pubring.load());
    auto *pub = primary_key(pubring);
    assert_non_null(pub);
    assert_int_equal(pub->version(), PGP_V5);
    pub->revalidate(pubring);
    assert_true(pub->valid());
    assert_true(pub->sig_count() > 0);
    auto *self = hashed_issuer_fp(pub->get_sig(0).sig);
    assert_non_null(self);
    assert_int_equal(self->version(), PGP_V5);

    auto hex = rnp::bin_to_hex(pub->fp().data(), pub->fp().size());
    auto search = rnp::KeySearch::create("fingerprint", hex);
    assert_non_null(search.get());
    assert_non_null(pubring.search(*search));

    rnp::KeyStore secring("data/test_stream_key_load/v5-rsa-sec.asc", global_ctx);
    assert_true(secring.load());
    auto *sec = primary_key(secring);
    assert_non_null(sec);
    if (sec->encrypted()) {
        pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
        assert_true(sec->unlock(pprov));
    }

    pgp::pkt::Signature fresh;
    assert_true(sign_direct_at(*sec, PGP_V5, -1, global_ctx, fresh));
    auto *fresh_sub = hashed_issuer_fp(fresh);
    assert_non_null(fresh_sub);
    /* Writer must emit 5 even when crypto-refresh is off. */
    assert_int_equal(fresh_sub->version(), PGP_V5);
    expect_direct(*pub, fresh, true, global_ctx);

    /* LibrePGP does not require rejecting a v5 octet mismatch, and older RNP wrote 4. */
    pgp::pkt::Signature legacy;
    assert_true(sign_direct_at(*sec, PGP_V5, 4, global_ctx, legacy));
    auto *legacy_sub = hashed_issuer_fp(legacy);
    assert_non_null(legacy_sub);
    assert_int_equal(legacy_sub->version(), 4);
    expect_direct(*pub, legacy, true, global_ctx);
}

TEST_F(rnp_tests, test_issuer_fp_version_subkey_no_keyid_fallback)
{
    rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
    rnp::Key          sec;
    rnp::Key          pub;
    assert_true(generate_rsa(keygen, sec, pub, "primary"));
    rnp::Key                subsec;
    rnp::Key                subpub;
    rnp::BindingParams      binding;
    pgp_password_provider_t prov = {};
    assert_true(keygen.generate(binding, sec, pub, subsec, subpub, prov));

    rnp::Key badsub = subpub;
    clear_key_sigs(badsub);
    badsub.unset_primary_fp();
    pgp::pkt::Signature bad;
    sec.sign_init(global_ctx.rng, bad, PGP_HASH_SHA256, sec.creation(), PGP_V4);
    bad.set_type(PGP_SIG_SUBKEY);
    auto *issuer = hashed_issuer_fp(bad);
    assert_non_null(issuer);
    issuer->set_version(5);
    assert_true(bad.has_keyid());
    sec.sign_binding(badsub.pkt(), bad, global_ctx);
    auto crypto_hash = signature_hash_binding(bad, sec.pkt(), badsub.pkt());
    assert_true(
      signature_validate(bad, *sec.material(), *crypto_hash, global_ctx).errors().empty());
    assert_true(bad.keyfp() == sec.fp());
    badsub.add_sig(bad);

    /* Primary is added after the subkey, which runs refresh_subkey_grips. */
    rnp::KeyStore late_primary(global_ctx);
    assert_non_null(late_primary.add_key(badsub));
    assert_non_null(late_primary.add_key(pub));
    auto *stored = late_primary.get_key(badsub.fp());
    assert_non_null(stored);
    assert_false(stored->has_primary_fp());

    /* Same packets, primary already present: add_subkey must not link either. */
    rnp::KeyStore early_primary(global_ctx);
    assert_non_null(early_primary.add_key(pub));
    assert_non_null(early_primary.add_key(badsub));
    stored = early_primary.get_key(badsub.fp());
    assert_non_null(stored);
    assert_false(stored->has_primary_fp());

    /* Key id alone, with no issuer fingerprint, still associates the subkey. */
    rnp::Key idsub = subpub;
    clear_key_sigs(idsub);
    idsub.unset_primary_fp();
    pgp::pkt::Signature by_id;
    sec.sign_init(global_ctx.rng, by_id, PGP_HASH_SHA256, sec.creation(), PGP_V4);
    by_id.set_type(PGP_SIG_SUBKEY);
    size_t fp_idx = by_id.find_subpkt(pgp::pkt::sigsub::Type::IssuerFingerprint);
    assert_true(fp_idx != SIZE_MAX);
    by_id.remove_subpkt(fp_idx);
    assert_false(by_id.has_keyfp());
    assert_true(by_id.has_keyid());
    idsub.add_sig(by_id);
    rnp::KeyStore by_id_store(global_ctx);
    assert_non_null(by_id_store.add_key(idsub));
    assert_non_null(by_id_store.add_key(pub));
    stored = by_id_store.get_key(idsub.fp());
    assert_non_null(stored);
    assert_true(stored->has_primary_fp());
}

#if defined(ENABLE_CRYPTO_REFRESH)
TEST_F(rnp_tests, test_issuer_fp_version_v6)
{
    rnp::KeygenParams keygen(PGP_PKA_ED25519, global_ctx);
    keygen.set_version(PGP_V6);
    rnp::CertParams cert;
    cert.userid = "v6";
    rnp::Key sec;
    rnp::Key pub;
    assert_true(keygen.generate(cert, sec, pub));
    assert_int_equal(pub.version(), PGP_V6);
    assert_true(pub.sig_count() > 0);
    bool saw_issuer = false;
    for (size_t i = 0; i < pub.sig_count(); i++) {
        auto *sub = hashed_issuer_fp(pub.get_sig(i).sig);
        if (!sub) {
            continue;
        }
        saw_issuer = true;
        assert_int_equal(sub->version(), PGP_V6);
        assert_int_equal(pub.get_sig(i).sig.version, PGP_V6);
        auto &sig = pub.get_sig(i);
        sig.validity.reset();
        pub.validate_sig(pub, sig, global_ctx);
        assert_true(sig.validity.valid());
    }
    assert_true(saw_issuer);

    pgp::pkt::Signature mismatch;
    assert_true(sign_direct_at(sec, PGP_V6, 5, global_ctx, mismatch));
    expect_direct(pub, mismatch, false, global_ctx);
    pgp::pkt::Signature match;
    assert_true(sign_direct_at(sec, PGP_V6, -1, global_ctx, match));
    auto *sub = hashed_issuer_fp(match);
    assert_non_null(sub);
    assert_int_equal(sub->version(), PGP_V6);
    expect_direct(pub, match, true, global_ctx);

    rnp::KeyStore store(global_ctx);
    assert_true(store.add_key(pub));
    auto hex = rnp::bin_to_hex(pub.fp().data(), pub.fp().size());
    auto search = rnp::KeySearch::create("fingerprint", hex);
    assert_non_null(search.get());
    assert_non_null(store.search(*search));
}
#endif

TEST_F(rnp_tests, test_stripped_key_expired_subkey_validity)
{
    const uint64_t now = 1600000000;
    global_ctx.set_time(now);

    auto test_stripped = [&](bool primary_selfsig) {
        rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
        auto &            rsa = dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params());
        rsa.set_bits(1024);
        rnp::CertParams cert;
        cert.userid = "stripped@rnp";
        rnp::Key sec;
        rnp::Key pub;
        assert_true(keygen.generate(cert, sec, pub));

        /* A stripped key has no userids/certifications; optionally it still carries the
         * primary key's own direct-key self-signature. */
        if (primary_selfsig) {
            pgp::pkt::Signature dirsig;
            sec.sign_init(global_ctx.rng, dirsig, PGP_HASH_SHA256, now, sec.version());
            dirsig.set_type(PGP_SIG_DIRECT);
            dirsig.set_key_flags(PGP_KF_CERTIFY | PGP_KF_SIGN);
            sec.sign_direct(sec.pkt(), dirsig, global_ctx);
            sec.add_sig(dirsig, rnp::UserID::None);
            pub.add_sig(dirsig, rnp::UserID::None);
        }

        /* Add a subkey whose binding expires in 100 seconds. */
        rnp::Key           subsec;
        rnp::Key           subpub;
        rnp::BindingParams binding;
        binding.flags = PGP_KF_ENCRYPT;
        binding.key_expiration = 100;
        pgp_password_provider_t prov = {};
        assert_true(keygen.generate(binding, sec, pub, subsec, subpub, prov));

        /* Strip the userid and its certification. */
        sec.del_uid(0);
        pub.del_uid(0);
        assert_int_equal(pub.uid_count(), 0);

        rnp::KeyStore keyring(global_ctx);
        auto *        stored = keyring.add_key(pub);
        assert_non_null(stored);
        assert_non_null(keyring.add_key(subpub));
        stored->revalidate(keyring);

        assert_true(stored->valid());
        assert_false(stored->expired());
        auto *stored_sub = keyring.get_subkey(*stored, 0);
        assert_non_null(stored_sub);
        assert_true(stored_sub->valid());
        assert_false(stored_sub->expired());

        /* Advance past the subkey binding expiration. The primary key's validity does
         * not derive from subkey expiration, so it stays valid; only the subkey
         * expires. */
        global_ctx.set_time(now + 1000);
        stored->revalidate(keyring);

        assert_true(stored->valid());
        assert_false(stored->expired());
        assert_int_equal(stored->subkey_count(), 1);
        stored_sub = keyring.get_subkey(*stored, 0);
        assert_non_null(stored_sub);
        assert_false(stored_sub->valid());
        assert_true(stored_sub->expired());
        assert_int_equal(stored_sub->expiration(), 100);
        /* the expired subkey's binding signature itself is still valid */
        auto *bind_sig = stored_sub->latest_binding();
        assert_non_null(bind_sig);
        assert_true(bind_sig->validity.valid());
        global_ctx.set_time(now);
    };

    /* stripped key with the primary key's own self-signature */
    test_stripped(true);
    /* stripped key with only subkey bindings (like the case8 fixture) */
    test_stripped(false);

    /* Negative cases: a stripped key must stay invalid when there is no valid
     * subkey binding or when its only subkey is revoked. */
    auto test_negative = [&](int mode) {
        rnp::KeygenParams keygen(PGP_PKA_RSA, global_ctx);
        auto &            rsa = dynamic_cast<pgp::RSAKeyParams &>(keygen.key_params());
        rsa.set_bits(1024);
        rnp::CertParams cert;
        cert.userid = "stripped-neg@rnp";
        rnp::Key sec;
        rnp::Key pub;
        assert_true(keygen.generate(cert, sec, pub));

        rnp::Key           subsec;
        rnp::Key           subpub;
        rnp::BindingParams binding;
        binding.flags = PGP_KF_ENCRYPT;
        pgp_password_provider_t prov = {};
        assert_true(keygen.generate(binding, sec, pub, subsec, subpub, prov));

        if (mode == 0) {
            /* remove the subkey binding entirely */
            clear_key_sigs(subpub);
        } else if (mode == 1) {
            /* replace the binding with one signed by an unrelated key */
            rnp::KeygenParams otherkeygen(PGP_PKA_RSA, global_ctx);
            auto &otherrsa = dynamic_cast<pgp::RSAKeyParams &>(otherkeygen.key_params());
            otherrsa.set_bits(1024);
            rnp::CertParams othercert;
            othercert.userid = "other@rnp";
            rnp::Key othersec;
            rnp::Key otherpub;
            assert_true(otherkeygen.generate(othercert, othersec, otherpub));
            clear_key_sigs(subpub);
            pgp::pkt::Signature bad;
            othersec.sign_init(global_ctx.rng, bad, PGP_HASH_SHA256, now, othersec.version());
            bad.set_type(PGP_SIG_SUBKEY);
            othersec.sign_binding(subpub.pkt(), bad, global_ctx);
            subpub.add_sig(bad);
        } else {
            /* revoke the only subkey */
            add_key_revocation(sec, subpub, now, PGP_REVOCATION_SUPERSEDED, global_ctx);
        }

        sec.del_uid(0);
        pub.del_uid(0);
        rnp::KeyStore keyring(global_ctx);
        auto *        stored = keyring.add_key(pub);
        assert_non_null(stored);
        assert_non_null(keyring.add_key(subpub));
        stored->revalidate(keyring);
        assert_false(stored->valid());
        assert_false(stored->expired());
        auto *stored_sub = keyring.get_subkey(*stored, 0);
        assert_non_null(stored_sub);
        assert_false(stored_sub->valid());
        if (mode == 2) {
            assert_true(stored_sub->revoked());
        }
    };
    test_negative(0);
    test_negative(1);
    test_negative(2);
    global_ctx.set_time(0);
}

TEST_F(rnp_tests, test_key_projections_re_sign_and_replace)
{
    rnp::KeyStore secring("data/test_key_validity/alice-sign-sub-sec.pgp", global_ctx);
    assert_true(secring.load());
    rnp::Key *key = nullptr;
    for (auto &k : secring.keys) {
        if (k.is_primary() && k.is_secret()) {
            key = &k;
            break;
        }
    }
    assert_non_null(key);
    rnp::Key *sub = secring.get_subkey(*key, 0);
    assert_non_null(sub);
    assert_true(key->valid());
    assert_true(sub->valid());

    pgp_password_provider_t pprov(string_copy_password_callback, (void *) "password");
    assert_true(key->unlock(pprov));

    const auto fp_before = key->fp();
    const auto grip_before = key->grip();
    const auto keyid_before = key->keyid();
    const auto flags_before = key->flags();
    const auto sub_fp_before = sub->fp();
    const auto sub_grip_before = sub->grip();
    const auto sub_flags_before = sub->flags();

    /* Re-sign the primary key's self-signatures: derived projections are rebuilt
     * while the key identity and status stay coherent. */
    const uint32_t new_expiry = 0xFFFFFF00u;
    assert_rnp_success(pgp_key_set_expiration(key, key, new_expiry, pprov, global_ctx));
    assert_false(key->validated());
    key->revalidate(secring);
    assert_int_equal(key->expiration(), new_expiry);
    assert_int_equal(key->flags(), flags_before);
    assert_true(key->fp() == fp_before);
    assert_true(key->grip() == grip_before);
    assert_true(key->keyid() == keyid_before);
    assert_true(key->valid());
    assert_true(key->get_uid(0).valid);
    assert_int_equal(key->valid_till(), (uint64_t) key->creation() + new_expiry);

    /* Re-sign the subkey binding. */
    const uint32_t sub_expiry = 0xFFFF0000u;
    assert_rnp_success(
      pgp_subkey_set_expiration(sub, key, sub, sub_expiry, pprov, global_ctx));
    assert_false(sub->validated());
    sub->revalidate(secring);
    assert_int_equal(sub->expiration(), sub_expiry);
    assert_int_equal(sub->flags(), sub_flags_before);
    assert_true(sub->fp() == sub_fp_before);
    assert_true(sub->grip() == sub_grip_before);
    assert_true(sub->valid());
    const uint64_t sub_bound = (uint64_t) sub->creation() + sub_expiry;
    assert_int_equal(sub->valid_till(),
                     key->valid_till() < sub_bound ? key->valid_till() : sub_bound);

    /* Replacing a signature invalidates the cached projections until refreshed. */
    rnp::Key   copy(*key);
    const auto sigid = copy.get_sig(0).sigid;
    const auto oldsig = copy.get_sig(0).sig;
    copy.replace_sig(sigid, oldsig);
    assert_int_equal(copy.flags(), 0);
    assert_int_equal(copy.expiration(), 0);
    assert_false(copy.validated());
    assert_false(copy.valid());
    assert_false(copy.get_uid(0).valid);
    assert_true(copy.refresh_data(global_ctx));
    assert_false(copy.validated());
    assert_int_equal(copy.expiration(), new_expiry);
    assert_int_equal(copy.flags(), flags_before);
    assert_true(copy.get_uid(0).valid);

    /* Deleting a signature also invalidates derived projections. */
    rnp::Key   copy2(*key);
    const auto del_id = copy2.get_sig(0).sigid;
    assert_true(copy2.del_sig(del_id));
    assert_int_equal(copy2.flags(), 0);
    assert_int_equal(copy2.expiration(), 0);
    assert_false(copy2.validated());
    assert_false(copy2.valid());
    assert_false(copy2.get_uid(0).valid);
}

TEST_F(rnp_tests, test_key_projections_packet_change)
{
    rnp::KeyStore alice("data/test_key_validity/alice-pub.asc", global_ctx);
    assert_true(alice.load());
    rnp::KeyStore basil("data/test_key_validity/basil-pub.asc", global_ctx);
    assert_true(basil.load());
    rnp::Key *alice_key = nullptr;
    rnp::Key *basil_key = nullptr;
    for (auto &k : alice.keys) {
        if (k.is_primary()) {
            alice_key = &k;
        }
    }
    for (auto &k : basil.keys) {
        if (k.is_primary()) {
            basil_key = &k;
        }
    }
    assert_non_null(alice_key);
    assert_non_null(basil_key);
    assert_true(alice_key->valid());
    assert_true(alice_key->get_uid(0).valid);

    /* Replacing the key packet with another key updates fingerprint/grip and
     * invalidates signature-derived projections. */
    rnp::Key   copy(*alice_key);
    const auto old_fp = copy.fp();
    copy.set_pkt(basil_key->pkt());
    assert_true(copy.fp() == basil_key->fp());
    assert_true(copy.fp() != old_fp);
    assert_true(copy.grip() == basil_key->grip());
    assert_true(copy.keyid() == basil_key->keyid());
    assert_false(copy.valid());
    assert_false(copy.validated());
    assert_false(copy.revoked());
    assert_int_equal(copy.flags(), 0);
    assert_int_equal(copy.expiration(), 0);
    assert_false(copy.get_uid(0).valid);
    assert_false(copy.has_primary_uid());

    /* A packet update which keeps the key identity (e.g. secret protection
     * metadata) must not discard the derived projections. */
    rnp::Key      same(*alice_key);
    pgp_key_pkt_t pkt = same.pkt();
    pkt.sec_protection.s2k.usage = PGP_S2KU_ENCRYPTED_AND_HASHED;
    same.set_pkt(pkt);
    assert_true(same.fp() == alice_key->fp());
    assert_true(same.grip() == alice_key->grip());
    assert_true(same.valid());
    assert_true(same.get_uid(0).valid);
    assert_int_equal(same.flags(), alice_key->flags());
    assert_int_equal(same.expiration(), alice_key->expiration());
}
