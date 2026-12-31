/*-
 * Copyright (c) 2017-2022 Ribose Inc.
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

#include <string.h>
#include <cassert>
#include <botan/ffi.h>
#include "hash_botan.hpp"
#include "botan_utils.hpp"
#include "ecdh.h"
#include "ec.h"
#include "ecdh_utils.h"
#include "symmetric.h"
#include "types.h"
#include "utils.h"
#include "mem.h"

namespace pgp {
namespace ecdh {
static bool
kdf_from_secret(uint8_t *                   kek,
                size_t                      kek_len,
                const std::vector<uint8_t> &other_info,
                const uint8_t *             secret,
                size_t                      secret_len,
                pgp_hash_alg_t              hash_alg)
{
    char kdf_name[32] = {0};
    snprintf(
      kdf_name, sizeof(kdf_name), "SP800-56A(%s)", rnp::Hash_Botan::name_backend(hash_alg));
    return !botan_kdf(kdf_name,
                      kek,
                      kek_len,
                      secret,
                      secret_len,
                      NULL,
                      0,
                      other_info.data(),
                      other_info.size());
}

static bool
key_agreement(const ec::Curve *          curve_desc,
              const mpi &                ec_pubkey,
              const rnp::botan::Privkey &ec_prvkey,
              rnp::secure_bytes &        s)
{
    const uint8_t *p = ec_pubkey.data();
    size_t         p_len = ec_pubkey.size();

    if (curve_desc->rnp_curve_id == PGP_CURVE_25519) {
        if ((p_len != 33) || (p[0] != 0x40)) {
            return false;
        }
        p++;
        p_len--;
    }

    s.assign(MAX_CURVE_BYTELEN * 2 + 1, 0);
    size_t                       s_len = s.size();
    rnp::botan::op::KeyAgreement op;
    if (botan_pk_op_key_agreement_create(&op.get(), ec_prvkey.get(), "Raw", 0) ||
        botan_pk_op_key_agreement(op.get(), s.data(), &s_len, p, p_len, NULL, 0)) {
        return false;
    }
    s.resize(s_len);
    return true;
}

// Produces kek of size kek_len which corresponds to length of wrapping key
static bool
compute_kek(uint8_t *                   kek,
            size_t                      kek_len,
            const std::vector<uint8_t> &other_info,
            const ec::Curve *           curve_desc,
            const mpi &                 ec_pubkey,
            const rnp::botan::Privkey & ec_prvkey,
            const pgp_hash_alg_t        hash_alg)
{
    rnp::secure_bytes s;
    if (!key_agreement(curve_desc, ec_pubkey, ec_prvkey, s)) {
        return false;
    }
    return kdf_from_secret(kek, kek_len, other_info, s.data(), s.size(), hash_alg);
}

static bool
load_public_key(rnp::botan::Pubkey &pubkey, const ec::Key &key)
{
    auto curve = ec::Curve::get(key.curve);
    if (!curve) {
        RNP_LOG("unknown curve");
        return false;
    }

    if (curve->rnp_curve_id == PGP_CURVE_25519) {
        if ((key.p.size() != 33) || (key.p[0] != 0x40)) {
            return false;
        }
        rnp::secure_array<uint8_t, 32> pkey;
        memcpy(pkey.data(), key.p.data() + 1, 32);
        return !botan_pubkey_load_x25519(&pubkey.get(), pkey.data());
    }

    if (!key.p.size() || (key.p[0] != 0x04)) {
        RNP_LOG("Failed to load public key");
        return false;
    }

    const size_t curve_order = curve->bytes();
    if (key.p.size() != 2 * curve_order + 1) {
        RNP_LOG("Invalid ECDH public key length");
        return false;
    }
    rnp::bn px(&key.p[1], curve_order);
    rnp::bn py(&key.p[1 + curve_order], curve_order);

    if (!px || !py) {
        return false;
    }

    if (!botan_pubkey_load_ecdh(&pubkey.get(), px.get(), py.get(), curve->botan_name)) {
        return true;
    }
    RNP_LOG("failed to load ecdh public key");
    return false;
}

static bool
load_secret_key(rnp::botan::Privkey &seckey, const ec::Key &key)
{
    auto curve = ec::Curve::get(key.curve);
    if (!curve) {
        return false;
    }

    if (curve->rnp_curve_id == PGP_CURVE_25519) {
        if (key.x.size() != 32) {
            RNP_LOG("wrong x25519 key");
            return false;
        }
        /* need to reverse byte order since in mpi we have big-endian */
        rnp::secure_array<uint8_t, 32> prkey;
        for (int i = 0; i < 32; i++) {
            prkey[i] = key.x[31 - i];
        }
        return !botan_privkey_load_x25519(&seckey.get(), prkey.data());
    }

    rnp::bn bx(key.x);
    return bx && !botan_privkey_load_ecdh(&seckey.get(), bx.get(), curve->botan_name);
}

rnp_result_t
validate_key(rnp::RNG &rng, const ec::Key &key, bool secret)
{
    auto curve_desc = ec::Curve::get(key.curve);
    if (!curve_desc) {
        return RNP_ERROR_NOT_SUPPORTED;
    }

    rnp::botan::Pubkey bpkey;
    if (!load_public_key(bpkey, key) || botan_pubkey_check_key(bpkey.get(), rng.handle(), 0)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!secret) {
        return RNP_SUCCESS;
    }

    rnp::botan::Privkey bskey;
    if (!load_secret_key(bskey, key) ||
        botan_privkey_check_key(bskey.get(), rng.handle(), 0)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (key.curve == PGP_CURVE_25519) {
        if (!x25519_pubkey_matches_secret(key)) {
            RNP_LOG("X25519 public key does not match the secret key");
            return RNP_ERROR_BAD_PARAMETERS;
        }
        return RNP_SUCCESS;
    }
    rnp::botan::Pubkey derived;
    if (botan_privkey_export_pubkey(&derived.get(), bskey.get())) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    {
        auto curve = ec::Curve::get(key.curve);
        if (!curve) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        size_t order = curve->bytes();
        if ((key.p.size() != 2 * order + 1) || (key.p[0] != 0x04)) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        rnp::bn px(&key.p[1], order);
        rnp::bn py(&key.p[1 + order], order);
        rnp::bn dx;
        rnp::bn dy;
        int     cmp = 0;
        if (!px || !py || !dx || !dy ||
            botan_pubkey_get_field(dx.get(), derived.get(), "public_x") ||
            botan_pubkey_get_field(dy.get(), derived.get(), "public_y") ||
            botan_mp_cmp(&cmp, dx.get(), px.get()) || cmp ||
            botan_mp_cmp(&cmp, dy.get(), py.get()) || cmp) {
            RNP_LOG("EC public key does not match the secret key");
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    return RNP_SUCCESS;
}

bool
x25519_pubkey_matches_secret(const ec::Key &key)
{
    if (key.curve != PGP_CURVE_25519) {
        return true;
    }
    if ((key.p.size() != 33) || (key.p[0] != 0x40) || (key.x.size() != 32)) {
        return false;
    }

    /* Botan tweaks the secret key bits while calculating the public key, so it would not
     * match the stored one if the latter was calculated from the non-tweaked scalar. */
    rnp::botan::Privkey prkey;
    if (!load_secret_key(prkey, key)) {
        return false;
    }
    rnp::botan::Pubkey pukey;
    if (botan_privkey_export_pubkey(&pukey.get(), prkey.get())) {
        return false;
    }
    /* Botan returns the public key in the little-endian order, which is the way it is stored
     * in the mpi after the 0x40 prefix, see Key::generate_x25519() */
    rnp::secure_array<uint8_t, 32> pubkey;
#if BOTAN_VERSION_CODE >= BOTAN_VERSION_CODE_FOR(3, 6, 0)
    rnp_botan_view_buf pubkey_vb{pubkey.data(), pubkey.size()};
    if (botan_pubkey_view_raw(pukey.get(), &pubkey_vb, rnp_botan_view_bin)) {
        return false;
    }
#else
    if (botan_pubkey_x25519_get_pubkey(pukey.get(), pubkey.data())) {
        return false;
    }
#endif
    return !memcmp(pubkey.data(), key.p.data() + 1, pubkey.size());
}

rnp_result_t
encrypt_pkcs5(rnp::RNG &rng, Encrypted &out, const rnp::secure_bytes &in, const ec::Key &key)
{
    if (in.size() > MAX_SESSION_KEY_SIZE) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const size_t m_padded_len = ((in.size() / 8) + 1) * 8;
    // +8 because of AES-wrap adds 8 bytes
    if (ECDH_WRAPPED_KEY_SIZE < (m_padded_len + 8)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

#if !defined(ENABLE_SM2)
    if (key.curve == PGP_CURVE_SM2_P_256) {
        RNP_LOG("SM2 curve support is disabled.");
        return RNP_ERROR_NOT_IMPLEMENTED;
    }
#endif
    auto curve_desc = ec::Curve::get(key.curve);
    if (!curve_desc) {
        RNP_LOG("unsupported curve");
        return RNP_ERROR_NOT_SUPPORTED;
    }

    // See 13.5 of RFC 4880 for definition of other_info size
    const size_t kek_len = pgp_key_size(key.key_wrap_alg);
    auto         other_info =
      kdf_other_info_serialize(*curve_desc, out.fp, key.kdf_hash_alg, key.key_wrap_alg);
    /* the fingerprint is 20 octets for a v4 key and 32 for a v6 key */
    assert(other_info.size() == curve_desc->OID.size() + 26 + out.fp.size());

    rnp::botan::Privkey eph_prv_key;
    int                 res = 0;
    if (!strcmp(curve_desc->botan_name, "curve25519")) {
        res = botan_privkey_create(&eph_prv_key.get(), "Curve25519", "", rng.handle());
    } else {
        res = botan_privkey_create(
          &eph_prv_key.get(), "ECDH", curve_desc->botan_name, rng.handle());
    }
    if (res) {
        return RNP_ERROR_GENERIC;
    }

    uint8_t kek[32] = {0}; // Size of SHA-256 or smaller
    if (!compute_kek(
          kek, kek_len, other_info, curve_desc, key.p, eph_prv_key, key.kdf_hash_alg)) {
        RNP_LOG("KEK computation failed");
        return RNP_ERROR_GENERIC;
    }

    // 'm' is padded to the 8-byte granularity
    rnp::secure_bytes m = in;
    pad_pkcs7(m, m_padded_len - m.size());

    size_t mlen = ECDH_WRAPPED_KEY_SIZE;
    out.m.resize(ECDH_WRAPPED_KEY_SIZE);
#if defined(CRYPTO_BACKEND_BOTAN3)
    char name[32];
    snprintf(name, sizeof(name), "AES-%zu", 8 * kek_len);
    if (botan_nist_kw_enc(name, 0, m.data(), m.size(), kek, kek_len, out.m.data(), &mlen)) {
#else
    if (botan_key_wrap3394(m.data(), m.size(), kek, kek_len, out.m.data(), &mlen)) {
#endif
        return RNP_ERROR_GENERIC;
    }
    out.m.resize(mlen);

    /* export ephemeral public key */
    out.p.resize(MAX_CURVE_BYTELEN * 2 + 1);
    size_t plen = out.p.size();
    /* we need to prepend 0x40 for the x25519 */
    if (key.curve == PGP_CURVE_25519) {
        plen--;
        if (botan_pk_op_key_agreement_export_public(
              eph_prv_key.get(), out.p.data() + 1, &plen)) {
            return RNP_ERROR_GENERIC;
        }
        out.p[0] = 0x40;
        out.p.resize(plen + 1);
    } else {
        if (botan_pk_op_key_agreement_export_public(eph_prv_key.get(), out.p.data(), &plen)) {
            return RNP_ERROR_GENERIC;
        }
        out.p.resize(plen);
    }
    // All OK
    return RNP_SUCCESS;
}

static rnp_result_t
decrypt_with_kek(rnp::secure_bytes &out,
                 const Encrypted &  in,
                 const uint8_t *    kek,
                 size_t             kek_len)
{
    size_t deckey_len = MAX_SESSION_KEY_SIZE;
    out.resize(deckey_len);
#if defined(CRYPTO_BACKEND_BOTAN3)
    char name[32];
    snprintf(name, sizeof(name), "AES-%zu", 8 * kek_len);
    if (botan_nist_kw_dec(
          name, 0, in.m.data(), in.m.size(), kek, kek_len, out.data(), &deckey_len)) {
#else
    if (botan_key_unwrap3394(
          in.m.data(), in.m.size(), kek, kek_len, out.data(), &deckey_len)) {
#endif
        return RNP_ERROR_GENERIC;
    }
    out.resize(deckey_len);
    if (!unpad_pkcs7(out)) {
        return RNP_ERROR_GENERIC;
    }
    return RNP_SUCCESS;
}

rnp_result_t
decrypt_pkcs5(rnp::secure_bytes &out, const Encrypted &in, const ec::Key &key)
{
    if (!key.x.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    auto curve_desc = ec::Curve::get(key.curve);
    if (!curve_desc) {
        RNP_LOG("unknown curve");
        return RNP_ERROR_NOT_SUPPORTED;
    }

    auto wrap_alg = key.key_wrap_alg;
    auto kdf_hash = key.kdf_hash_alg;
    /* Ensure that AES is used for wrapping */
    if (!pgp_is_sa_aes(wrap_alg)) {
        RNP_LOG("non-aes wrap algorithm");
        return RNP_ERROR_NOT_SUPPORTED;
    }

    // See 13.5 of RFC 4880 for definition of other_info_size
    auto other_info = kdf_other_info_serialize(*curve_desc, in.fp, kdf_hash, wrap_alg);
    /* the fingerprint is 20 octets for a v4 key and 32 for a v6 key */
    assert(other_info.size() == curve_desc->OID.size() + 26 + in.fp.size());

    rnp::botan::Privkey prv_key;
    if (!load_secret_key(prv_key, key)) {
        RNP_LOG("failed to load ecdh secret key");
        return RNP_ERROR_GENERIC;
    }

    // Size of SHA-256 or smaller
    rnp::secure_array<uint8_t, MAX_SYMM_KEY_SIZE> kek;

    /* Security: Always return same error code in case compute_kek,
     *           botan_key_unwrap3394 or unpad_pkcs7 fails
     */
    size_t kek_len = pgp_key_size(wrap_alg);
    if (!compute_kek(kek.data(), kek_len, other_info, curve_desc, in.p, prv_key, kdf_hash)) {
        return RNP_ERROR_GENERIC;
    }

    return decrypt_with_kek(out, in, kek.data(), kek_len);
}

rnp_result_t
derive_shared_secret(const ec::Key &key, const Encrypted &in, rnp::secure_bytes &secret)
{
    auto curve_desc = ec::Curve::get(key.curve);
    if (!curve_desc) {
        RNP_LOG("unknown curve");
        return RNP_ERROR_NOT_SUPPORTED;
    }
    rnp::botan::Privkey prv_key;
    if (!load_secret_key(prv_key, key)) {
        RNP_LOG("failed to load ecdh secret key");
        return RNP_ERROR_GENERIC;
    }
    if (!key_agreement(curve_desc, in.p, prv_key, secret)) {
        return RNP_ERROR_GENERIC;
    }
    return RNP_SUCCESS;
}

rnp_result_t
decrypt_pkcs5_with_secret(rnp::secure_bytes &      out,
                          const Encrypted &        in,
                          const ec::Key &          key,
                          const rnp::secure_bytes &shared_secret)
{
    auto curve_desc = ec::Curve::get(key.curve);
    if (!curve_desc) {
        RNP_LOG("unknown curve");
        return RNP_ERROR_NOT_SUPPORTED;
    }

    auto wrap_alg = key.key_wrap_alg;
    auto kdf_hash = key.kdf_hash_alg;
    /* Ensure that AES is used for wrapping */
    if (!pgp_is_sa_aes(wrap_alg)) {
        RNP_LOG("non-aes wrap algorithm");
        return RNP_ERROR_NOT_SUPPORTED;
    }
    if (!shared_secret.size()) {
        return RNP_ERROR_GENERIC;
    }

    // See 13.5 of RFC 4880 for definition of other_info_size
    auto other_info = kdf_other_info_serialize(*curve_desc, in.fp, kdf_hash, wrap_alg);
    /* the fingerprint is 20 octets for a v4 key and 32 for a v6 key */
    assert(other_info.size() == curve_desc->OID.size() + 26 + in.fp.size());

    // Size of SHA-256 or smaller
    rnp::secure_array<uint8_t, MAX_SYMM_KEY_SIZE> kek;

    /* Security: Always return same error code in case kdf_from_secret,
     *           botan_key_unwrap3394 or unpad_pkcs7 fails
     */
    size_t kek_len = pgp_key_size(wrap_alg);
    if (!kdf_from_secret(kek.data(),
                         kek_len,
                         other_info,
                         shared_secret.data(),
                         shared_secret.size(),
                         kdf_hash)) {
        return RNP_ERROR_GENERIC;
    }

    return decrypt_with_kek(out, in, kek.data(), kek_len);
}

} // namespace ecdh
} // namespace pgp
