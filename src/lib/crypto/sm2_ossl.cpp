/*
 * Copyright (c) 2023-2026 [Ribose Inc](https://www.ribose.com).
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
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
 * TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * SM2 for the OpenSSL backend, on top of the library's own SM2 support:
 *
 * - signatures use EVP_PKEY_sign()/EVP_PKEY_verify() over the precomputed
 *   SM3(ZA || M) digest: the SM2 implementation of OpenSSL registers its raw
 *   sign/verify operations on a digest, so the ZA-prefixed digest built by the
 *   caller is signed as-is;
 * - encryption uses EVP_PKEY_encrypt()/EVP_PKEY_decrypt() with the hash
 *   selected through a context parameter, since it is used both for the key
 *   derivation and for the C3 field of the ciphertext. The ciphertext is the
 *   DER sequence of C1x, C1y, C3 and C2 -- the same layout Botan produces, so
 *   protected data is compatible across the backends. As in the Botan
 *   implementation, the OpenPGP hash algorithm identifier is appended to the
 *   ciphertext;
 * - ZA is computed here since OpenSSL has no public accessor for it: it is
 *   the digest of ENTL, the identity and the field elements of the group of
 *   the key, all read back from the key itself (GB/T 32918.2, 5.1.4);
 * - OpenSSL implements SM2 for the sm2p256v1 group only: its SM2 key type
 *   refuses a key on any other curve, although the SM2 algorithms themselves
 *   are curve-generic and the Botan backend processes such keys as well. A key
 *   on another curve is loaded as a plain EC key, and its signatures are
 *   generated and verified by the SM2 arithmetic implemented below on top of
 *   the EC primitives.
 */

#include "config.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#if defined(CRYPTO_BACKEND_OPENSSL3)
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#endif
#include "crypto/hash.hpp"
#include "crypto/ossl_utils.hpp"
#include "ec_ossl.h"
#include "sm2.h"
#include "utils.h"
#include <cstring>
#include <utility>

namespace pgp {
namespace sm2 {

static const char SM2_DEFAULT_ID[] = "1234567812345678";

/* OpenSSL implements SM2 for the sm2p256v1 group only, see the file comment. */
static bool
on_sm2_curve(const ec::Key &key)
{
    return key.curve == PGP_CURVE_SM2_P_256;
}

static size_t
field_size(const ec::Key &key)
{
    auto curve = ec::Curve::get(key.curve);
    return curve ? curve->bytes() : 0;
}

static bool
check_pubkey_format(const ec::Key &key)
{
    size_t fsz = field_size(key);
    if (!fsz) {
        RNP_LOG("SM2: unsupported curve %d", (int) key.curve);
        return false;
    }
    if ((key.p.size() != 1 + 2 * fsz) || (key.p[0] != 0x04)) {
        RNP_LOG("SM2: wrong public key size %zu", key.p.size());
        return false;
    }
    return true;
}

#if defined(CRYPTO_BACKEND_OPENSSL3)
/* Loads a key on the SM2 curve as an OpenSSL SM2 key, so the SM2 implementation of
 * OpenSSL itself is used for it. */
static rnp::ossl::evp::PKey
load_sm2_pkey(const ec::Key &key, bool secret)
{
    rnp::ossl::ParamBld bld(OSSL_PARAM_BLD_new());
    rnp::bn             priv(secret ? &key.x : NULL);
    if (!bld || (secret && !priv)) {
        return nullptr;
    }
    if (!OSSL_PARAM_BLD_push_utf8_string(
          bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, ec::Curve::get(key.curve)->openssl_name, 0) ||
        !OSSL_PARAM_BLD_push_octet_string(
          bld.get(), OSSL_PKEY_PARAM_PUB_KEY, key.p.data(), key.p.size()) ||
        (secret && !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, priv.get()))) {
        return nullptr;
    }
    rnp::ossl::Param        params(OSSL_PARAM_BLD_to_param(bld.get()));
    rnp::ossl::evp::PKeyCtx ctx(EVP_PKEY_CTX_new_from_name(NULL, "SM2", NULL));
    if (!params || !ctx) {
        return nullptr;
    }
    EVP_PKEY *raw = NULL;
    int       sel = secret ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
    if ((EVP_PKEY_fromdata_init(ctx.get()) != 1) ||
        (EVP_PKEY_fromdata(ctx.get(), &raw, sel, params.get()) != 1)) {
        RNP_LOG("SM2: failed to load key: %s", rnp::ossl::latest_err());
        /* Some versions of OpenSSL may leave the key non-NULL after a failure */
        raw = NULL;
    }
    return rnp::ossl::evp::PKey(raw);
}
#else
static rnp::ossl::evp::PKey
load_sm2_pkey(const ec::Key &key, bool secret)
{
    const size_t     fsz = field_size(key);
    rnp::ossl::ECKey ec(EC_KEY_new_by_curve_name(NID_sm2));
    if (!ec) {
        return nullptr;
    }
    rnp::bn px(BN_bin2bn(key.p.data() + 1, fsz, NULL));
    rnp::bn py(BN_bin2bn(key.p.data() + 1 + fsz, fsz, NULL));
    if (!px || !py ||
        !EC_KEY_set_public_key_affine_coordinates(ec.get(), px.get(), py.get())) {
        return nullptr;
    }
    if (secret) {
        rnp::bn d(key.x);
        if (!d || !EC_KEY_set_private_key(ec.get(), d.get())) {
            return nullptr;
        }
    }
    rnp::ossl::evp::PKey pkey(EVP_PKEY_new());
    /* Older OpenSSL has no SM2 key of its own: an SM2 key is an EC key aliased to the
     * SM2 type, which is what selects the SM2 operations instead of the ECDSA ones. */
    if (!pkey || !EVP_PKEY_assign(pkey.get(), EVP_PKEY_EC, ec.get()) ||
        !EVP_PKEY_set_alias_type(pkey.get(), EVP_PKEY_SM2)) {
        return nullptr;
    }
    (void) ec.release();
    return pkey;
}
#endif

/* Loads an SM2 key: on the SM2 curve it becomes an OpenSSL SM2 key, on any other
 * curve a plain EC key, see the file comment. */
static rnp::ossl::evp::PKey
load_pkey(const ec::Key &key, bool secret)
{
    if (!check_pubkey_format(key)) {
        return nullptr;
    }
    if (on_sm2_curve(key)) {
        return load_sm2_pkey(key, secret);
    }
    return ec::load_key(key.p, secret ? &key.x : NULL, key.curve);
}

static const EVP_MD *
sm2_md(pgp_hash_alg_t alg)
{
    const char *name = rnp::Hash::name(alg);
    if (!name) {
        return NULL;
    }
    const EVP_MD *md = EVP_get_digestbyname(name);
    if (!md) {
        RNP_LOG("SM2: no digest for hash algorithm %s", name);
    }
    return md;
}

/* Selects the digest of the SM2 cipher, used both for the key derivation and for the
 * C3 field of the ciphertext. */
static bool
set_cipher_md(EVP_PKEY_CTX *ctx, pgp_hash_alg_t alg)
{
    const char *name = rnp::Hash::name(alg);
    if (!name) {
        RNP_LOG("SM2: unknown hash algorithm %d", (int) alg);
        return false;
    }
#if defined(CRYPTO_BACKEND_OPENSSL3)
    rnp::ossl::ParamBld bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        !OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_ASYM_CIPHER_PARAM_DIGEST, name, 0)) {
        return false;
    }
    rnp::ossl::Param params(OSSL_PARAM_BLD_to_param(bld.get()));
    if (!params || (EVP_PKEY_CTX_set_params(ctx, params.get()) != 1)) {
        RNP_LOG("SM2: failed to set digest %s: %s", name, rnp::ossl::latest_err());
        return false;
    }
    return true;
#else
    /* Older OpenSSL selects the digest through the digest control only, and uses SM3
     * whenever the control is not there, so only SM3 can be handled in that case. */
    if (EVP_PKEY_CTX_set_signature_md(ctx, sm2_md(alg)) == 1) {
        return true;
    }
    ERR_clear_error();
    if (alg != PGP_HASH_SM3) {
        RNP_LOG("SM2: hash %s is not supported for encryption", name);
        return false;
    }
    return true;
#endif
}

rnp_result_t
validate_key(rnp::RNG &rng, const ec::Key &key, bool secret)
{
    (void) rng;
    auto pkey = load_pkey(key, secret);
    if (!pkey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::ossl::evp::PKeyCtx ctx(EVP_PKEY_CTX_new(pkey.get(), NULL));
    if (!ctx) {
        return RNP_ERROR_GENERIC;
    }
    /* EVP_PKEY_check() covers the public key as well, and verifies that the secret
     * scalar matches it. */
    int rc = secret ? EVP_PKEY_check(ctx.get()) : EVP_PKEY_public_check(ctx.get());
    return rc == 1 ? RNP_SUCCESS : RNP_ERROR_BAD_PARAMETERS;
}

/* Field elements of the group of a key, which ZA is computed over. */
struct GroupParams {
    size_t  field_size = 0;
    rnp::bn a{BN_new()};
    rnp::bn b{BN_new()};
    rnp::bn gx{BN_new()};
    rnp::bn gy{BN_new()};

    bool
    ok() const noexcept
    {
        return field_size && a && b && gx && gy;
    }
};

static bool
get_group_params(const rnp::ossl::evp::PKey &pkey, GroupParams &params)
{
#if defined(CRYPTO_BACKEND_OPENSSL3)
    int bits = EVP_PKEY_get_bits(pkey.get());
    if (bits <= 0) {
        return false;
    }
    params.field_size = BITS_TO_BYTES(bits);
    /* the generator is an uncompressed point, i.e. 0x04 || x || y */
    uint8_t gen[1 + 2 * MAX_CURVE_BYTELEN] = {0};
    size_t  genlen = 0;
    if ((EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_EC_A, params.a.ptr()) != 1) ||
        (EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_EC_B, params.b.ptr()) != 1) ||
        (EVP_PKEY_get_octet_string_param(
           pkey.get(), OSSL_PKEY_PARAM_EC_GENERATOR, gen, sizeof(gen), &genlen) != 1) ||
        (genlen != 1 + 2 * params.field_size) || (gen[0] != 0x04)) {
        return false;
    }
    params.gx = rnp::bn(BN_bin2bn(gen + 1, params.field_size, NULL));
    params.gy = rnp::bn(BN_bin2bn(gen + 1 + params.field_size, params.field_size, NULL));
    return params.gx && params.gy;
#else
    const EC_KEY *   eckey = EVP_PKEY_get0_EC_KEY(pkey.get());
    const EC_GROUP * group = eckey ? EC_KEY_get0_group(eckey) : NULL;
    rnp::ossl::BNCtx bnctx(BN_CTX_new());
    rnp::bn          p(BN_new());
    int              degree = group ? EC_GROUP_get_degree(group) : 0;
    if ((degree <= 0) || !bnctx || !p) {
        return false;
    }
    params.field_size = BITS_TO_BYTES(degree);
    const EC_POINT *gen = EC_GROUP_get0_generator(group);
    if ((EC_GROUP_get_curve(group, p.get(), params.a.get(), params.b.get(), bnctx.get()) !=
         1) ||
        !gen ||
        (EC_POINT_get_affine_coordinates(
           group, gen, params.gx.get(), params.gy.get(), bnctx.get()) != 1)) {
        return false;
    }
    return true;
#endif
}

static bool
za_add(EVP_MD_CTX *ctx, const void *data, size_t len)
{
    return EVP_DigestUpdate(ctx, data, len) == 1;
}

/* Adds a field element to the ZA hash, left-padded to the size of the field. */
static bool
za_add_bn(EVP_MD_CTX *ctx, const BIGNUM *bn, size_t field_size)
{
    if (!bn || !field_size || (field_size > MAX_CURVE_BYTELEN)) {
        return false;
    }
    uint8_t buf[MAX_CURVE_BYTELEN] = {0};
    if (BN_bn2binpad(bn, buf, field_size) <= 0) {
        return false;
    }
    return za_add(ctx, buf, field_size);
}

rnp_result_t
compute_za(const ec::Key &key, rnp::Hash &hash, const char *ident_field)
{
    auto pkey = load_pkey(key, false);
    if (!pkey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!ident_field) {
        ident_field = SM2_DEFAULT_ID;
    }
    size_t idlen = strlen(ident_field);
    if (idlen > 0xFFFF / 8) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    GroupParams params;
    if (!get_group_params(pkey, params) || !params.ok()) {
        RNP_LOG("SM2: failed to get the group parameters");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* ZA is hashed with the same digest as the signature itself, as the Botan
     * implementation does. */
    const EVP_MD *        md = sm2_md(hash.alg());
    rnp::ossl::evp::MDCtx ctx(EVP_MD_CTX_new());
    if (!md || !ctx || (EVP_DigestInit_ex(ctx.get(), md, NULL) != 1)) {
        return RNP_ERROR_GENERIC;
    }
    /* key.p is 0x04 || xA || yA */
    size_t  fsz = field_size(key);
    rnp::bn xa(BN_bin2bn(key.p.data() + 1, fsz, NULL));
    rnp::bn ya(BN_bin2bn(key.p.data() + 1 + fsz, fsz, NULL));
    /* ZA = H(ENTL || ID || a || b || xG || yG || xA || yA) */
    uint8_t      entl[2] = {(uint8_t)((idlen * 8) >> 8), (uint8_t)(idlen * 8)};
    uint8_t      digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    if (!xa || !ya || !za_add(ctx.get(), entl, sizeof(entl)) ||
        !za_add(ctx.get(), ident_field, idlen) ||
        !za_add_bn(ctx.get(), params.a.get(), params.field_size) ||
        !za_add_bn(ctx.get(), params.b.get(), params.field_size) ||
        !za_add_bn(ctx.get(), params.gx.get(), params.field_size) ||
        !za_add_bn(ctx.get(), params.gy.get(), params.field_size) ||
        !za_add_bn(ctx.get(), xa.get(), params.field_size) ||
        !za_add_bn(ctx.get(), ya.get(), params.field_size) ||
        (EVP_DigestFinal_ex(ctx.get(), digest, &digest_len) != 1)) {
        return RNP_ERROR_GENERIC;
    }
    hash.add(digest, digest_len);
    return RNP_SUCCESS;
}

/* Group of a key on a curve other than SM2, see the file comment. */
static rnp::ossl::ECGroup
load_group(const ec::Key &key)
{
    auto curve = ec::Curve::get(key.curve);
    int  nid = curve ? OBJ_sn2nid(curve->openssl_name) : NID_undef;
    return rnp::ossl::ECGroup((nid == NID_undef) ? NULL : EC_GROUP_new_by_curve_name(nid));
}

/* Random scalar in the [1, order - 1] range. */
static bool
rand_scalar(rnp::RNG &rng, rnp::bn &out, const BIGNUM *order)
{
    rnp::secure_bytes buf(BN_num_bytes(order), 0);
    for (int tries = 0; tries < 100; tries++) {
        rng.get(buf.data(), buf.size());
        rnp::bn val(BN_bin2bn(buf.data(), buf.size(), NULL));
        if (!val || BN_is_zero(val.get()) || (BN_cmp(val.get(), order) >= 0)) {
            continue;
        }
        out = std::move(val);
        return true;
    }
    return false;
}

/* Inverse of a secret scalar modulo the group order, or an empty bn on failure.
 * The order of every curve which can be used with SM2 is prime, so the inverse is
 * the fixed exponentiation below, which is evaluated without exposing the scalar.
 * The result is verified, hence a curve with a composite order fails closed instead
 * of producing a wrong signature. */
static rnp::bn
inverse_ord(const BIGNUM *val, const BIGNUM *order, BN_MONT_CTX *mont, BN_CTX *bnctx)
{
    rnp::bn inv(BN_new());
    rnp::bn exp(BN_new());
    rnp::bn chk(BN_new());
    if (!inv || !exp || !chk || (BN_sub(exp.get(), order, BN_value_one()) != 1) ||
        (BN_sub(exp.get(), exp.get(), BN_value_one()) != 1) ||
        (BN_mod_exp_mont_consttime(inv.get(), val, exp.get(), order, bnctx, mont) != 1) ||
        (BN_mod_mul(chk.get(), inv.get(), val, order, bnctx) != 1) || !BN_is_one(chk.get())) {
        return rnp::bn();
    }
    return inv;
}

/* SM2 signature generation for a key on a curve which the SM2 implementation of
 * OpenSSL does not cover, see the file comment. */
static rnp_result_t
sig_sign_generic(rnp::RNG &               rng,
                 ec::Signature &          sig,
                 const rnp::secure_bytes &hash,
                 const ec::Key &          key)
{
    rnp::ossl::ECGroup   group(load_group(key));
    rnp::ossl::BNCtx     bnctx(BN_CTX_new());
    rnp::ossl::BNMontCtx mont(BN_MONT_CTX_new());
    rnp::ossl::ECPoint   point(EC_POINT_new(group.get()));
    if (!group || !bnctx || !mont || !point) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    const BIGNUM *order = EC_GROUP_get0_order(group.get());
    rnp::bn       e(BN_bin2bn(hash.data(), hash.size(), NULL)), d(key.x);
    rnp::bn k(BN_new()), x1(BN_new()), r(BN_new()), s(BN_new()), t(BN_new()), u(BN_new());
    if (!order || !e || !d || !k || !x1 || !r || !s || !t || !u ||
        (BN_MONT_CTX_set(mont.get(), order, bnctx.get()) != 1)) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    while (true) {
        /* x1 is the abscissa of k * G, and r = (e + x1) mod n */
        if (!rand_scalar(rng, k, order) ||
            (EC_POINT_mul(group.get(), point.get(), k.get(), NULL, NULL, bnctx.get()) != 1) ||
            (EC_POINT_get_affine_coordinates(
               group.get(), point.get(), x1.get(), NULL, bnctx.get()) != 1) ||
            (BN_mod_add(r.get(), e.get(), x1.get(), order, bnctx.get()) != 1)) {
            return RNP_ERROR_SIGNING_FAILED;
        }
        /* the pair is unusable when r is 0 or r + k is n */
        if (BN_is_zero(r.get())) {
            continue;
        }
        if (BN_add(t.get(), r.get(), k.get()) != 1) {
            return RNP_ERROR_SIGNING_FAILED;
        }
        if (BN_cmp(t.get(), order) == 0) {
            continue;
        }
        /* s = (k - r * d) / (1 + d) mod n */
        rnp::bn inv;
        if ((BN_mod_mul(t.get(), r.get(), d.get(), order, bnctx.get()) != 1) ||
            (BN_mod_sub(t.get(), k.get(), t.get(), order, bnctx.get()) != 1) ||
            (BN_mod_add(u.get(), BN_value_one(), d.get(), order, bnctx.get()) != 1)) {
            return RNP_ERROR_SIGNING_FAILED;
        }
        inv = inverse_ord(u.get(), order, mont.get(), bnctx.get());
        if (!inv || (BN_mod_mul(s.get(), t.get(), inv.get(), order, bnctx.get()) != 1)) {
            return RNP_ERROR_SIGNING_FAILED;
        }
        if (BN_is_zero(s.get())) {
            continue;
        }
        break;
    }
    size_t            fsz = field_size(key);
    rnp::secure_bytes rbuf(fsz, 0), sbuf(fsz, 0);
    if ((BN_bn2binpad(r.get(), rbuf.data(), fsz) <= 0) ||
        (BN_bn2binpad(s.get(), sbuf.data(), fsz) <= 0)) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    sig.r.assign(rbuf.data(), rbuf.size());
    sig.s.assign(sbuf.data(), sbuf.size());
    return RNP_SUCCESS;
}

/* SM2 signature verification for a key on a curve which the SM2 implementation of
 * OpenSSL does not cover, see the file comment. */
static rnp_result_t
sig_verify_generic(const ec::Signature &sig, const rnp::secure_bytes &hash, const ec::Key &key)
{
    rnp::ossl::ECGroup group(load_group(key));
    rnp::ossl::BNCtx   bnctx(BN_CTX_new());
    rnp::ossl::ECPoint pub(EC_POINT_new(group.get()));
    rnp::ossl::ECPoint point(EC_POINT_new(group.get()));
    if (!group || !bnctx || !pub || !point) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    const BIGNUM *order = EC_GROUP_get0_order(group.get());
    rnp::bn r(sig.r), s(sig.s), e(BN_bin2bn(hash.data(), hash.size(), NULL)), t(BN_new()),
      x1(BN_new()), R(BN_new());
    if (!order || !r || !s || !e || !t || !x1 || !R) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    /* both r and s must be in the [1, n - 1] range */
    if (BN_is_zero(r.get()) || BN_is_negative(r.get()) || (BN_cmp(r.get(), order) >= 0) ||
        BN_is_zero(s.get()) || BN_is_negative(s.get()) || (BN_cmp(s.get(), order) >= 0)) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    /* R = (e + x1) mod n, where x1 is the abscissa of s * G + t * A, t = (r + s) mod n */
    if ((BN_mod_add(t.get(), r.get(), s.get(), order, bnctx.get()) != 1) ||
        BN_is_zero(t.get()) ||
        (EC_POINT_oct2point(group.get(), pub.get(), key.p.data(), key.p.size(), bnctx.get()) !=
         1) ||
        (EC_POINT_mul(group.get(), point.get(), s.get(), pub.get(), t.get(), bnctx.get()) !=
         1) ||
        (EC_POINT_get_affine_coordinates(
           group.get(), point.get(), x1.get(), NULL, bnctx.get()) != 1) ||
        (BN_mod_add(R.get(), e.get(), x1.get(), order, bnctx.get()) != 1)) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    return BN_cmp(R.get(), r.get()) == 0 ? RNP_SUCCESS : RNP_ERROR_SIGNATURE_INVALID;
}

rnp_result_t
sign(rnp::RNG &               rng,
     ec::Signature &          sig,
     pgp_hash_alg_t           hash_alg,
     const rnp::secure_bytes &hash,
     const ec::Key &          key)
{
    if (hash.size() != rnp::Hash::size(hash_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto pkey = load_pkey(key, true);
    if (!pkey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!on_sm2_curve(key)) {
        return sig_sign_generic(rng, sig, hash, key);
    }
    rnp::ossl::evp::PKeyCtx ctx(EVP_PKEY_CTX_new(pkey.get(), NULL));
    if (!ctx) {
        return RNP_ERROR_GENERIC;
    }
    size_t siglen = 0;
    if (EVP_PKEY_sign_init(ctx.get()) != 1 ||
        EVP_PKEY_sign(ctx.get(), NULL, &siglen, hash.data(), hash.size()) != 1) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    rnp::secure_bytes der(siglen, 0);
    if (EVP_PKEY_sign(ctx.get(), der.data(), &siglen, hash.data(), hash.size()) != 1) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    const uint8_t *     p = der.data();
    rnp::ossl::ECDSASig esig(d2i_ECDSA_SIG(NULL, &p, siglen));
    if (!esig) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    const BIGNUM *r = NULL;
    const BIGNUM *s = NULL;
    ECDSA_SIG_get0(esig.get(), &r, &s);
    size_t            fsz = field_size(key);
    rnp::secure_bytes rbuf(fsz, 0), sbuf(fsz, 0);
    if ((BN_bn2binpad(r, rbuf.data(), fsz) <= 0) || (BN_bn2binpad(s, sbuf.data(), fsz) <= 0)) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    sig.r.assign(rbuf.data(), rbuf.size());
    sig.s.assign(sbuf.data(), sbuf.size());
    return RNP_SUCCESS;
}

rnp_result_t
verify(const ec::Signature &    sig,
       pgp_hash_alg_t           hash_alg,
       const rnp::secure_bytes &hash,
       const ec::Key &          key)
{
    if (hash.size() != rnp::Hash::size(hash_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto pkey = load_pkey(key, false);
    if (!pkey) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    if (!on_sm2_curve(key)) {
        return sig_verify_generic(sig, hash, key);
    }
    rnp::ossl::evp::PKeyCtx ctx(EVP_PKEY_CTX_new(pkey.get(), NULL));
    rnp::bn                 r(sig.r), s(sig.s);
    rnp::ossl::ECDSASig     esig(ECDSA_SIG_new());
    if (!ctx || !r || !s || !esig) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    /* ECDSA_SIG_set0 takes ownership of the BIGNUMs */
    ECDSA_SIG_set0(esig.get(), r.own(), s.own());
    int derlen = i2d_ECDSA_SIG(esig.get(), NULL);
    if (derlen <= 0) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    rnp::secure_bytes der(derlen, 0);
    unsigned char *   dp = der.data();
    if (i2d_ECDSA_SIG(esig.get(), &dp) != derlen) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    if (EVP_PKEY_verify_init(ctx.get()) != 1) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    return EVP_PKEY_verify(ctx.get(), der.data(), derlen, hash.data(), hash.size()) == 1 ?
             RNP_SUCCESS :
             RNP_ERROR_SIGNATURE_INVALID;
}

rnp_result_t
encrypt(rnp::RNG &               rng,
        Encrypted &              out,
        const rnp::secure_bytes &in,
        pgp_hash_alg_t           hash_algo,
        const ec::Key &          key)
{
    (void) rng;
    if (!on_sm2_curve(key)) {
        /* OpenSSL implements SM2 encryption for the SM2 curve only, see the file
         * comment. */
        RNP_LOG("SM2: encryption is not available for curve %d", (int) key.curve);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    auto pkey = load_pkey(key, false);
    if (!pkey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::ossl::evp::PKeyCtx ctx(EVP_PKEY_CTX_new(pkey.get(), NULL));
    if (!ctx) {
        return RNP_ERROR_GENERIC;
    }
    size_t ctlen = 0;
    if (EVP_PKEY_encrypt_init(ctx.get()) != 1 || !set_cipher_md(ctx.get(), hash_algo) ||
        EVP_PKEY_encrypt(ctx.get(), NULL, &ctlen, in.data(), in.size()) != 1) {
        return RNP_ERROR_ENCRYPT_FAILED;
    }
    out.m.resize(ctlen + 1);
    if (EVP_PKEY_encrypt(ctx.get(), out.m.data(), &ctlen, in.data(), in.size()) != 1) {
        return RNP_ERROR_ENCRYPT_FAILED;
    }
    out.m[ctlen++] = hash_algo;
    out.m.resize(ctlen);
    return RNP_SUCCESS;
}

rnp_result_t
decrypt(rnp::secure_bytes &out, const Encrypted &in, const ec::Key &key)
{
    size_t in_len = in.m.size();
    if (in_len < 64) {
        return RNP_ERROR_GENERIC;
    }
    if (!on_sm2_curve(key)) {
        RNP_LOG("SM2: decryption is not available for curve %d", (int) key.curve);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    auto pkey = load_pkey(key, true);
    if (!pkey) {
        return RNP_ERROR_GENERIC;
    }
    rnp::ossl::evp::PKeyCtx ctx(EVP_PKEY_CTX_new(pkey.get(), NULL));
    if (!ctx) {
        return RNP_ERROR_GENERIC;
    }
    size_t ptext_len = 0;
    if (EVP_PKEY_decrypt_init(ctx.get()) != 1 ||
        !set_cipher_md(ctx.get(), (pgp_hash_alg_t) in.m[in_len - 1]) ||
        EVP_PKEY_decrypt(ctx.get(), NULL, &ptext_len, in.m.data(), in_len - 1) != 1) {
        return RNP_ERROR_DECRYPT_FAILED;
    }
    out.resize(ptext_len);
    if (EVP_PKEY_decrypt(ctx.get(), out.data(), &ptext_len, in.m.data(), in_len - 1) != 1) {
        return RNP_ERROR_DECRYPT_FAILED;
    }
    out.resize(ptext_len);
    return RNP_SUCCESS;
}

} // namespace sm2
} // namespace pgp
