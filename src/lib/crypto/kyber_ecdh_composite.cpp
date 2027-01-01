/*
 * Copyright (c) 2023, [MTG AG](https://www.mtg.de).
 * Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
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

#include "kyber_ecdh_composite.h"
#include "logging.h"
#include "types.h"
#include "ecdh_utils.h"
#include "kem_combiner.hpp"
#include "mem.h"
#include "secure_bytes.h"
#if defined(CRYPTO_BACKEND_BOTAN)
#include <botan/ffi.h>
#include <cstdio>
#elif defined(CRYPTO_BACKEND_OPENSSL)
#include <openssl/evp.h>
#include "ossl_utils.hpp"
#endif
#include <cassert>
#include <climits>

/* Buffer for the AES key wrap algorithm name, like "AES-256", including the
 * terminating zero */
static constexpr size_t AESKW_ALG_NAME_LEN = 32;

namespace {

/* Wipes the contents of a byte vector on scope exit, covering every success and
 * failure path of functions holding decapsulated key shares. */
class VectorWipeGuard {
  public:
    explicit VectorWipeGuard(std::vector<uint8_t> &vec) : vec_(&vec)
    {
    }
    VectorWipeGuard(const VectorWipeGuard &) = delete;
    VectorWipeGuard &operator=(const VectorWipeGuard &) = delete;
    ~VectorWipeGuard()
    {
        if (!vec_->empty()) {
            secure_clear(vec_->data(), vec_->size());
        }
    }

  private:
    std::vector<uint8_t> *vec_;
};

} // namespace

pgp_kyber_ecdh_composite_key_t::~pgp_kyber_ecdh_composite_key_t()
{
}

void
pgp_kyber_ecdh_composite_key_t::initialized_or_throw() const
{
    if (!is_initialized()) {
        RNP_LOG("Trying to use uninitialized kyber-ecdh key");
        throw rnp::rnp_exception(RNP_ERROR_GENERIC); /* TODO better return error */
    }
}

rnp_result_t
pgp_kyber_ecdh_composite_key_t::gen_keypair(rnp::RNG *            rng,
                                            pgp_kyber_ecdh_key_t *key,
                                            pgp_pubkey_alg_t      alg)
{
    rnp_result_t      res;
    pgp_curve_t       curve = pk_alg_to_curve_id(alg);
    kyber_parameter_e kyber_id = pk_alg_to_kyber_id(alg);

    ecdh_kem_key_t ecdh_key_pair;

    res = ec_key_t::generate_ecdh_kem_key_pair(rng, &ecdh_key_pair, curve);
    if (res != RNP_SUCCESS) {
        RNP_LOG("generating kyber ecdh composite key failed when generating ecdh key");
        return res;
    }

    auto kyber_key_pair = kyber_generate_keypair(rng, kyber_id);

    key->priv = pgp_kyber_ecdh_composite_private_key_t(
      ecdh_key_pair.priv.get_encoded(), kyber_key_pair.second.get_encoded(), alg);
    key->pub = pgp_kyber_ecdh_composite_public_key_t(
      ecdh_key_pair.pub.get_encoded(), kyber_key_pair.first.get_encoded(), alg);

    return RNP_SUCCESS;
}

size_t
pgp_kyber_ecdh_composite_key_t::ecdh_curve_privkey_size(pgp_curve_t curve)
{
    switch (curve) {
    case PGP_CURVE_25519:
        return 32;
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_CURVE_448:
        return 56;
#endif
    case PGP_CURVE_NIST_P_384:
        return 48;
    case PGP_CURVE_NIST_P_521:
        return 66;
    case PGP_CURVE_BP384:
        return 48;
    case PGP_CURVE_BP512:
        return 64;
    default:
        RNP_LOG("invalid curve given");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
}

size_t
pgp_kyber_ecdh_composite_key_t::ecdh_curve_pubkey_size(pgp_curve_t curve)
{
    switch (curve) {
    case PGP_CURVE_25519:
        return 32;
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_CURVE_448:
        return 56;
#endif
    case PGP_CURVE_NIST_P_384:
        return 97;
    case PGP_CURVE_NIST_P_521:
        return 133;
    case PGP_CURVE_BP384:
        return 97;
    case PGP_CURVE_BP512:
        return 129;
    default:
        RNP_LOG("invalid curve given");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
}

size_t
pgp_kyber_ecdh_composite_key_t::ecdh_curve_ephemeral_size(pgp_curve_t curve)
{
    switch (curve) {
    case PGP_CURVE_25519:
        return 32;
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_CURVE_448:
        return 56;
#endif
    case PGP_CURVE_NIST_P_384:
        return 97;
    case PGP_CURVE_NIST_P_521:
        return 133;
    case PGP_CURVE_BP384:
        return 97;
    case PGP_CURVE_BP512:
        return 129;
    default:
        RNP_LOG("invalid curve given");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
}

size_t
pgp_kyber_ecdh_composite_key_t::ecdh_curve_keyshare_size(pgp_curve_t curve)
{
    switch (curve) {
    case PGP_CURVE_25519:
        return 32;
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_CURVE_448:
        return 56;
#endif
    case PGP_CURVE_NIST_P_384:
        return 48;
    case PGP_CURVE_NIST_P_521:
        return 66;
    case PGP_CURVE_BP384:
        return 48;
    case PGP_CURVE_BP512:
        return 64;
    default:
        RNP_LOG("invalid curve given");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
}

kyber_parameter_e
pgp_kyber_ecdh_composite_key_t::pk_alg_to_kyber_id(pgp_pubkey_alg_t pk_alg)
{
    switch (pk_alg) {
    case PGP_PKA_KYBER768_X25519:
#if defined(ENABLE_CRYPTO_REFRESH)
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_KYBER768_P384:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_KYBER768_BP384:
#endif
        return kyber_768;
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_KYBER1024_X448:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_KYBER1024_BP512:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_KYBER1024_P521:
        return kyber_1024;
#endif
    default:
        RNP_LOG("invalid PK alg given");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
}

pgp_curve_t
pgp_kyber_ecdh_composite_key_t::pk_alg_to_curve_id(pgp_pubkey_alg_t pk_alg)
{
    switch (pk_alg) {
    case PGP_PKA_KYBER768_X25519:
        return PGP_CURVE_25519;
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_KYBER768_P384:
        return PGP_CURVE_NIST_P_384;
    case PGP_PKA_KYBER768_BP384:
        return PGP_CURVE_BP384;
    case PGP_PKA_KYBER1024_X448:
        return PGP_CURVE_448;
    case PGP_PKA_KYBER1024_BP512:
        return PGP_CURVE_BP512;
    case PGP_PKA_KYBER1024_P521:
        return PGP_CURVE_NIST_P_521;
#endif
    default:
        RNP_LOG("invalid PK alg given");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
}

pgp_kyber_ecdh_composite_private_key_t::pgp_kyber_ecdh_composite_private_key_t(
  const uint8_t *key_encoded, size_t key_encoded_len, pgp_pubkey_alg_t pk_alg)
    : pk_alg_(pk_alg)
{
    parse_component_keys(key_encoded, key_encoded_len);
}

pgp_kyber_ecdh_composite_private_key_t::pgp_kyber_ecdh_composite_private_key_t(
  std::vector<uint8_t> const &key_encoded, pgp_pubkey_alg_t pk_alg)
    : pk_alg_(pk_alg)
{
    parse_component_keys(key_encoded.data(), key_encoded.size());
}

pgp_kyber_ecdh_composite_private_key_t::pgp_kyber_ecdh_composite_private_key_t(
  const rnp::SecureBytes &ecdh_key_encoded,
  const rnp::SecureBytes &kyber_key_encoded,
  pgp_pubkey_alg_t        pk_alg)
    : pk_alg_(pk_alg)
{
    if (ecdh_curve_privkey_size(pk_alg_to_curve_id(pk_alg)) != ecdh_key_encoded.size() ||
        kyber_privkey_size() != kyber_key_encoded.size()) {
        RNP_LOG("ecdh or kyber key length mismatch");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }

    kyber_key_ = std::unique_ptr<pgp_kyber_private_key_t>(
      new pgp_kyber_private_key_t(kyber_key_encoded, pk_alg_to_kyber_id(pk_alg)));
    ecdh_key_ = std::unique_ptr<ecdh_kem_private_key_t>(
      new ecdh_kem_private_key_t(ecdh_key_encoded, pk_alg_to_curve_id(pk_alg)));

    is_initialized_ = true;
}

/* copy assignment operator is used on key materials struct and thus needs to be defined for
 * this class as well */
pgp_kyber_ecdh_composite_private_key_t &
pgp_kyber_ecdh_composite_private_key_t::operator=(
  const pgp_kyber_ecdh_composite_private_key_t &other)
{
    pgp_kyber_ecdh_composite_key_t::operator=(other);
    pk_alg_ = other.pk_alg_;
    if (other.is_initialized() && other.kyber_key_) {
        kyber_key_ = std::unique_ptr<pgp_kyber_private_key_t>(new pgp_kyber_private_key_t(
          other.kyber_key_->get_encoded(), other.kyber_key_->param()));
    }
    if (other.is_initialized() && other.ecdh_key_) {
        ecdh_key_ = std::unique_ptr<ecdh_kem_private_key_t>(new ecdh_kem_private_key_t(
          other.ecdh_key_->get_encoded(), other.ecdh_key_->get_curve()));
    }

    return *this;
}

pgp_kyber_ecdh_composite_private_key_t::pgp_kyber_ecdh_composite_private_key_t(
  const pgp_kyber_ecdh_composite_private_key_t &other)
    : pgp_kyber_ecdh_composite_key_t(other)
{
    *this = other;
}

size_t
pgp_kyber_ecdh_composite_private_key_t::encoded_size(pgp_pubkey_alg_t pk_alg)
{
    pgp_curve_t curve = pk_alg_to_curve_id(pk_alg);
    return ecdh_curve_privkey_size(curve) + kyber_privkey_size();
}

void
pgp_kyber_ecdh_composite_private_key_t::parse_component_keys(const uint8_t *key_encoded,
                                                             size_t         key_encoded_len)
{
    if (key_encoded_len != encoded_size(pk_alg_)) {
        RNP_LOG("ML-KEM composite key format invalid: length mismatch");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }

    kyber_parameter_e kyber_param = pk_alg_to_kyber_id(pk_alg_);
    pgp_curve_t       ecdh_curve = pk_alg_to_curve_id(pk_alg_);
    size_t            split_at = ecdh_curve_privkey_size(pk_alg_to_curve_id(pk_alg_));

    kyber_key_ = std::unique_ptr<pgp_kyber_private_key_t>(new pgp_kyber_private_key_t(
      rnp::SecureBytes(key_encoded + split_at, key_encoded + key_encoded_len), kyber_param));
    ecdh_key_ = std::unique_ptr<ecdh_kem_private_key_t>(new ecdh_kem_private_key_t(
      rnp::SecureBytes(key_encoded, key_encoded + split_at), ecdh_curve));

    is_initialized_ = true;
}

rnp_result_t
pgp_kyber_ecdh_composite_private_key_t::decapsulate_ecdh(
  rnp::RNG *rng, const std::vector<uint8_t> &ciphertext, std::vector<uint8_t> &keyshare) const
{
    initialized_or_throw();
    return ecdh_key_->decapsulate(rng, ciphertext, keyshare);
}

rnp_result_t
pgp_kyber_ecdh_composite_private_key_t::decapsulate_ml_kem(
  rnp::RNG *            rng,
  const uint8_t *       ciphertext,
  size_t                ciphertext_len,
  std::vector<uint8_t> &keyshare) const
{
    initialized_or_throw();
    /* kyber decapsulation reports failures via rnp::rnp_exception; map it to
     * the error code here, so this method does not throw */
    try {
        keyshare = kyber_key_->decapsulate(rng, ciphertext, ciphertext_len);
    } catch (const rnp::rnp_exception &e) {
        RNP_LOG("error when decapsulating ML-KEM key share");
        return e.code();
    }
    return RNP_SUCCESS;
}

rnp_result_t
pgp_kyber_ecdh_composite_private_key_t::combine_and_unwrap(
  const pgp_kyber_ecdh_encrypted_t &enc,
  const std::vector<uint8_t> &      ecc_pub_key,
  pgp_pubkey_alg_t                  pk_alg,
  const std::vector<uint8_t> &      mlkem_keyshare,
  const std::vector<uint8_t> &      ecc_keyshare,
  rnp::secure_bytes &               out)
{
    if (((enc.wrapped_sesskey.size() % 8) != 0) || (enc.wrapped_sesskey.size() < 16)) {
        RNP_LOG("invalid wrapped AES key length (size is a multiple of 8 octets with 8 octets "
                "integrity check)");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (enc.wrapped_sesskey.size() > static_cast<size_t>(INT_MAX)) {
        RNP_LOG("wrapped AES key is too long");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_curve_t curve = pk_alg_to_curve_id(pk_alg);
    if (enc.composite_ciphertext.size() !=
        ecdh_curve_ephemeral_size(curve) + kyber_ciphertext_size(pk_alg_to_kyber_id(pk_alg))) {
        RNP_LOG("invalid kyber-ecdh composite ciphertext length");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    std::vector<uint8_t> ecdh_encapsulated_keyshare =
      std::vector<uint8_t>(enc.composite_ciphertext.data(),
                           enc.composite_ciphertext.data() + ecdh_curve_ephemeral_size(curve));
    VectorWipeGuard ecdh_encapsulated_keyshare_wipe(ecdh_encapsulated_keyshare);

    /* The KEK is secret material: keep it in secure memory so that it is wiped on
     * every return path, including a failed key unwrap. */
    rnp::SecureBytes kek_vec(rnp::PqcKemCombiner::compute(
      mlkem_keyshare, ecc_keyshare, ecdh_encapsulated_keyshare, ecc_pub_key, pk_alg));
#if defined(CRYPTO_BACKEND_BOTAN)
    /* Compute sessionKey := AESKeyUnwrap(KEK, C) with AES-256 as per [RFC3394],
     * aborting if the 64 bit integrity check fails */
    char name[AESKW_ALG_NAME_LEN];
    snprintf(name, sizeof(name), "AES-%zu", 8 * kek_vec.size());
    std::vector<uint8_t> tmp_out(enc.wrapped_sesskey.size());
    size_t               tmp_out_len = tmp_out.size();
    if (botan_nist_kw_dec(name,
                          0,
                          enc.wrapped_sesskey.data(),
                          enc.wrapped_sesskey.size(),
                          kek_vec.data(),
                          kek_vec.size(),
                          tmp_out.data(),
                          &tmp_out_len)) {
        RNP_LOG("Keyunwrap failed");
        return RNP_ERROR_DECRYPT_FAILED;
    }
    tmp_out.resize(tmp_out_len);
    out.assign(tmp_out.begin(), tmp_out.end());
    ::secure_clear(tmp_out.data(), tmp_out.size());
#elif defined(CRYPTO_BACKEND_OPENSSL)
    // Compute sessionKey := AESKeyUnwrap(KEK, C) with AES-256 as per [RFC3394], aborting if
    // the 64 bit integrity check fails
    {
        rnp::ossl::evp::CipherCtx wctx(EVP_CIPHER_CTX_new());
        if (!wctx) {
            return RNP_ERROR_DECRYPT_FAILED;
        }
        EVP_CIPHER_CTX_set_flags(wctx.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        if (EVP_DecryptInit_ex(wctx.get(), EVP_aes_256_wrap(), NULL, kek_vec.data(), NULL) <=
            0) {
            return RNP_ERROR_DECRYPT_FAILED;
        }
        size_t               unwrapped_size = enc.wrapped_sesskey.size() - 8;
        std::vector<uint8_t> tmp_out(unwrapped_size);
        int                  unwrap_len = 0, unwrap_final = 0;
        if (EVP_DecryptUpdate(wctx.get(),
                              tmp_out.data(),
                              &unwrap_len,
                              enc.wrapped_sesskey.data(),
                              (int) enc.wrapped_sesskey.size()) <= 0 ||
            EVP_DecryptFinal_ex(wctx.get(), tmp_out.data() + unwrap_len, &unwrap_final) <= 0) {
            RNP_LOG("Keyunwrap failed");
            return RNP_ERROR_DECRYPT_FAILED;
        }
        size_t result_size =
          static_cast<size_t>(unwrap_len) + static_cast<size_t>(unwrap_final);
        tmp_out.resize(result_size);
        out.assign(tmp_out.begin(), tmp_out.end());
        ::secure_clear(tmp_out.data(), tmp_out.size());
    }
#endif
    return RNP_SUCCESS;
}

rnp_result_t
pgp_kyber_ecdh_composite_private_key_t::decrypt(
  rnp::RNG *                                   rng,
  uint8_t *                                    out,
  size_t *                                     out_len,
  const pgp_kyber_ecdh_encrypted_t *           enc,
  const pgp_kyber_ecdh_composite_public_key_t &ecdh_kyber_pub_key) const
{
    initialized_or_throw();

    if (((enc->wrapped_sesskey.size() % 8) != 0) || (enc->wrapped_sesskey.size() < 16)) {
        RNP_LOG("invalid wrapped AES key length (size is a multiple of 8 octets with 8 octets "
                "integrity check)");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    // Compute (eccKeyShare) := eccKem.decap(eccCipherText, eccPrivateKey)
    pgp_curve_t curve = pk_alg_to_curve_id(pk_alg_);
    /* the composite ciphertext must hold the ECDH ephemeral key share and
     * the ML-KEM ciphertext, exactly as assembled on the encrypting side */
    if (enc->composite_ciphertext.size() !=
        ecdh_curve_ephemeral_size(curve) +
          kyber_ciphertext_size(pk_alg_to_kyber_id(pk_alg_))) {
        RNP_LOG("invalid kyber-ecdh composite ciphertext length");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    std::vector<uint8_t> ecdh_keyshare;
    std::vector<uint8_t> kyber_keyshare;
    std::vector<uint8_t> ecdh_encapsulated_keyshare = std::vector<uint8_t>(
      enc->composite_ciphertext.data(),
      enc->composite_ciphertext.data() + ecdh_curve_ephemeral_size(curve));
    VectorWipeGuard ecdh_keyshare_wipe(ecdh_keyshare);
    VectorWipeGuard kyber_keyshare_wipe(kyber_keyshare);
    VectorWipeGuard ecdh_encapsulated_keyshare_wipe(ecdh_encapsulated_keyshare);
    auto            res = decapsulate_ecdh(rng, ecdh_encapsulated_keyshare, ecdh_keyshare);
    if (res) {
        RNP_LOG("error when decrypting kyber-ecdh encrypted session key");
        return res;
    }

    // Compute (kyberKeyShare) := kyberKem.decap(kyberCipherText, kyberPrivateKey)
    std::vector<uint8_t> kyber_encapsulated_keyshare = std::vector<uint8_t>(
      enc->composite_ciphertext.begin() + ecdh_curve_ephemeral_size(curve),
      enc->composite_ciphertext.end());
    VectorWipeGuard kyber_encapsulated_keyshare_wipe(kyber_encapsulated_keyshare);
    res = decapsulate_ml_kem(rng,
                             kyber_encapsulated_keyshare.data(),
                             kyber_encapsulated_keyshare.size(),
                             kyber_keyshare);
    if (res) {
        RNP_LOG("error when decrypting kyber-ecdh encrypted session key");
        return res;
    }

    rnp::secure_bytes plain;
    res = combine_and_unwrap(*enc,
                             ecdh_kyber_pub_key.get_ecdh_encoded(),
                             pk_alg_,
                             kyber_keyshare,
                             ecdh_keyshare,
                             plain);
    if (res) {
        return res;
    }
    if (*out_len < plain.size()) {
        RNP_LOG("buffer for decryption result too small");
        ::secure_clear(plain.data(), plain.size());
        return RNP_ERROR_DECRYPT_FAILED;
    }
    *out_len = plain.size();
    memcpy(out, plain.data(), *out_len);
    ::secure_clear(plain.data(), plain.size());
    return RNP_SUCCESS;
}

void
pgp_kyber_ecdh_composite_private_key_t::secure_clear()
{
    // private key buffer is stored in a secure_vector and will be securely erased by the
    // destructor.
    kyber_key_.reset();
    ecdh_key_.reset();
    is_initialized_ = false;
}

rnp::SecureBytes
pgp_kyber_ecdh_composite_private_key_t::get_encoded() const
{
    initialized_or_throw();
    rnp::SecureBytes ecdh_key_encoded = ecdh_key_->get_encoded();
    rnp::SecureBytes kyber_key_encoded = kyber_key_->get_encoded();

    ecdh_key_encoded.append(kyber_key_encoded);
    return ecdh_key_encoded;
};

pgp_kyber_ecdh_composite_public_key_t::pgp_kyber_ecdh_composite_public_key_t(
  const uint8_t *key_encoded, size_t key_encoded_len, pgp_pubkey_alg_t pk_alg)
    : pk_alg_(pk_alg)
{
    parse_component_keys(std::vector<uint8_t>(key_encoded, key_encoded + key_encoded_len));
}

pgp_kyber_ecdh_composite_public_key_t::pgp_kyber_ecdh_composite_public_key_t(
  std::vector<uint8_t> const &key_encoded, pgp_pubkey_alg_t pk_alg)
    : pk_alg_(pk_alg)
{
    parse_component_keys(key_encoded);
}

pgp_kyber_ecdh_composite_public_key_t::pgp_kyber_ecdh_composite_public_key_t(
  std::vector<uint8_t> const &ecdh_key_encoded,
  std::vector<uint8_t> const &kyber_key_encoded,
  pgp_pubkey_alg_t            pk_alg)
    : pk_alg_(pk_alg), kyber_key_(kyber_key_encoded, pk_alg_to_kyber_id(pk_alg)),
      ecdh_key_(ecdh_key_encoded, pk_alg_to_curve_id(pk_alg))
{
    if (ecdh_curve_pubkey_size(pk_alg_to_curve_id(pk_alg)) != ecdh_key_encoded.size() ||
        kyber_pubkey_size(pk_alg_to_kyber_id(pk_alg)) != kyber_key_encoded.size()) {
        RNP_LOG("ecdh or kyber key length mismatch");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    is_initialized_ = true;
}

size_t
pgp_kyber_ecdh_composite_public_key_t::encoded_size(pgp_pubkey_alg_t pk_alg)
{
    kyber_parameter_e kyber_param = pk_alg_to_kyber_id(pk_alg);
    pgp_curve_t       curve = pk_alg_to_curve_id(pk_alg);
    return ecdh_curve_pubkey_size(curve) + kyber_pubkey_size(kyber_param);
}

void
pgp_kyber_ecdh_composite_public_key_t::parse_component_keys(std::vector<uint8_t> key_encoded)
{
    if (key_encoded.size() != encoded_size(pk_alg_)) {
        RNP_LOG("ML-KEM composite key format invalid: length mismatch");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }

    kyber_parameter_e kyber_param = pk_alg_to_kyber_id(pk_alg_);
    pgp_curve_t       ecdh_curve = pk_alg_to_curve_id(pk_alg_);
    size_t            split_at = ecdh_curve_pubkey_size(pk_alg_to_curve_id(pk_alg_));

    kyber_key_ = pgp_kyber_public_key_t(
      key_encoded.data() + split_at, key_encoded.size() - split_at, kyber_param);
    ecdh_key_ = ecdh_kem_public_key_t(key_encoded.data(), split_at, ecdh_curve);

    is_initialized_ = true;
}

rnp_result_t
pgp_kyber_ecdh_composite_public_key_t::encrypt(rnp::RNG *                  rng,
                                               pgp_kyber_ecdh_encrypted_t *out,
                                               const uint8_t *             session_key,
                                               size_t session_key_len) const
{
    initialized_or_throw();

    rnp_result_t         res;
    std::vector<uint8_t> ecdh_ciphertext;
    std::vector<uint8_t> ecdh_keyshare;

    if ((session_key_len % 8) != 0) {
        RNP_LOG("AES key wrap requires a multiple of 8 octets as input key");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    // Compute (eccCipherText, eccKeyShare) := eccKem.encap(eccPublicKey)
    res = ecdh_key_.encapsulate(rng, ecdh_ciphertext, ecdh_keyshare);
    if (res) {
        RNP_LOG("error when encapsulating with ECDH");
        return res;
    }

    // Compute (kyberCipherText, kyberKeyShare) := kyberKem.encap(kyberPublicKey)
    kyber_encap_result_t kyber_encap = kyber_key_.encapsulate(rng);

    // Compute KEK
    std::vector<uint8_t> kek_vec = rnp::PqcKemCombiner::compute(kyber_encap.symmetric_key,
                                                                ecdh_keyshare,
                                                                ecdh_ciphertext,
                                                                ecdh_key_.get_encoded(),
                                                                pk_alg());
#if defined(CRYPTO_BACKEND_BOTAN)
    /* Compute C := AESKeyWrap(KEK, sessionKey) with AES-256 as per [RFC3394],
     * including the 64 bit integrity check */
    {
        char name[AESKW_ALG_NAME_LEN];
        snprintf(name, sizeof(name), "AES-%zu", 8 * kek_vec.size());
        out->wrapped_sesskey.assign(session_key_len + 8, 0);
        size_t wrapped_len = out->wrapped_sesskey.size();
        if (botan_nist_kw_enc(name,
                              0,
                              session_key,
                              session_key_len,
                              kek_vec.data(),
                              kek_vec.size(),
                              out->wrapped_sesskey.data(),
                              &wrapped_len)) {
            RNP_LOG("Keywrap failed");
            return RNP_ERROR_ENCRYPT_FAILED;
        }
        out->wrapped_sesskey.resize(wrapped_len);
    }
#elif defined(CRYPTO_BACKEND_OPENSSL)
    // Compute C := AESKeyWrap(KEK, sessionKey) with AES-256 as per [RFC3394]
    {
        rnp::ossl::evp::CipherCtx wctx(EVP_CIPHER_CTX_new());
        if (!wctx) {
            return RNP_ERROR_ENCRYPT_FAILED;
        }
        EVP_CIPHER_CTX_set_flags(wctx.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        if (EVP_EncryptInit_ex(wctx.get(), EVP_aes_256_wrap(), NULL, kek_vec.data(), NULL) <=
            0) {
            return RNP_ERROR_ENCRYPT_FAILED;
        }
        out->wrapped_sesskey.resize(session_key_len + 8);
        int wrap_len = 0, wrap_final = 0;
        if (EVP_EncryptUpdate(wctx.get(),
                              out->wrapped_sesskey.data(),
                              &wrap_len,
                              session_key,
                              (int) session_key_len) <= 0 ||
            EVP_EncryptFinal_ex(
              wctx.get(), out->wrapped_sesskey.data() + wrap_len, &wrap_final) <= 0) {
            RNP_LOG("Keywrap failed");
            return RNP_ERROR_ENCRYPT_FAILED;
        }
        out->wrapped_sesskey.resize(static_cast<size_t>(wrap_len) +
                                    static_cast<size_t>(wrap_final));
    }
#endif

    out->composite_ciphertext.assign(ecdh_ciphertext.begin(), ecdh_ciphertext.end());
    out->composite_ciphertext.insert(out->composite_ciphertext.end(),
                                     kyber_encap.ciphertext.begin(),
                                     kyber_encap.ciphertext.end());
    return RNP_SUCCESS;
}

std::vector<uint8_t>
pgp_kyber_ecdh_composite_public_key_t::get_encoded() const
{
    initialized_or_throw();
    std::vector<uint8_t> result;
    std::vector<uint8_t> ecdh_key_encoded = ecdh_key_.get_encoded();
    std::vector<uint8_t> kyber_key_encoded = kyber_key_.get_encoded();

    result.insert(result.end(), std::begin(ecdh_key_encoded), std::end(ecdh_key_encoded));
    result.insert(result.end(), std::begin(kyber_key_encoded), std::end(kyber_key_encoded));
    return result;
};

std::vector<uint8_t>
pgp_kyber_ecdh_composite_public_key_t::get_kyber_encoded() const
{
    initialized_or_throw();

    return kyber_key_.get_encoded();
};

std::vector<uint8_t>
pgp_kyber_ecdh_composite_public_key_t::get_ecdh_encoded() const
{
    initialized_or_throw();

    return ecdh_key_.get_encoded();
};

bool
pgp_kyber_ecdh_composite_public_key_t::is_valid(rnp::RNG *rng) const
{
    if (!is_initialized()) {
        return false;
    }
    return (ecdh_key_.is_valid(rng) && kyber_key_.is_valid(rng));
}

bool
pgp_kyber_ecdh_composite_private_key_t::is_valid(rnp::RNG *rng) const
{
    if (!is_initialized()) {
        return false;
    }
    return (ecdh_key_->is_valid(rng) && kyber_key_->is_valid(rng));
}

rnp_result_t
kyber_ecdh_validate_key(rnp::RNG *rng, const pgp_kyber_ecdh_key_t *key, bool secret)
{
    bool valid;

    valid = key->pub.is_valid(rng);
    if (secret) {
        valid = valid && key->priv.is_valid(rng);
    }
    if (!valid) {
        return RNP_ERROR_GENERIC;
    }
    return RNP_SUCCESS;
}
