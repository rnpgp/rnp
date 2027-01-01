/*-
 * Copyright (c) 2017-2024 Ribose Inc.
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

#include <string>
#include <cstring>
#include <thread>
#include <system_error>
#include <vector>
#include <botan/ffi.h>
#include "hash_botan.hpp"
#include "botan_utils.hpp"
#include "crypto/rsa.h"
#include "config.h"
#include "utils.h"
#include "thread_guard.hpp"

namespace pgp {
namespace rsa {

#if !defined(RNP_FIPS_MODE)
/* Small primes used to sieve prime candidates before the more expensive primality test. */
static const std::vector<uint32_t> &
small_primes()
{
    constexpr uint32_t                 limit = 16384;
    static const std::vector<uint32_t> primes = []() {
        std::vector<bool>     composite(limit + 1, false);
        std::vector<uint32_t> out;
        for (uint32_t i = 2; i <= limit; i++) {
            if (composite[i]) {
                continue;
            }
            if (i != 2) {
                out.push_back(i);
            }
            if ((uint64_t) i * i <= limit) {
                for (uint64_t j = (uint64_t) i * i; j <= limit; j += i) {
                    composite[j] = true;
                }
            }
        }
        return out;
    }();
    return primes;
}

/* Add 2 to the big-endian candidate. Returns false on overflow past the top byte. */
static bool
candidate_inc2(std::vector<uint8_t> &cand)
{
    size_t   i = cand.size();
    uint32_t carry = 2;
    while (i > 0 && carry) {
        i--;
        uint32_t v = (uint32_t) cand[i] + carry;
        cand[i] = (uint8_t)(v & 0xff);
        carry = v >> 8;
    }
    return carry == 0;
}

/* Generate a random prime of the given size in bits (a multiple of 16, at least 256).
 * Both top bits are set, so the product of two such primes has exactly twice the size in
 * bits. Candidates are sieved with the small primes; the survivors are tested with the
 * Botan primality test (the backend's routine). */
static bool
generate_prime(rnp::RNG &rng, size_t bits, rnp::bn &out)
{
    if ((bits < 256) || (bits % 16)) {
        return false;
    }
    const auto &          primes = small_primes();
    const size_t          nbytes = bits / 8;
    std::vector<uint8_t>  cand(nbytes);
    std::vector<uint16_t> residues(primes.size());

    auto init_candidate = [&]() {
        rng.get(cand.data(), cand.size());
        /* the two top bits and the lowest bit are set */
        cand[0] |= 0xC0;
        cand[nbytes - 1] |= 1;
        for (size_t i = 0; i < primes.size(); i++) {
            uint32_t p = primes[i];
            uint32_t r = 0;
            for (auto b : cand) {
                r = (r * 256 + b) % p;
            }
            residues[i] = (uint16_t) r;
        }
    };

    init_candidate();
    for (size_t tested = 0; tested < 1000000; tested++) {
        bool divisible = false;
        for (size_t i = 0; i < primes.size(); i++) {
            if (!residues[i]) {
                divisible = true;
                break;
            }
        }
        if (!divisible) {
            if (botan_mp_from_bin(out.get(), cand.data(), cand.size())) {
                return false;
            }
            int prime = botan_mp_is_prime(out.get(), rng.handle(), 128);
            if (prime < 0) {
                return false;
            }
            if (prime == 1) {
                return true;
            }
        }
        if (!candidate_inc2(cand)) {
            init_candidate();
            continue;
        }
        for (size_t i = 0; i < primes.size(); i++) {
            uint32_t r = (uint32_t) residues[i] + 2;
            if (r >= primes[i]) {
                r -= primes[i];
            }
            residues[i] = (uint16_t) r;
        }
    }
    return false;
}

/* Prototype of the concurrent RSA key generation (issue #2837): the two primes are searched
 * on worker threads with the Botan RNG and primality test, with the same key construction
 * and validation as the serial path. FIPS builds use the backend's approved serial path. */
static bool
parallel_keygen(rnp::RNG &rng, size_t numbits, rnp::botan::Privkey &key) noexcept
{
    try {
        if ((numbits < 2048) || (numbits % 16) || (std::thread::hardware_concurrency() == 1)) {
            return false;
        }
        rnp::bn e;
        rnp::bn p;
        rnp::bn q;
        if (!e || !p || !q || botan_mp_set_from_int(e.get(), 65537)) {
            return false;
        }
        /* initialize the RNG before both workers share it */
        if (!rng.handle()) {
            return false;
        }
        bool p_ok = false;
        bool q_ok = false;
        auto find_p = [&]() {
            try {
                p_ok = generate_prime(rng, numbits / 2, p);
            } catch (const std::exception &) {
                p_ok = false;
            }
        };
        auto find_q = [&]() {
            try {
                q_ok = generate_prime(rng, numbits / 2, q);
            } catch (const std::exception &) {
                q_ok = false;
            }
        };
        {
            std::thread tp;
            std::thread tq;
            /* the guards join any worker which was started before a thread
             * creation failure, as well as on an exception during key building */
            rnp::ThreadJoinGuard join_p(tp);
            rnp::ThreadJoinGuard join_q(tq);
            try {
                tp = std::thread(find_p);
                tq = std::thread(find_q);
            } catch (const std::system_error &) {
                /* threads are unavailable: fall back to the serial path */
            }
        }
        if (!p_ok || !q_ok) {
            return false;
        }
        int cmp = 0;
        if (botan_mp_cmp(&cmp, p.get(), q.get()) || !cmp) {
            return false;
        }
        if (cmp > 0) {
            botan_mp_swap(p.get(), q.get());
        }
        /* p and q are reversed from normal usage in PGP */
        if (botan_privkey_load_rsa(&key.get(), q.get(), p.get(), e.get())) {
            return false;
        }
        return !botan_privkey_check_key(key.get(), rng.handle(), 1);
    } catch (const std::exception &e) {
        RNP_LOG("concurrent RSA key generation failed: %s", e.what());
        return false;
    }
}
#endif

static bool
load_public_key(rnp::botan::Pubkey &bkey, const Key &key)
{
    rnp::bn n(key.n);
    rnp::bn e(key.e);

    if (!n || !e) {
        RNP_LOG("out of memory");
        return false;
    }
    return !botan_pubkey_load_rsa(&bkey.get(), n.get(), e.get());
}

static bool
load_secret_key(rnp::botan::Privkey &bkey, const Key &key)
{
    rnp::bn p(key.p);
    rnp::bn q(key.q);
    rnp::bn e(key.e);

    if (!p || !q || !e) {
        RNP_LOG("out of memory");
        return false;
    }
    /* p and q are reversed from normal usage in PGP */
    return !botan_privkey_load_rsa(&bkey.get(), q.get(), p.get(), e.get());
}

rnp_result_t
Key::validate(rnp::RNG &rng, bool secret) const noexcept
{
    /* load and check public key part */
    rnp::botan::Pubkey pkey;
    if (!load_public_key(pkey, *this) || botan_pubkey_check_key(pkey.get(), rng.handle(), 0)) {
        return RNP_ERROR_GENERIC;
    }

    if (!secret) {
        return RNP_SUCCESS;
    }

    /* load and check secret key part */
    rnp::botan::Privkey skey;
    if (!load_secret_key(skey, *this) ||
        botan_privkey_check_key(skey.get(), rng.handle(), 0)) {
        return RNP_ERROR_GENERIC;
    }
    /* Botan loads the private key from p, q and e only, so verify that the
     * public modulus in the packet matches p * q. */
    rnp::bn bn(n), bp(p), bq(q), product;
    int     cmp = 0;
    if (!bn || !bp || !bq || !product || botan_mp_mul(product.get(), bp.get(), bq.get()) ||
        botan_mp_cmp(&cmp, product.get(), bn.get()) || cmp) {
        RNP_LOG("RSA public modulus does not match the secret key");
        return RNP_ERROR_GENERIC;
    }
    return RNP_SUCCESS;
}

rnp_result_t
Key::encrypt_pkcs1(rnp::RNG &rng, Encrypted &out, const rnp::secure_bytes &in) const noexcept
{
    rnp::botan::Pubkey rsa_key;
    if (!load_public_key(rsa_key, *this)) {
        RNP_LOG("failed to load key");
        return RNP_ERROR_OUT_OF_MEMORY;
    }

    out.m.resize(n.size());
    size_t                  mlen = out.m.size();
    rnp::botan::op::Encrypt enc_op;
    if (botan_pk_op_encrypt_create(&enc_op.get(), rsa_key.get(), "PKCS1v15", 0) ||
        botan_pk_op_encrypt(
          enc_op.get(), rng.handle(), out.m.data(), &mlen, in.data(), in.size())) {
        out.m.resize(0);
        return RNP_ERROR_GENERIC;
    }
    out.m.resize(mlen);
    return RNP_SUCCESS;
}

rnp_result_t
Key::verify_pkcs1(const Signature &        sig,
                  pgp_hash_alg_t           hash_alg,
                  const rnp::secure_bytes &hash) const noexcept
{
    rnp::botan::Pubkey rsa_key;
    if (!load_public_key(rsa_key, *this)) {
        RNP_LOG("failed to load key");
        return RNP_ERROR_OUT_OF_MEMORY;
    }

    /* Canonical Botan name for PKCS#1 v1.5 signatures over an externally
     * computed hash. The EMSA-PKCS1-v1_5 alias used before is deprecated in
     * Botan 3 and expected to be removed in Botan 4; PKCS1v15 has been
     * accepted since Botan 2.14. */
    char pad[64] = {0};
    snprintf(pad, sizeof(pad), "PKCS1v15(Raw,%s)", rnp::Hash_Botan::name_backend(hash_alg));

    rnp::botan::op::Verify verify_op;
    if (botan_pk_op_verify_create(&verify_op.get(), rsa_key.get(), pad, 0) ||
        botan_pk_op_verify_update(verify_op.get(), hash.data(), hash.size())) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    if (sig.s.size() < n.size()) {
        /* Botan 3.13+ requires signature to be exactly the length of the modulus, while
         * OpenPGP MPIs have leading zero bytes stripped. */
        rnp::secure_bytes padded(n.size() - sig.s.size(), 0);
        padded.insert(padded.end(), sig.s.data(), sig.s.data() + sig.s.size());
        if (botan_pk_op_verify_finish(verify_op.get(), padded.data(), padded.size())) {
            return RNP_ERROR_SIGNATURE_INVALID;
        }
        return RNP_SUCCESS;
    }
    if (botan_pk_op_verify_finish(verify_op.get(), sig.s.data(), sig.s.size())) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    return RNP_SUCCESS;
}

rnp_result_t
Key::sign_pkcs1(rnp::RNG &               rng,
                Signature &              sig,
                pgp_hash_alg_t           hash_alg,
                const rnp::secure_bytes &hash) const noexcept
{
    if (!q.size()) {
        RNP_LOG("private key not set");
        return RNP_ERROR_GENERIC;
    }

    rnp::botan::Privkey rsa_key;
    if (!load_secret_key(rsa_key, *this)) {
        RNP_LOG("failed to load key");
        return RNP_ERROR_OUT_OF_MEMORY;
    }

    /* See verify_pkcs1(): PKCS1v15 is the non-deprecated spelling. */
    char pad[64] = {0};
    snprintf(pad, sizeof(pad), "PKCS1v15(Raw,%s)", rnp::Hash_Botan::name_backend(hash_alg));

    sig.s.resize(n.size());
    size_t               slen = sig.s.size();
    rnp::botan::op::Sign sign_op;
    if (botan_pk_op_sign_create(&sign_op.get(), rsa_key.get(), pad, 0) ||
        botan_pk_op_sign_update(sign_op.get(), hash.data(), hash.size()) ||
        botan_pk_op_sign_finish(sign_op.get(), rng.handle(), sig.s.data(), &slen)) {
        sig.s.resize(0);
        return RNP_ERROR_GENERIC;
    }
    sig.s.resize(slen);
    return RNP_SUCCESS;
}

rnp_result_t
Key::decrypt_pkcs1(rnp::RNG &rng, rnp::secure_bytes &out, const Encrypted &in) const noexcept
{
    if (!q.size()) {
        RNP_LOG("private key not set");
        return RNP_ERROR_GENERIC;
    }

    rnp::botan::Privkey rsa_key;
    if (!load_secret_key(rsa_key, *this)) {
        RNP_LOG("failed to load key");
        return RNP_ERROR_OUT_OF_MEMORY;
    }

    rnp::botan::op::Decrypt decrypt_op;
    if (botan_pk_op_decrypt_create(&decrypt_op.get(), rsa_key.get(), "PKCS1v15", 0)) {
        return RNP_ERROR_GENERIC;
    }
    /* Skip leading zeroes if any as Botan3 doesn't like m.len > n.len */
    size_t skip = 0;
    while ((in.m.size() - skip > n.size()) && !in.m[skip]) {
        skip++;
    }
    rnp::secure_bytes enc;
    if (in.m.size() - skip < n.size()) {
        /* Botan 3.13+ requires ciphertext to be exactly the length of the modulus, while
         * OpenPGP MPIs have leading zero bytes stripped. */
        enc.assign(n.size() - (in.m.size() - skip), 0);
        enc.insert(enc.end(), in.m.data() + skip, in.m.data() + in.m.size());
    } else {
        enc.assign(in.m.data() + skip, in.m.data() + in.m.size());
    }
    out.resize(n.size());
    size_t out_len = out.size();
    if (botan_pk_op_decrypt(decrypt_op.get(), out.data(), &out_len, enc.data(), enc.size())) {
        RNP_LOG("Decryption failed");
        out.resize(0);
        return RNP_ERROR_GENERIC;
    }
    out.resize(out_len);
    return RNP_SUCCESS;
}

rnp_result_t
Key::generate(rnp::RNG &rng, size_t numbits) noexcept
{
    if ((numbits < 1024) || (numbits > PGP_MPINT_BITS)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    rnp::bn bn;
    rnp::bn be;
    rnp::bn bp;
    rnp::bn bq;
    rnp::bn bd;
    rnp::bn bu;
    if (!bn || !be || !bp || !bq || !bd || !bu) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }

    rnp::botan::Privkey rsa_key;
    bool                generated = false;
#if !defined(RNP_FIPS_MODE)
    generated = parallel_keygen(rng, numbits, rsa_key);
#endif
    if (!generated &&
        (botan_privkey_create(
           &rsa_key.get(), "RSA", std::to_string(numbits).c_str(), rng.handle()) ||
         botan_privkey_check_key(rsa_key.get(), rng.handle(), 1))) {
        return RNP_ERROR_GENERIC;
    }

    if (botan_privkey_get_field(bn.get(), rsa_key.get(), "n") ||
        botan_privkey_get_field(be.get(), rsa_key.get(), "e") ||
        botan_privkey_get_field(bd.get(), rsa_key.get(), "d") ||
        botan_privkey_get_field(bp.get(), rsa_key.get(), "p") ||
        botan_privkey_get_field(bq.get(), rsa_key.get(), "q")) {
        return RNP_ERROR_GENERIC;
    }

    /* RFC 4880, 5.5.3 tells that p < q. GnuPG relies on this. */
    int cmp = 0;
    (void) botan_mp_cmp(&cmp, bp.get(), bq.get());
    if (cmp > 0) {
        (void) botan_mp_swap(bp.get(), bq.get());
    }

    if (botan_mp_mod_inverse(bu.get(), bp.get(), bq.get()) != 0) {
        RNP_LOG("Error computing RSA u param");
        return RNP_ERROR_BAD_STATE;
    }

    bn.mpi(n);
    be.mpi(e);
    bp.mpi(p);
    bq.mpi(q);
    bd.mpi(d);
    bu.mpi(u);
    return RNP_SUCCESS;
}

bool
card_crt_params(const Key &key, mpi &iqmp, mpi &dmp1, mpi &dmq1)
{
    rnp::bn bp(key.p);
    rnp::bn bq(key.q);
    rnp::bn bd(key.d);
    rnp::bn biqmp;
    rnp::bn bquot;
    rnp::bn bdmp1;
    rnp::bn bdmq1;
    rnp::bn bpm1;
    rnp::bn bqm1;
    if (!bp || !bq || !bd || !biqmp || !bquot || !bdmp1 || !bdmq1 || !bpm1 || !bqm1) {
        return false;
    }
    if (botan_mp_mod_inverse(biqmp.get(), bq.get(), bp.get()) ||
        botan_mp_sub_u32(bpm1.get(), bp.get(), 1) ||
        botan_mp_sub_u32(bqm1.get(), bq.get(), 1) ||
        botan_mp_div(bquot.get(), bdmp1.get(), bd.get(), bpm1.get()) ||
        botan_mp_div(bquot.get(), bdmq1.get(), bd.get(), bqm1.get())) {
        return false;
    }
    return biqmp.mpi(iqmp) && bdmp1.mpi(dmp1) && bdmq1.mpi(dmq1);
}

} // namespace rsa
} // namespace pgp
