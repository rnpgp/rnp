/*
 * Copyright (c) 2017-2026, Ribose Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "config.h"
#include "defaults.h"
#include "symmetric.h"

#include <algorithm>
#include <cstring>

void
pgp_cipher_cfb_resync(pgp_crypt_t *crypt, const uint8_t *buf)
{
    std::memcpy(crypt->cfb.iv, buf, crypt->blocksize);
    crypt->cfb.remaining = 0;
}

size_t
pgp_cipher_block_size(pgp_crypt_t *crypt)
{
    return crypt->blocksize;
}

namespace {

void
cfb_process(pgp_crypt_t *crypt, uint8_t *out, const uint8_t *in, size_t len, bool encrypt)
{
    const size_t blsize = crypt->blocksize;
    if (!blsize) {
        return;
    }

    while (len) {
        if (!crypt->cfb.remaining) {
            pgp_cipher_encrypt_block(crypt, crypt->cfb.iv, blsize);
            crypt->cfb.remaining = blsize;
        }

        const size_t offset = blsize - crypt->cfb.remaining;
        const size_t count = std::min(len, crypt->cfb.remaining);
        if (encrypt) {
            for (size_t i = 0; i < count; i++) {
                const uint8_t cipher_byte = in[i] ^ crypt->cfb.iv[offset + i];
                out[i] = cipher_byte;
                crypt->cfb.iv[offset + i] = cipher_byte;
            }
        } else {
            for (size_t i = 0; i < count; i++) {
                const uint8_t cipher_byte = in[i];
                out[i] = cipher_byte ^ crypt->cfb.iv[offset + i];
                crypt->cfb.iv[offset + i] = cipher_byte;
            }
        }

        in += count;
        out += count;
        len -= count;
        crypt->cfb.remaining -= count;
    }
}

} // namespace

int
pgp_cipher_cfb_encrypt(pgp_crypt_t *crypt, uint8_t *output, const uint8_t *input, size_t len)
{
    cfb_process(crypt, output, input, len, true);
    return 0;
}

int
pgp_cipher_cfb_decrypt(pgp_crypt_t *crypt, uint8_t *output, const uint8_t *input, size_t len)
{
    cfb_process(crypt, output, input, len, false);
    return 0;
}

size_t
pgp_block_size(pgp_symm_alg_t alg)
{
    switch (alg) {
    case PGP_SA_IDEA:
    case PGP_SA_TRIPLEDES:
    case PGP_SA_CAST5:
    case PGP_SA_BLOWFISH:
        return 8;
    case PGP_SA_AES_128:
    case PGP_SA_AES_192:
    case PGP_SA_AES_256:
    case PGP_SA_TWOFISH:
    case PGP_SA_CAMELLIA_128:
    case PGP_SA_CAMELLIA_192:
    case PGP_SA_CAMELLIA_256:
    case PGP_SA_SM4:
        return 16;
    default:
        return 0;
    }
}

size_t
pgp_key_size(pgp_symm_alg_t alg)
{
    static_assert(MAX_SYMM_KEY_SIZE == 32, "MAX_SYMM_KEY_SIZE must match the largest key");

    switch (alg) {
    case PGP_SA_IDEA:
    case PGP_SA_CAST5:
    case PGP_SA_BLOWFISH:
    case PGP_SA_AES_128:
    case PGP_SA_CAMELLIA_128:
    case PGP_SA_SM4:
        return 16;
    case PGP_SA_TRIPLEDES:
    case PGP_SA_AES_192:
    case PGP_SA_CAMELLIA_192:
        return 24;
    case PGP_SA_TWOFISH:
    case PGP_SA_AES_256:
    case PGP_SA_CAMELLIA_256:
        return 32;
    default:
        return 0;
    }
}

bool
pgp_is_sa_aes(pgp_symm_alg_t alg)
{
    return alg == PGP_SA_AES_128 || alg == PGP_SA_AES_192 || alg == PGP_SA_AES_256;
}

#if defined(ENABLE_AEAD)
size_t
pgp_cipher_aead_granularity(pgp_crypt_t *crypt)
{
    return crypt->aead.granularity;
}
#endif

#if defined(ENABLE_AEAD)
namespace {

/* XOR the chunk index, as a big-endian number, into the last `width` bytes of
 * the nonce starting at `offset`. */
void
xor_chunk_index(uint8_t *nonce, size_t offset, size_t width, size_t index)
{
    for (size_t i = offset + width; i-- > offset && index;) {
        nonce[i] ^= static_cast<uint8_t>(index);
        index >>= 8;
    }
}

} // namespace
#endif

size_t
pgp_cipher_aead_nonce_len(pgp_aead_alg_t aalg)
{
    switch (aalg) {
    case PGP_AEAD_EAX:
        return PGP_AEAD_EAX_NONCE_LEN;
    case PGP_AEAD_OCB:
        return PGP_AEAD_OCB_NONCE_LEN;
    case PGP_AEAD_GCM:
        return PGP_AEAD_GCM_NONCE_LEN;
    default:
        return 0;
    }
}

size_t
pgp_cipher_aead_tag_len(pgp_aead_alg_t aalg)
{
    switch (aalg) {
    case PGP_AEAD_EAX:
    case PGP_AEAD_OCB:
    case PGP_AEAD_GCM:
        return PGP_AEAD_EAX_OCB_TAG_LEN;
    default:
        return 0;
    }
}

pgp_aead_alg_t
pgp_cipher_aead_default(void)
{
#if defined(ENABLE_AEAD_OCB)
    return PGP_AEAD_OCB;
#elif defined(ENABLE_AEAD_GCM)
    return PGP_AEAD_GCM;
#elif defined(ENABLE_AEAD_EAX)
    return PGP_AEAD_EAX;
#else
    return PGP_AEAD_NONE;
#endif
}

#if defined(ENABLE_AEAD)
size_t
pgp_cipher_aead_nonce(pgp_aead_alg_t aalg, const uint8_t *iv, uint8_t *nonce, size_t index)
{
    switch (aalg) {
    case PGP_AEAD_EAX:
        /* RFC 4880bis: XOR the chunk index into the last eight octets of the
         * 16-octet IV. */
        std::memcpy(nonce, iv, PGP_AEAD_EAX_NONCE_LEN);
        xor_chunk_index(nonce, PGP_AEAD_EAX_NONCE_LEN - 8, 8, index);
        return PGP_AEAD_EAX_NONCE_LEN;
    case PGP_AEAD_OCB:
        /* The OCB nonce is the 15-octet IV XOR the chunk index. */
        std::memcpy(nonce, iv, PGP_AEAD_OCB_NONCE_LEN);
        xor_chunk_index(nonce, 0, PGP_AEAD_OCB_NONCE_LEN, index);
        return PGP_AEAD_OCB_NONCE_LEN;
    case PGP_AEAD_GCM:
        /* RFC 9580: the rightmost 64 bits of the 12-octet nonce carry the
         * chunk index. */
        std::memcpy(nonce, iv, PGP_AEAD_GCM_NONCE_LEN);
        xor_chunk_index(nonce, PGP_AEAD_GCM_NONCE_LEN - 8, 8, index);
        return PGP_AEAD_GCM_NONCE_LEN;
    default:
        return 0;
    }
}
#endif
