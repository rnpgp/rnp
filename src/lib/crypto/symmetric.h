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

#ifndef RNP_CRYPTO_SYMMETRIC_H
#define RNP_CRYPTO_SYMMETRIC_H

#include <stddef.h>
#include <stdint.h>
#include <repgp/repgp_def.h>
#include "config.h"
#ifdef CRYPTO_BACKEND_OPENSSL
#include <openssl/evp.h>
#include "mem.h"
#endif

/* Nonce sizes, in bytes, for the supported AEAD modes. */
#define PGP_AEAD_EAX_NONCE_LEN 16
#define PGP_AEAD_OCB_NONCE_LEN 15
#define PGP_AEAD_GCM_NONCE_LEN 12

/* Upper bound for an AEAD nonce, or for a nonce/salt field when crypto refresh
 * is enabled. */
#define PGP_AEAD_MAX_NONCE_LEN 16
#ifdef ENABLE_CRYPTO_REFRESH
#define PGP_AEAD_MAX_NONCE_OR_SALT_LEN PGP_SEIPDV2_SALT_LEN
#else
#define PGP_AEAD_MAX_NONCE_OR_SALT_LEN PGP_AEAD_MAX_NONCE_LEN
#endif

/* Authentication tag and associated data limits for AEAD. */
#define PGP_AEAD_EAX_OCB_TAG_LEN 16
#define PGP_AEAD_MAX_TAG_LEN 16
#define PGP_AEAD_MAX_AD_LEN 32

/* Largest key size among the supported symmetric ciphers. */
#define MAX_SYMM_KEY_SIZE 32

/* State of a CFB cipher object. When `remaining` is zero, `iv` holds the
 * feedback block to be encrypted for the next keystream block; while
 * `remaining` is non-zero, `iv` holds the current keystream block, with the
 * already used positions replaced by the feedback bytes. */
struct pgp_crypt_cfb_param_t {
#ifdef CRYPTO_BACKEND_BOTAN
    struct botan_block_cipher_struct *obj;
#endif
#ifdef CRYPTO_BACKEND_OPENSSL
    EVP_CIPHER_CTX *obj;
#endif
    uint8_t iv[PGP_MAX_BLOCK_SIZE];
    size_t  remaining;
};

/* State of an AEAD cipher object. */
struct pgp_crypt_aead_param_t {
#ifdef CRYPTO_BACKEND_BOTAN
    struct botan_cipher_struct *obj;
#endif
#ifdef CRYPTO_BACKEND_OPENSSL
    EVP_CIPHER_CTX *   obj;
    const EVP_CIPHER * cipher;
    rnp::secure_bytes *key;
    /* Associated data may hold a whole public key for v6 secret-key
     * protection, so keep it dynamically sized. */
    rnp::secure_bytes *ad;
    size_t             ad_len;
    size_t             n_len;
#endif
    pgp_aead_alg_t alg;
    bool           decrypt;
    size_t         granularity;
    size_t         taglen;
};

/** Symmetric cipher context, shared by the CFB and AEAD code paths. */
typedef struct pgp_crypt_t {
    union {
        struct pgp_crypt_cfb_param_t cfb;
#if defined(ENABLE_AEAD)
        struct pgp_crypt_aead_param_t aead;
#endif
    };

    pgp_symm_alg_t alg;
    size_t         blocksize;
} pgp_crypt_t;

/* Return the block size and key size in bytes of a symmetric cipher, or 0 if
 * the algorithm is unknown. */
size_t pgp_block_size(pgp_symm_alg_t alg);
size_t pgp_key_size(pgp_symm_alg_t alg);

/* Check whether the available crypto backend supports this symmetric cipher. */
bool pgp_is_sa_supported(int alg, bool silent = false);

/* Check whether the algorithm is one of the AES variants. */
bool pgp_is_sa_aes(pgp_symm_alg_t alg);

/* Return the block size of an initialized cipher context. */
size_t pgp_cipher_block_size(pgp_crypt_t *crypt);

/* Initialize a CFB cipher context. A null iv means an all-zero IV. */
bool pgp_cipher_cfb_start(pgp_crypt_t *  crypt,
                          pgp_symm_alg_t alg,
                          const uint8_t *key,
                          const uint8_t *iv);

/* Release the resources of a CFB cipher context and wipe its state. */
int pgp_cipher_cfb_finish(pgp_crypt_t *crypt);

/* Encrypt or decrypt data in CFB mode. The input and output buffers may be
 * the same. Both functions return 0 on success and non-zero if the backend
 * failed to produce a keystream block. */
int pgp_cipher_cfb_encrypt(pgp_crypt_t *  crypt,
                           uint8_t *      output,
                           const uint8_t *input,
                           size_t         len);
int pgp_cipher_cfb_decrypt(pgp_crypt_t *  crypt,
                           uint8_t *      output,
                           const uint8_t *input,
                           size_t         len);

/* Replace the CFB feedback block, discarding any partially consumed keystream
 * block. */
void pgp_cipher_cfb_resync(pgp_crypt_t *crypt, const uint8_t *buf);

/* Encrypt one block in place using the block cipher of a CFB context.
 * Returns 0 on success. */
int pgp_cipher_encrypt_block(pgp_crypt_t *crypt, uint8_t *block, size_t blsize);

/* Encrypt `nblocks` consecutive blocks in place using the block cipher of a CFB
 * context. `blocks` holds `nblocks * pgp_cipher_block_size(crypt)` bytes.
 * Returns 0 on success. */
int pgp_cipher_encrypt_blocks(pgp_crypt_t *crypt, uint8_t *blocks, size_t nblocks);

#if defined(ENABLE_AEAD)
/* Initialize an AEAD cipher context for encryption or decryption. */
bool pgp_cipher_aead_init(pgp_crypt_t *  crypt,
                          pgp_symm_alg_t ealg,
                          pgp_aead_alg_t aalg,
                          const uint8_t *key,
                          bool           decrypt);

/* Size in bytes of the chunks accepted by pgp_cipher_aead_update(). */
size_t pgp_cipher_aead_granularity(pgp_crypt_t *crypt);
#endif

/* Nonce length and tag length of an AEAD algorithm, or 0 when unknown. */
size_t pgp_cipher_aead_nonce_len(pgp_aead_alg_t aalg);
size_t pgp_cipher_aead_tag_len(pgp_aead_alg_t aalg);

/* Default AEAD algorithm of this build: OCB if available, then GCM, EAX, or
 * PGP_AEAD_NONE. */
pgp_aead_alg_t pgp_cipher_aead_default(void);

#if defined(ENABLE_AEAD)
/* Provide the associated data for the next message. */
bool pgp_cipher_aead_set_ad(pgp_crypt_t *crypt, const uint8_t *ad, size_t len);

/* Start a message with the given nonce. */
bool pgp_cipher_aead_start(pgp_crypt_t *crypt, const uint8_t *nonce, size_t len);

/* Process a non-final chunk. Its size must be a multiple of the update
 * granularity. `read` receives the number of bytes consumed. */
bool pgp_cipher_aead_update(
  pgp_crypt_t &crypt, uint8_t *output, const uint8_t *input, size_t len, size_t &read);

/* Process the final chunk. For decryption the input must end with the
 * authentication tag; for encryption the output receives the generated tag. */
bool pgp_cipher_aead_finish(pgp_crypt_t *  crypt,
                            uint8_t *      output,
                            const uint8_t *input,
                            size_t         len);

/* Reset the AEAD context after a completed message. */
void pgp_cipher_aead_reset(pgp_crypt_t *crypt);

/* Destroy the AEAD context and wipe its state. */
void pgp_cipher_aead_destroy(pgp_crypt_t *crypt);

/* Derive the nonce of a chunk from the message IV and the chunk index.
 * Returns the nonce length, or 0 for an unknown algorithm. */
size_t pgp_cipher_aead_nonce(pgp_aead_alg_t aalg,
                             const uint8_t *iv,
                             uint8_t *      nonce,
                             size_t         index);
#endif // ENABLE_AEAD

#endif // RNP_CRYPTO_SYMMETRIC_H
