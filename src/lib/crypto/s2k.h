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

#ifndef RNP_S2K_H_
#define RNP_S2K_H_

#include <cstdint>
#include <rnp/rnp_def.h>
#include "repgp/repgp_def.h"

typedef struct pgp_s2k_t pgp_s2k_t;

#if defined(ENABLE_CRYPTO_REFRESH)
int pgp_s2k_argon2(uint8_t *      out,
                   size_t         output_len,
                   const char *   password,
                   const uint8_t *salt,
                   uint8_t        t,
                   uint8_t        p,
                   uint8_t        encoded_m);

/** @brief Encode the Argon2 memory parameter for the on-wire representation
 *  (RFC 9580): log2 of the memory size in KiB.
 *  @param m_kib memory size in KiB, must be a power of 2 (larger values are
 *  rounded down to the nearest power of 2)
 *  @return encoded m value
 */
uint8_t pgp_s2k_argon2_encode_m(size_t m_kib);

/** @brief Check whether Argon2 parameters are usable for key derivation:
 *  t and p must be non-zero and no greater than PGP_S2K_ARGON2_MAX_T /
 *  PGP_S2K_ARGON2_MAX_P, encoded_m must be between 3 + ceil(log2(p))
 *  (memory of at least 8 * p KiB) and PGP_S2K_ARGON2_MAX_M.
 *  @return true if parameters are valid, false otherwise
 */
bool pgp_s2k_argon2_params_valid(uint8_t t, uint8_t p, uint8_t encoded_m);

/** @brief Default Argon2 parameters used by rnp for v6 secret key protection:
 *  the second recommended Argon2id parameter set (RFC 9106, section 4):
 *  t=3, p=4, m=2^16 (64 MiB), reasonably fast and memory-friendly. */
#define PGP_S2K_ARGON2_DEFAULT_T 3
#define PGP_S2K_ARGON2_DEFAULT_P 4
#define PGP_S2K_ARGON2_DEFAULT_M 16

/** @brief Maximum accepted on-wire Argon2 memory exponent. 21 is 2^21 KiB
 *  (2 GiB), the first recommended Argon2id parameter set of RFC 9106. The
 *  wire field can encode up to 31 (2 TiB); values above this bound are not
 *  used by standard parameter sets and would let an untrusted SKESK or
 *  secret-key packet request an excessive allocation during derivation. */
#define PGP_S2K_ARGON2_MAX_M 21

/** @brief Maximum accepted Argon2 time and parallelism parameters. The RFC
 *  9106 recommended sets use t = 1 or 3 and p = 4; the wire fields allow 255,
 *  which would let an untrusted SKESK request an excessive CPU workload. */
#define PGP_S2K_ARGON2_MAX_T 16
#define PGP_S2K_ARGON2_MAX_P 16
#endif

int pgp_s2k_iterated(pgp_hash_alg_t alg,
                     uint8_t *      out,
                     size_t         output_len,
                     const char *   password,
                     const uint8_t *salt,
                     size_t         iterations);

size_t pgp_s2k_decode_iterations(uint8_t encoded_iter);

uint8_t pgp_s2k_encode_iterations(size_t iterations);

// Round iterations to nearest representable value
size_t pgp_s2k_round_iterations(size_t iterations);

size_t pgp_s2k_compute_iters(pgp_hash_alg_t alg, size_t desired_msec, size_t trial_msec);

/** @brief Derive key from password using the information stored in s2k structure
 *  @param s2k pointer to s2k structure, filled according to RFC 4880.
 *  Iterations field may contain encoded ( < 256) or decoded ( > 256) value.
 *  @param password NULL-terminated password
 *  @param key buffer to store the derived key, must have at least keysize bytes
 *  @param keysize number of bytes in the key.
 *  @return true on success or false otherwise
 */
bool pgp_s2k_derive_key(pgp_s2k_t *s2k, const char *password, uint8_t *key, int keysize);

#endif
