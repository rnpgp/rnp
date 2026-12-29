/*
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
 *     this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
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

/* Interface between the in-tree PKCS#11 test module and the host test binary.
 * The module implements the Cryptoki entry points for the post-quantum
 * mechanisms (CKM_ML_DSA, CKM_ML_KEM, C_DecapsulateKey) and for the curve
 * key types (CKK_EC_MONTGOMERY, CKK_EC_EDWARDS, CKK_EC). The post-quantum
 * operations are delegated to the host test binary through rnp_test_p11_ops
 * so the module does not link against librnp; the curve operations use the
 * crypto backend the module is built against. */

#ifndef RNP_TEST_PKCS11_MODULE_H_
#define RNP_TEST_PKCS11_MODULE_H_

#include <stddef.h>
#include <stdint.h>

/* Object classes, key types, mechanisms and parameter-set values from
 * PKCS#11 v3.2, matching src/lib/pkcs11.cpp. */
#define RNP_TEST_P11_CKO_PUBLIC_KEY 2UL
#define RNP_TEST_P11_CKO_PRIVATE_KEY 3UL
#define RNP_TEST_P11_CKO_SECRET_KEY 4UL

#define RNP_TEST_P11_CKK_EC 0x00000003UL
#define RNP_TEST_P11_CKK_EC_EDWARDS 0x00000040UL
#define RNP_TEST_P11_CKK_EC_MONTGOMERY 0x00000041UL
#define RNP_TEST_P11_CKK_ML_KEM 0x00000049UL
#define RNP_TEST_P11_CKK_ML_DSA 0x0000004AUL

#define RNP_TEST_P11_CKM_ML_KEM 0x00000017UL
#define RNP_TEST_P11_CKM_ML_DSA 0x0000001DUL
#define RNP_TEST_P11_CKM_ECDSA 0x00001041UL
#define RNP_TEST_P11_CKM_ECDH1_DERIVE 0x00001050UL
#define RNP_TEST_P11_CKM_EDDSA 0x00001057UL

#define RNP_TEST_P11_CKP_ML_DSA_65 2UL
#define RNP_TEST_P11_CKP_ML_DSA_87 3UL
#define RNP_TEST_P11_CKP_ML_KEM_768 2UL
#define RNP_TEST_P11_CKP_ML_KEM_1024 3UL

/* Key kinds accepted by rnp_test_pkcs11_add_key(). The value passed for a key
 * is the raw private material: the RFC 7748 little-endian scalar for X25519
 * and X448 and the 32/57-byte seed for Ed25519 and Ed448. */
enum rnp_test_pkcs11_key_kind {
    RNP_TEST_PKCS11_KEY_X25519 = 1,
    RNP_TEST_PKCS11_KEY_X448 = 2,
    RNP_TEST_PKCS11_KEY_ED25519 = 3,
    RNP_TEST_PKCS11_KEY_ED448 = 4,
};

/* Host cryptographic callbacks. Each returns 0 on success and non-zero on
 * failure (including a too-small output buffer). *out_len is the buffer
 * capacity on input and the produced length on success. */
struct rnp_test_p11_ops {
    int (*sign)(void *               ctx,
                unsigned long        key_type,
                unsigned long        param_set,
                const unsigned char *key,
                size_t               key_len,
                unsigned long        mechanism,
                const unsigned char *data,
                size_t               data_len,
                unsigned char *      sig,
                size_t *             sig_len);
    int (*derive)(void *               ctx,
                  unsigned long        key_type,
                  unsigned long        param_set,
                  const unsigned char *key,
                  size_t               key_len,
                  const unsigned char *peer,
                  size_t               peer_len,
                  unsigned char *      secret,
                  size_t *             secret_len);
    int (*decapsulate)(void *               ctx,
                       unsigned long        key_type,
                       unsigned long        param_set,
                       const unsigned char *key,
                       size_t               key_len,
                       const unsigned char *ciphertext,
                       size_t               ciphertext_len,
                       unsigned char *      secret,
                       size_t *             secret_len);
};

#ifdef __cplusplus
extern "C" {
#endif

/* Post-quantum / generic object interface. */
void rnp_test_p11_set_ops(const struct rnp_test_p11_ops *ops, void *ctx);

void rnp_test_p11_set_pin(const char *pin);

void rnp_test_p11_reset(void);

int rnp_test_p11_add_object(unsigned long        cls,
                            unsigned long        key_type,
                            unsigned long        param_set,
                            const unsigned char *id,
                            size_t               id_len,
                            const char *         label,
                            const unsigned char *value,
                            size_t               value_len);

/* Curve key object interface. */

/* Remove all objects and sessions from the test module. */
int rnp_test_pkcs11_reset(void);

/* Add a private key object with the given label and CKA_ID. Returns 0 on
 * success and -1 on invalid arguments. */
int rnp_test_pkcs11_add_key(const char *   label,
                            const uint8_t *id,
                            size_t         id_len,
                            int            kind,
                            const uint8_t *value,
                            size_t         value_len);

#ifdef __cplusplus
}
#endif

#endif /* RNP_TEST_PKCS11_MODULE_H_ */
