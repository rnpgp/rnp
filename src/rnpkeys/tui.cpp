/*
 * Copyright (c) 2017-2020, [Ribose Inc](https://www.ribose.com).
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

#include <algorithm>
#ifdef _MSC_VER
#include "uniwin.h"
#else
#include <unistd.h>
#endif
#include <errno.h>
#include <iterator>
#include "config.h"
#include "rnp/rnpcfg.h"
#include "rnpkeys.h"
#include "defaults.h"
#include "file-utils.h"
#include "logging.h"

#define MAX_INPUT_ATTEMPTS 5

/* -----------------------------------------------------------------------------
 * @brief   Reads input from file pointer and converts it securelly to ints
 *          Partially based on ERR34-C from SEI CERT C Coding Standard
 *
 * @param   fp          pointer to opened pipe
 * @param   result[out] result read from file pointer and converted to int
 *
 * @returns true and value in result if integer was parsed correctly,
 *          otherwise false
 *
-------------------------------------------------------------------------------- */
static bool
rnp_secure_get_long_from_fd(FILE *fp, long &result, bool allow_empty = true)
{
    char buff[BUFSIZ];
    if (!fgets(buff, sizeof(buff), fp)) {
        RNP_LOG("EOF or read error");
        return false;
    }

    errno = 0;
    char *end_ptr = NULL;
    long  num_long = strtol(buff, &end_ptr, 10);
    if (ERANGE == errno) {
        RNP_LOG("Number out of range");
        return false;
    }
    if (end_ptr == buff) {
        return allow_empty;
    }
    if ('\n' != *end_ptr && '\0' != *end_ptr) {
        RNP_LOG("Unexpected end of line");
        return false;
    }

    result = num_long;
    return true;
}

static bool
check_attempts(int &attempts)
{
    if (attempts >= MAX_INPUT_ATTEMPTS) {
        printf("Too many attempts. Aborting.\n");
        return false;
    }
    attempts++;
    return true;
}

static bool
is_rsa_keysize_supported(uint32_t keysize)
{
    int min = rnp::registry::keygen_min_bits(PGP_PKA_RSA);
    int max = rnp::registry::keygen_max_bits(PGP_PKA_RSA);
    return ((int) keysize >= min) && ((int) keysize <= max) && !(keysize % 8);
}

static const char *
ask_curve_name(FILE *input_fp)
{
    std::vector<const char *> curves;
    static const char *const  known_curves[] = {
      "NIST P-256",
      "NIST P-384",
      "NIST P-521",
      "brainpoolP256r1",
      "brainpoolP384r1",
      "brainpoolP512r1",
      "secp256k1",
    };
    const size_t curvenum = sizeof(known_curves) / sizeof(*known_curves);

    try {
        std::copy_if(known_curves,
                     known_curves + curvenum,
                     std::back_inserter(curves),
                     [](const char *curve) {
                         bool supported = false;
                         return !rnp_supports_feature(RNP_FEATURE_CURVE, curve, &supported) &&
                                supported;
                     });
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return NULL;
    }
    const size_t ccount = curves.size();
    if (!ccount) {
        return NULL;
    }
    bool        ok = false;
    const char *result = NULL;
    int         attempts = 0;
    do {
        if (!check_attempts(attempts)) {
            return NULL;
        }
        printf("Please select which elliptic curve you want:\n");
        for (size_t i = 0; i < ccount; i++) {
            printf("\t(%zu) %s\n", i + 1, curves[i]);
        }
        printf("(default %s)> ", DEFAULT_CURVE);
        long val = 0;
        ok = rnp_secure_get_long_from_fd(input_fp, val) && (val > 0) && (val <= (long) ccount);
        if (ok) {
            result = curves[val - 1];
        }
    } while (!ok);

    return result;
}

static long
ask_rsa_bitlen(FILE *input_fp)
{
    long result = 0;
    int  attempts = 0;
    do {
        result = DEFAULT_RSA_NUMBITS;
        if (!check_attempts(attempts)) {
            return -1;
        }
        printf("Please provide bit length of the key (between %d and %d):\n(default %d)> ",
               rnp::registry::keygen_min_bits(PGP_PKA_RSA),
               rnp::registry::keygen_max_bits(PGP_PKA_RSA),
               DEFAULT_RSA_NUMBITS);
    } while (!rnp_secure_get_long_from_fd(input_fp, result) ||
             !is_rsa_keysize_supported(result));
    return result;
}

static long
ask_elgamal_bitlen(FILE *input_fp)
{
    int attempts = 0;
    do {
        long result = DEFAULT_ELGAMAL_NUMBITS;
        if (!check_attempts(attempts)) {
            return -1;
        }
        printf(
          "Please provide bit length of the ElGamal key (between %d and %d):\n(default %d) > ",
          ELGAMAL_MIN_P_BITLEN,
          ELGAMAL_MAX_P_BITLEN,
          DEFAULT_ELGAMAL_NUMBITS);
        if (!rnp_secure_get_long_from_fd(input_fp, result)) {
            continue;
        }
        if ((result >= ELGAMAL_MIN_P_BITLEN) && (result <= ELGAMAL_MAX_P_BITLEN)) {
            // round up to multiple of 32
            result = ((result + 31) / 32) * 32;
            printf("Bitlen of the key will be %lu\n", result);
            return result;
        }
    } while (1);
    return -1;
}

static long
ask_dsa_bitlen(FILE *input_fp)
{
    int attempts = 0;
    do {
        if (!check_attempts(attempts)) {
            return -1;
        }
        printf(
          "Please provide bit length of the DSA key (between %d and %d):\n(default %d) > ",
          DSA_MIN_P_BITLEN,
          DSA_MAX_P_BITLEN,
          DSA_DEFAULT_P_BITLEN);
        long result = DSA_DEFAULT_P_BITLEN;
        if (!rnp_secure_get_long_from_fd(input_fp, result)) {
            continue;
        }
        if ((result >= DSA_MIN_P_BITLEN) && (result <= DSA_MAX_P_BITLEN)) {
            // round up to multiple of 64
            result = ((result + 63) / 64) * 64;
            printf("Bitlen of the key will be %lu\n", result);
            return result;
        }
    } while (1);

    return -1;
}

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
static long
ask_psk_bitlen(FILE *input_fp)
{
    int attempts = 0;
    do {
        if (!check_attempts(attempts)) {
            return -1;
        }
        printf("Please provide the size of the persistent symmetric key (128, 192 or 256):\n"
               "(default 256) > ");
        long result = 256;
        if (!rnp_secure_get_long_from_fd(input_fp, result)) {
            continue;
        }
        if ((result == 128) || (result == 192) || (result == 256)) {
            return result;
        }
    } while (1);

    return -1;
}
#endif

static bool
rnpkeys_ask_generate_params(rnp_cfg &cfg, FILE *input_fp)
{
    long option = 0;
    int  attempts = 0;
    do {
        if (!check_attempts(attempts)) {
            return false;
        }
        printf(
          "Please select what kind of key you want:\n"
          "\t(1)  RSA (Encrypt or Sign)\n"
          "\t(16) DSA + ElGamal\n"
          "\t(17) DSA + RSA\n"
          "\t(18) ECDSA (sign only)\n"
          "\t(19) ECDSA + ECDH\n"
          "\t(20) EDDSA (sign only)\n"
#if defined(ENABLE_CRYPTO_REFRESH)
          "\t(21) EDDSA + ECDH (v6 key) \n"
          "\t(22) EDDSA + ECDH (v4 key) \n"
#else
          "\t(22) EDDSA + ECDH\n"
#endif
#if defined(ENABLE_CRYPTO_REFRESH)
          "\t(23) ED25519 + X25519 (v6 key) \n"
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
          "\t(24) Ed25519 + X25519 + (ML-KEM-768 + X25519)\n"
          "\t(25) (ML-DSA-65 + Ed25519) + (ML-KEM-768 + X25519)\n"
          "\t(26) (ML-DSA-87 + Ed448) + (ML-KEM-1024 + X448)\n"
          "\t(27) (ML-DSA-65 + ECDSA-NIST-P-384) + (ML-KEM-768 + ECDH-NIST-P-384)\n"
          "\t(28) (ML-DSA-87 + ECDSA-NIST-P-521) + (ML-KEM-1024 + ECDH-NIST-P-521)\n"
          "\t(29) (ML-DSA-65 + ECDSA-brainpoolP384r1) + (ML-KEM-768 + ECDH-brainpoolP384r1)\n"
          "\t(30) (ML-DSA-87 + ECDSA-brainpoolP512r1) + (ML-KEM-1024 + ECDH-brainpoolP512r1)\n"
          "\t(31) SLH-DSA-SHAKE-128f + (ML-KEM-768 + X25519)\n"
          "\t(32) SLH-DSA-SHAKE-128s + (ML-KEM-768 + X25519)\n"
          "\t(33) SLH-DSA-SHAKE-256s + (ML-KEM-1024 + ECDH-NIST-P-521)\n"
#endif
#if defined(ENABLE_PQC)
          "\t(34) EDDSA + ECDH + (ML-KEM-768 + X25519)\n"
#endif
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
          "\t(40) Persistent Symmetric Key\n"
#endif
          "\t(99) SM2\n"
          "> ");
        if (!rnp_secure_get_long_from_fd(input_fp, option, false)) {
            option = 0;
            continue;
        }
        switch (option) {
        case 1: {
            int bits = ask_rsa_bitlen(input_fp);
            if (bits < 0) {
                return false;
            }
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_RSA);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_RSA);
            cfg.set_int(CFG_KG_PRIMARY_BITS, bits);
            cfg.set_int(CFG_KG_SUBKEY_BITS, bits);
            break;
        }
        case 16: {
            int bits = ask_dsa_bitlen(input_fp);
            if (bits < 0) {
                return false;
            }
            int subbits = ask_elgamal_bitlen(input_fp);
            if (subbits < 0) {
                return false;
            }
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_DSA);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_ELGAMAL);
            cfg.set_int(CFG_KG_PRIMARY_BITS, bits);
            cfg.set_int(CFG_KG_SUBKEY_BITS, subbits);
            break;
        }
        case 17: {
            int bits = ask_dsa_bitlen(input_fp);
            if (bits < 0) {
                return false;
            }
            int subbits = ask_rsa_bitlen(input_fp);
            if (subbits < 0) {
                return false;
            }
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_DSA);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_RSA);
            cfg.set_int(CFG_KG_PRIMARY_BITS, bits);
            cfg.set_int(CFG_KG_SUBKEY_BITS, subbits);
            break;
        }
        case 18: {
            const char *curve = ask_curve_name(input_fp);
            if (!curve) {
                return false;
            }
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_ECDSA);
            cfg.set_str(CFG_KG_PRIMARY_CURVE, curve);
            break;
        }
        case 19: {
            const char *curve = ask_curve_name(input_fp);
            if (!curve) {
                return false;
            }
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_ECDSA);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_ECDH);
            cfg.set_str(CFG_KG_PRIMARY_CURVE, curve);
            cfg.set_str(CFG_KG_SUBKEY_CURVE, curve);
            break;
        }
        case 20: {
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_EDDSA);
            break;
        }
#if defined(ENABLE_CRYPTO_REFRESH)
        case 21: {
            cfg.set_str(CFG_KG_V6_KEY, "true");
            FALLTHROUGH_STATEMENT;
        }
#endif
        case 22: {
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_EDDSA);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_ECDH);
            cfg.set_str(CFG_KG_SUBKEY_CURVE, "Curve25519");
            break;
        }
#if defined(ENABLE_CRYPTO_REFRESH)
        case 23: {
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_ED25519);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_X25519);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        }
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
        case 24:
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_ED25519);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_X25519);
            cfg.set_str(CFG_KG_SUBKEY_2_ALG, RNP_ALGNAME_KYBER768_X25519);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        case 25:
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_DILITHIUM3_ED25519);
            cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SHA3_256);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER768_X25519);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        case 26:
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_DILITHIUM5_ED448);
            cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SHA3_512);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER1024_X448);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        case 27:
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_DILITHIUM3_P384);
            cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SHA3_256);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER768_P384);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        case 28:
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_DILITHIUM5_P521);
            cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SHA3_512);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER1024_P521);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        case 29:
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_DILITHIUM3_BP384);
            cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SHA3_256);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER768_BP384);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        case 30:
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_DILITHIUM5_BP512);
            cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SHA3_512);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER1024_BP512);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        case 31: {
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_SPHINCSPLUS_SHAKE_128f);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER768_X25519);
            cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SHA3_256);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        }
        case 32: {
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_SPHINCSPLUS_SHAKE_128s);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER768_X25519);
            cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SHA3_256);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        }
        case 33: {
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_SPHINCSPLUS_SHAKE_256s);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER1024_P521);
            cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SHA3_512);
            cfg.set_str(CFG_KG_V6_KEY, "true");
            break;
        }
#endif
#if defined(ENABLE_PQC)
        case 34: {
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_EDDSA);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_ECDH);
            cfg.set_str(CFG_KG_SUBKEY_CURVE, "Curve25519");
            cfg.set_str(CFG_KG_SUBKEY_2_ALG, RNP_ALGNAME_KYBER768_X25519);
            break;
        }
#endif
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
        case 40: {
            long bits = ask_psk_bitlen(input_fp);
            if (bits < 0) {
                return false;
            }
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_PERSISTENT_SYMMETRIC);
            cfg.set_int(CFG_KG_PRIMARY_BITS, (int) bits);
            break;
        }
#endif
        case 99: {
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_SM2);
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_SM2);
            if (!cfg.has(CFG_KG_HASH)) {
                cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SM3);
            }
            break;
        }
        default:
            option = 0;
            break;
        }
    } while (!option);

    return true;
}

static bool
rnpkeys_ask_generate_params_subkey(rnp_cfg &cfg, FILE *input_fp)
{
    long option = 0;
    int  attempts = 0;
    do {
        if (!check_attempts(attempts)) {
            return false;
        }
        printf("Please select subkey algorithm you want:\n"
               "\t(1)  RSA\n"
               "\t(16) ElGamal\n"
               "\t(17) DSA\n"
               "\t(18) ECDH\n"
               "\t(19) ECDSA\n"
               "\t(22) EDDSA\n"
#if defined(ENABLE_PQC)
               "\t(25) ML-KEM-768 + X25519\n"
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
               "\t(26) ML-KEM-1024 + X448\n"
               "\t(27) ML-KEM-768 + ECDH-NIST-P-384\n"
               "\t(28) ML-KEM-1024 + ECDH-NIST-P-521\n"
               "\t(29) ML-KEM-768 + ECDH-brainpoolP384r1\n"
               "\t(30) ML-KEM-1024 + ECDH-brainpoolP512r1\n"
#endif
               "\t(99) SM2"
               "> ");
        if (!rnp_secure_get_long_from_fd(input_fp, option, false)) {
            option = 0;
            continue;
        }
        switch (option) {
        case 1: {
            int bits = ask_rsa_bitlen(input_fp);
            if (bits < 0) {
                return false;
            }
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_RSA);
            cfg.set_int(CFG_KG_SUBKEY_BITS, bits);
            break;
        }
        case 16: {
            int bits = ask_elgamal_bitlen(input_fp);
            if (bits < 0) {
                return false;
            }
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_ELGAMAL);
            cfg.set_int(CFG_KG_SUBKEY_BITS, bits);
            break;
        }
        case 17: {
            int bits = ask_dsa_bitlen(input_fp);
            if (bits < 0) {
                return false;
            }
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_DSA);
            cfg.set_int(CFG_KG_SUBKEY_BITS, bits);
            break;
        }
        case 18: {
            const char *curve = ask_curve_name(input_fp);
            if (!curve) {
                return false;
            }
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_ECDH);
            cfg.set_str(CFG_KG_SUBKEY_CURVE, curve);
            break;
        }
        case 19: {
            const char *curve = ask_curve_name(input_fp);
            if (!curve) {
                return false;
            }
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_ECDSA);
            cfg.set_str(CFG_KG_SUBKEY_CURVE, curve);
            break;
        }
        case 22: {
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_EDDSA);
            break;
        }
#if defined(ENABLE_PQC)
        case 25:
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER768_X25519);
            break;
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
        case 26:
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER1024_X448);
            break;
        case 27:
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER768_P384);
            break;
        case 28:
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER1024_P521);
            break;
        case 29:
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER768_BP384);
            break;
        case 30:
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_KYBER1024_BP512);
            break;
#endif
        case 99: {
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_SM2);
            if (!cfg.has(CFG_KG_HASH)) {
                cfg.set_str(CFG_KG_HASH, RNP_ALGNAME_SM3);
            }
            break;
        }
        default:
            option = 0;
            break;
        }
    } while (!option);

    return true;
}

static bool
key_alg_uses_bits(const std::string &alg)
{
    const auto *info = rnp::registry::find_pk_by_name(alg.c_str());
    return info && info->keygen.default_bits && !info->keygen.default_curve;
}

static bool
key_alg_bits_valid(const std::string &alg, int bits)
{
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if (alg == RNP_ALGNAME_PERSISTENT_SYMMETRIC) {
        if ((bits == 128) || (bits == 192) || (bits == 256)) {
            return true;
        }
        ERR_MSG("wrong bits value: %d", bits);
        return false;
    }
#endif
    if ((bits >= 1024) && (bits <= 16384)) {
        return true;
    }
    ERR_MSG("wrong bits value: %d", bits);
    return false;
}

#if defined(ENABLE_CRYPTO_REFRESH)
// RFC 9980: every PQC algorithm except ML-KEM-768+X25519 may only be used with v6 keys.
static bool
key_alg_requires_v6(const std::string &alg)
{
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if (alg == RNP_ALGNAME_PERSISTENT_SYMMETRIC) {
        return true;
    }
#endif
#if defined(ENABLE_PQC)
    return (alg == RNP_ALGNAME_KYBER1024_X448) || (alg == RNP_ALGNAME_KYBER768_P384) ||
           (alg == RNP_ALGNAME_KYBER1024_P521) || (alg == RNP_ALGNAME_KYBER768_BP384) ||
           (alg == RNP_ALGNAME_KYBER1024_BP512) || (alg == RNP_ALGNAME_DILITHIUM3_ED25519) ||
           (alg == RNP_ALGNAME_DILITHIUM5_ED448) || (alg == RNP_ALGNAME_DILITHIUM3_P384) ||
           (alg == RNP_ALGNAME_DILITHIUM5_P521) || (alg == RNP_ALGNAME_DILITHIUM3_BP384) ||
           (alg == RNP_ALGNAME_DILITHIUM5_BP512) ||
           (alg == RNP_ALGNAME_SPHINCSPLUS_SHAKE_128f) ||
           (alg == RNP_ALGNAME_SPHINCSPLUS_SHAKE_128s) ||
           (alg == RNP_ALGNAME_SPHINCSPLUS_SHAKE_256s);
#else
    (void) alg;
    return false;
#endif
}
#endif

bool
cli_rnp_set_generate_params(rnp_cfg &cfg, bool subkey)
{
    bool res = true;
    // hash algorithms for signing and protection
    if (cfg.has(CFG_HASH)) {
        cfg.set_str(CFG_KG_HASH, cfg.get_str(CFG_HASH));
        cfg.set_str(CFG_KG_PROT_HASH, cfg.get_str(CFG_HASH));
    }

    // key and subkey algorithms, bit length/curve
    if (!cfg.get_bool(CFG_EXPERT)) {
        bool primary_preset = cfg.has(CFG_KG_PRIMARY_ALG);
        if (primary_preset) {
            const std::string &alg = cfg.get_str(CFG_KG_PRIMARY_ALG);
            if (key_alg_uses_bits(alg)) {
                int bits = cfg.get_int(CFG_NUMBITS);
                if (!key_alg_bits_valid(alg, bits)) {
                    return false;
                }
                cfg.set_int(CFG_KG_PRIMARY_BITS, bits);
            }
        } else {
            cfg.set_str(CFG_KG_PRIMARY_ALG, RNP_ALGNAME_RSA);
            int bits = cfg.get_int(CFG_NUMBITS);
            if (!key_alg_bits_valid(RNP_ALGNAME_RSA, bits)) {
                return false;
            }
            cfg.set_int(CFG_KG_PRIMARY_BITS, bits);
        }
        if (cfg.has(CFG_KG_SUBKEY_ALG)) {
            const std::string &alg = cfg.get_str(CFG_KG_SUBKEY_ALG);
            if (key_alg_uses_bits(alg)) {
                int bits = cfg.has(CFG_KG_SUBKEY_BITS) ? cfg.get_int(CFG_KG_SUBKEY_BITS) :
                                                         cfg.get_int(CFG_NUMBITS);
                if (!key_alg_bits_valid(alg, bits)) {
                    return false;
                }
                cfg.set_int(CFG_KG_SUBKEY_BITS, bits);
            }
        } else if (!primary_preset) {
            cfg.set_str(CFG_KG_SUBKEY_ALG, RNP_ALGNAME_RSA);
            int bits = cfg.has(CFG_KG_SUBKEY_BITS) ? cfg.get_int(CFG_KG_SUBKEY_BITS) :
                                                     cfg.get_int(CFG_NUMBITS);
            if (!key_alg_bits_valid(RNP_ALGNAME_RSA, bits)) {
                return false;
            }
            cfg.set_int(CFG_KG_SUBKEY_BITS, bits);
        }
#if defined(ENABLE_CRYPTO_REFRESH)
        if (!cfg.get_bool(CFG_KG_V6_KEY) &&
            (key_alg_requires_v6(cfg.get_str(CFG_KG_PRIMARY_ALG)) ||
             (cfg.has(CFG_KG_SUBKEY_ALG) &&
              key_alg_requires_v6(cfg.get_str(CFG_KG_SUBKEY_ALG))))) {
            cfg.set_bool(CFG_KG_V6_KEY, true);
        }
#endif
    } else {
        FILE *input = stdin;
        if (subkey) {
            res = rnpkeys_ask_generate_params_subkey(cfg, input);
        } else {
            res = rnpkeys_ask_generate_params(cfg, input);
        }
        if (input != stdin) {
            fclose(input);
        }
        if (!res) {
            return false;
        }
    }

    // make sure hash algorithms are set
    if (!cfg.has(CFG_KG_HASH)) {
        cfg.set_str(CFG_KG_HASH, DEFAULT_HASH_ALG);
    }
    if (!cfg.has(CFG_KG_PROT_HASH)) {
        cfg.set_str(CFG_KG_PROT_HASH, DEFAULT_HASH_ALG);
    }

    // protection symmetric algorithm
    cfg.set_str(CFG_KG_PROT_ALG,
                cfg.has(CFG_CIPHER) ? cfg.get_str(CFG_CIPHER) : DEFAULT_SYMM_ALG);
    // protection iterations count
    size_t iterations = cfg.get_int(CFG_S2K_ITER);
    if (!iterations) {
        res = res && !rnp_calculate_iterations(cfg.get_str(CFG_KG_PROT_HASH).c_str(),
                                               cfg.get_int(CFG_S2K_MSEC),
                                               &iterations);
    }
    cfg.set_int(CFG_KG_PROT_ITERATIONS, iterations);
    return res;
}
