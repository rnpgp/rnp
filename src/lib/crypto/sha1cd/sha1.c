/*
 * Copyright (c) 2026, Ribose Inc.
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

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "sha1.h"
#include "ubc_check.h"

#if defined(__aarch64__) && defined(__BYTE_ORDER__) && \
  (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) &&       \
  (defined(__ARM_FEATURE_SHA2) || defined(__ARM_FEATURE_CRYPTO))
#include <arm_neon.h>
#define SHA1DC_HAVE_ARM_SHA 1
#else
#define SHA1DC_HAVE_ARM_SHA 0
#endif

#if SHA1DC_HAVE_ARM_SHA && defined(__linux__)
#include <sys/auxv.h>
#ifndef HWCAP_SHA1
#define HWCAP_SHA1 (1u << 5)
#endif
#endif

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
#define NOINLINE __attribute__((noinline))
#else
#define NOINLINE
#endif

typedef struct {
    uint8_t  family;
    uint8_t  shift;
    uint8_t  test_step;
    uint32_t mask;
} dv_desc;

static const dv_desc DVS[] = {
  {0, 0, 58, 0x00000001u},  {0, 1, 58, 0x00000002u},  {0, 2, 58, 0x00000004u},
  {0, 3, 58, 0x00000008u},  {1, 0, 58, 0x00000010u},  {0, 4, 58, 0x00000020u},
  {1, 1, 58, 0x00000040u},  {0, 5, 58, 0x00000080u},  {1, 2, 58, 0x00000100u},
  {0, 6, 58, 0x00000200u},  {1, 3, 58, 0x00000400u},  {0, 7, 65, 0x00000800u},
  {1, 4, 65, 0x00001000u},  {0, 8, 65, 0x00002000u},  {1, 5, 65, 0x00004000u},
  {0, 9, 65, 0x00008000u},  {2, 0, 58, 0x00010000u},  {2, 1, 58, 0x00020000u},
  {3, 0, 58, 0x00040000u},  {2, 2, 58, 0x00080000u},  {2, 3, 58, 0x00100000u},
  {2, 4, 58, 0x00200000u},  {3, 3, 58, 0x00400000u},  {2, 5, 65, 0x00800000u},
  {3, 4, 65, 0x01000000u},  {2, 6, 65, 0x02000000u},  {3, 5, 65, 0x04000000u},
  {2, 7, 65, 0x08000000u},  {2, 8, 65, 0x10000000u},  {2, 9, 65, 0x20000000u},
  {2, 10, 65, 0x40000000u}, {2, 11, 65, 0x80000000u},
};
static const unsigned DV_COUNT = sizeof(DVS) / sizeof(DVS[0]);

/* Message difference sequences, indexed by [family][16 + offset]. */
static const uint32_t DV_SEQ[4][96] = {
  {0x28000000u, 0xb800000cu, 0xe8000010u, 0x08000012u, 0x28000010u, 0xbc000010u, 0x24000004u,
   0x04000010u, 0xe8000000u, 0x0800000cu, 0x18000000u, 0xb800000au, 0xc8000010u, 0x2c000010u,
   0xf4000014u, 0xb4000008u, 0x08000000u, 0x9800000cu, 0xd8000010u, 0x08000010u, 0xb8000010u,
   0x98000000u, 0x60000000u, 0x00000008u, 0xc0000000u, 0x90000014u, 0x10000010u, 0xb8000014u,
   0x28000000u, 0x20000010u, 0x48000000u, 0x08000018u, 0x60000000u, 0x90000010u, 0xf0000010u,
   0x90000008u, 0xc0000000u, 0x90000010u, 0xf0000010u, 0xb0000008u, 0x40000000u, 0x90000000u,
   0xf0000010u, 0x90000018u, 0x60000000u, 0x90000010u, 0x90000010u, 0x90000000u, 0x80000000u,
   0x00000010u, 0xa0000000u, 0x20000000u, 0xa0000000u, 0x20000010u, 0x00000000u, 0x20000010u,
   0x20000000u, 0x00000010u, 0x20000000u, 0x00000010u, 0xa0000000u, 0x00000000u, 0x20000000u,
   0x20000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
   0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u, 0x00000020u, 0x00000001u,
   0x40000002u, 0x40000040u, 0x40000002u, 0x80000004u, 0x80000080u, 0x80000006u, 0x00000049u,
   0x00000103u, 0x80000009u, 0x80000012u, 0x80000202u, 0x00000018u, 0x00000164u, 0x00000408u,
   0x800000e6u, 0x8000004cu, 0x00000803u, 0x80000161u, 0x80000599u},
  {0x70000042u, 0x38000013u, 0xb8000020u, 0xa0000000u, 0xe0000032u, 0xa0000043u, 0x20000048u,
   0xa0000040u, 0xf0000042u, 0x90000010u, 0x10000040u, 0xa0000003u, 0x20000030u, 0x60000000u,
   0xe000002au, 0x20000043u, 0xb0000040u, 0xd0000053u, 0xd0000022u, 0x20000000u, 0x60000032u,
   0x60000043u, 0x20000040u, 0xe0000042u, 0x60000002u, 0x80000001u, 0x00000020u, 0x00000003u,
   0x40000052u, 0x40000040u, 0xe0000052u, 0xa0000000u, 0x80000040u, 0x20000001u, 0x20000060u,
   0x80000001u, 0x40000042u, 0xc0000043u, 0x40000022u, 0x00000003u, 0x40000042u, 0xc0000043u,
   0xc0000022u, 0x00000001u, 0x40000002u, 0xc0000043u, 0x40000062u, 0x80000001u, 0x40000042u,
   0x40000042u, 0x40000002u, 0x00000002u, 0x00000040u, 0x80000002u, 0x80000000u, 0x80000002u,
   0x80000040u, 0x00000000u, 0x80000040u, 0x80000000u, 0x00000040u, 0x80000000u, 0x00000040u,
   0x80000002u, 0x00000000u, 0x80000000u, 0x80000000u, 0x00000000u, 0x00000000u, 0x00000000u,
   0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
   0x00000004u, 0x00000080u, 0x00000004u, 0x00000009u, 0x00000101u, 0x00000009u, 0x00000012u,
   0x00000202u, 0x0000001au, 0x00000124u, 0x0000040cu, 0x00000026u, 0x0000004au, 0x0000080au,
   0x00000060u, 0x00000590u, 0x00001020u, 0x0000039au, 0x00000132u},
  {0xa4000014u, 0x0e00000fu, 0xa2000010u, 0x2400001cu, 0x26000014u, 0x2600001au, 0x00000010u,
   0x0400001cu, 0xcc000014u, 0x0c000002u, 0xc0000010u, 0xb400001cu, 0x3c000004u, 0xbc00001au,
   0x20000010u, 0x2400001cu, 0xec000014u, 0x0c000002u, 0xc0000010u, 0xb400001cu, 0x2c000004u,
   0xbc000018u, 0xb0000010u, 0x0000000cu, 0xb8000010u, 0x08000018u, 0x78000010u, 0x08000014u,
   0x70000010u, 0xb800001cu, 0xe8000000u, 0xb0000004u, 0x58000010u, 0xb000000cu, 0x48000000u,
   0xb0000000u, 0xb8000010u, 0x98000010u, 0xa0000000u, 0x00000000u, 0x00000000u, 0x20000000u,
   0x80000000u, 0x00000010u, 0x00000000u, 0x20000010u, 0x20000000u, 0x00000010u, 0x60000000u,
   0x00000018u, 0xe0000000u, 0x90000000u, 0x30000010u, 0xb0000000u, 0x20000000u, 0x20000000u,
   0xa0000000u, 0x00000010u, 0x80000000u, 0x20000000u, 0x20000000u, 0x20000000u, 0x80000000u,
   0x00000010u, 0x00000000u, 0x20000010u, 0xa0000000u, 0x00000000u, 0x20000000u, 0x20000000u,
   0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u,
   0x00000020u, 0x00000001u, 0x40000002u, 0x40000041u, 0x40000022u, 0x80000005u, 0xc0000082u,
   0xc0000046u, 0x4000004bu, 0x80000107u, 0x00000089u, 0x00000014u, 0x8000024bu, 0x0000011bu,
   0x8000016du, 0x8000041au, 0x000002e4u, 0x80000054u, 0x00000967u},
  {0x90000064u, 0x90000052u, 0x3800003cu, 0x88000042u, 0x90000070u, 0x98000050u, 0x98000068u,
   0x00000040u, 0x10000070u, 0x30000053u, 0x30000008u, 0x00000043u, 0xd0000072u, 0xf0000010u,
   0xf000006au, 0x80000040u, 0x90000070u, 0xb0000053u, 0x30000008u, 0x00000043u, 0xd0000072u,
   0xb0000010u, 0xf0000062u, 0xc0000042u, 0x00000030u, 0xe0000042u, 0x20000060u, 0xe0000041u,
   0x20000050u, 0xc0000041u, 0xe0000072u, 0xa0000003u, 0xc0000012u, 0x60000041u, 0xc0000032u,
   0x20000001u, 0xc0000002u, 0xe0000042u, 0x60000042u, 0x80000002u, 0x00000000u, 0x00000000u,
   0x80000000u, 0x00000002u, 0x00000040u, 0x00000000u, 0x80000040u, 0x80000000u, 0x00000040u,
   0x80000001u, 0x00000060u, 0x80000003u, 0x40000002u, 0xc0000040u, 0xc0000002u, 0x80000000u,
   0x80000000u, 0x80000002u, 0x00000040u, 0x00000002u, 0x80000000u, 0x80000000u, 0x80000000u,
   0x00000002u, 0x00000040u, 0x00000000u, 0x80000040u, 0x80000002u, 0x00000000u, 0x80000000u,
   0x80000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
   0x00000004u, 0x00000080u, 0x00000004u, 0x00000009u, 0x00000105u, 0x00000089u, 0x00000016u,
   0x0000020bu, 0x0000011bu, 0x0000012du, 0x0000041eu, 0x00000224u, 0x00000050u, 0x0000092eu,
   0x0000046cu, 0x000005b6u, 0x0000106au, 0x00000b90u, 0x00000152u},
};

static inline uint32_t
rol32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32 - n));
}

static inline uint32_t
ror32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}

static inline uint32_t
load_be32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
#if defined(_MSC_VER)
    return _byteswap_ulong(v);
#elif defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    return v;
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap32(v);
#else
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) |
           (uint32_t) p[3];
#endif
}

static void
sha1_compress(uint32_t h[5], const uint32_t W[80], uint32_t *s58, uint32_t *s65)
{
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
#define R1(a, b, c, d, e, t)                                         \
    do {                                                             \
        e += rol32(a, 5) + (d ^ (b & (c ^ d))) + 0x5A827999u + W[t]; \
        b = rol32(b, 30);                                            \
    } while (0)
#define R2(a, b, c, d, e, t)                                 \
    do {                                                     \
        e += rol32(a, 5) + (b ^ c ^ d) + 0x6ED9EBA1u + W[t]; \
        b = rol32(b, 30);                                    \
    } while (0)
#define R3(a, b, c, d, e, t)                                               \
    do {                                                                   \
        e += rol32(a, 5) + ((b & c) + (d & (b ^ c))) + 0x8F1BBCDCu + W[t]; \
        b = rol32(b, 30);                                                  \
    } while (0)
#define R4(a, b, c, d, e, t)                                 \
    do {                                                     \
        e += rol32(a, 5) + (b ^ c ^ d) + 0xCA62C1D6u + W[t]; \
        b = rol32(b, 30);                                    \
    } while (0)

    R1(a, b, c, d, e, 0);
    R1(e, a, b, c, d, 1);
    R1(d, e, a, b, c, 2);
    R1(c, d, e, a, b, 3);
    R1(b, c, d, e, a, 4);
    R1(a, b, c, d, e, 5);
    R1(e, a, b, c, d, 6);
    R1(d, e, a, b, c, 7);
    R1(c, d, e, a, b, 8);
    R1(b, c, d, e, a, 9);
    R1(a, b, c, d, e, 10);
    R1(e, a, b, c, d, 11);
    R1(d, e, a, b, c, 12);
    R1(c, d, e, a, b, 13);
    R1(b, c, d, e, a, 14);
    R1(a, b, c, d, e, 15);
    R1(e, a, b, c, d, 16);
    R1(d, e, a, b, c, 17);
    R1(c, d, e, a, b, 18);
    R1(b, c, d, e, a, 19);
    R2(a, b, c, d, e, 20);
    R2(e, a, b, c, d, 21);
    R2(d, e, a, b, c, 22);
    R2(c, d, e, a, b, 23);
    R2(b, c, d, e, a, 24);
    R2(a, b, c, d, e, 25);
    R2(e, a, b, c, d, 26);
    R2(d, e, a, b, c, 27);
    R2(c, d, e, a, b, 28);
    R2(b, c, d, e, a, 29);
    R2(a, b, c, d, e, 30);
    R2(e, a, b, c, d, 31);
    R2(d, e, a, b, c, 32);
    R2(c, d, e, a, b, 33);
    R2(b, c, d, e, a, 34);
    R2(a, b, c, d, e, 35);
    R2(e, a, b, c, d, 36);
    R2(d, e, a, b, c, 37);
    R2(c, d, e, a, b, 38);
    R2(b, c, d, e, a, 39);
    R3(a, b, c, d, e, 40);
    R3(e, a, b, c, d, 41);
    R3(d, e, a, b, c, 42);
    R3(c, d, e, a, b, 43);
    R3(b, c, d, e, a, 44);
    R3(a, b, c, d, e, 45);
    R3(e, a, b, c, d, 46);
    R3(d, e, a, b, c, 47);
    R3(c, d, e, a, b, 48);
    R3(b, c, d, e, a, 49);
    R3(a, b, c, d, e, 50);
    R3(e, a, b, c, d, 51);
    R3(d, e, a, b, c, 52);
    R3(c, d, e, a, b, 53);
    R3(b, c, d, e, a, 54);
    R3(a, b, c, d, e, 55);
    R3(e, a, b, c, d, 56);
    R3(d, e, a, b, c, 57);
    if (s58) {
        s58[0] = c;
        s58[1] = d;
        s58[2] = e;
        s58[3] = a;
        s58[4] = b;
    }
    R3(c, d, e, a, b, 58);
    R3(b, c, d, e, a, 59);
    R4(a, b, c, d, e, 60);
    R4(e, a, b, c, d, 61);
    R4(d, e, a, b, c, 62);
    R4(c, d, e, a, b, 63);
    R4(b, c, d, e, a, 64);
    if (s65) {
        s65[0] = a;
        s65[1] = b;
        s65[2] = c;
        s65[3] = d;
        s65[4] = e;
    }
    R4(a, b, c, d, e, 65);
    R4(e, a, b, c, d, 66);
    R4(d, e, a, b, c, 67);
    R4(c, d, e, a, b, 68);
    R4(b, c, d, e, a, 69);
    R4(a, b, c, d, e, 70);
    R4(e, a, b, c, d, 71);
    R4(d, e, a, b, c, 72);
    R4(c, d, e, a, b, 73);
    R4(b, c, d, e, a, 74);
    R4(a, b, c, d, e, 75);
    R4(e, a, b, c, d, 76);
    R4(d, e, a, b, c, 77);
    R4(c, d, e, a, b, 78);
    R4(b, c, d, e, a, 79);
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
#undef R1
#undef R2
#undef R3
#undef R4
}

static NOINLINE void
sha1_compress_block(
  uint32_t h[5], const uint8_t block[64], uint32_t W[80], uint32_t *s58, uint32_t *s65)
{
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    uint32_t w;
#define R1(a, b, c, d, e, w)                                        \
    do {                                                            \
        e += rol32(a, 5) + (d ^ (b & (c ^ d))) + 0x5A827999u + (w); \
        b = rol32(b, 30);                                           \
    } while (0)
#define R2(a, b, c, d, e, w)                                \
    do {                                                    \
        e += rol32(a, 5) + (b ^ c ^ d) + 0x6ED9EBA1u + (w); \
        b = rol32(b, 30);                                   \
    } while (0)
#define R3(a, b, c, d, e, w)                                              \
    do {                                                                  \
        e += rol32(a, 5) + ((b & c) + (d & (b ^ c))) + 0x8F1BBCDCu + (w); \
        b = rol32(b, 30);                                                 \
    } while (0)
#define R4(a, b, c, d, e, w)                                \
    do {                                                    \
        e += rol32(a, 5) + (b ^ c ^ d) + 0xCA62C1D6u + (w); \
        b = rol32(b, 30);                                   \
    } while (0)
#define LOAD(t) (w = load_be32(block + 4 * (t)), W[t] = w)
#define MIX(t) (w = rol32(W[(t) -3] ^ W[(t) -8] ^ W[(t) -14] ^ W[(t) -16], 1), W[t] = w)

    LOAD(0);
    R1(a, b, c, d, e, w);
    LOAD(1);
    R1(e, a, b, c, d, w);
    LOAD(2);
    R1(d, e, a, b, c, w);
    LOAD(3);
    R1(c, d, e, a, b, w);
    LOAD(4);
    R1(b, c, d, e, a, w);
    LOAD(5);
    R1(a, b, c, d, e, w);
    LOAD(6);
    R1(e, a, b, c, d, w);
    LOAD(7);
    R1(d, e, a, b, c, w);
    LOAD(8);
    R1(c, d, e, a, b, w);
    LOAD(9);
    R1(b, c, d, e, a, w);
    LOAD(10);
    R1(a, b, c, d, e, w);
    LOAD(11);
    R1(e, a, b, c, d, w);
    LOAD(12);
    R1(d, e, a, b, c, w);
    LOAD(13);
    R1(c, d, e, a, b, w);
    LOAD(14);
    R1(b, c, d, e, a, w);
    LOAD(15);
    R1(a, b, c, d, e, w);
    MIX(16);
    R1(e, a, b, c, d, w);
    MIX(17);
    R1(d, e, a, b, c, w);
    MIX(18);
    R1(c, d, e, a, b, w);
    MIX(19);
    R1(b, c, d, e, a, w);
    MIX(20);
    R2(a, b, c, d, e, w);
    MIX(21);
    R2(e, a, b, c, d, w);
    MIX(22);
    R2(d, e, a, b, c, w);
    MIX(23);
    R2(c, d, e, a, b, w);
    MIX(24);
    R2(b, c, d, e, a, w);
    MIX(25);
    R2(a, b, c, d, e, w);
    MIX(26);
    R2(e, a, b, c, d, w);
    MIX(27);
    R2(d, e, a, b, c, w);
    MIX(28);
    R2(c, d, e, a, b, w);
    MIX(29);
    R2(b, c, d, e, a, w);
    MIX(30);
    R2(a, b, c, d, e, w);
    MIX(31);
    R2(e, a, b, c, d, w);
    MIX(32);
    R2(d, e, a, b, c, w);
    MIX(33);
    R2(c, d, e, a, b, w);
    MIX(34);
    R2(b, c, d, e, a, w);
    MIX(35);
    R2(a, b, c, d, e, w);
    MIX(36);
    R2(e, a, b, c, d, w);
    MIX(37);
    R2(d, e, a, b, c, w);
    MIX(38);
    R2(c, d, e, a, b, w);
    MIX(39);
    R2(b, c, d, e, a, w);
    MIX(40);
    R3(a, b, c, d, e, w);
    MIX(41);
    R3(e, a, b, c, d, w);
    MIX(42);
    R3(d, e, a, b, c, w);
    MIX(43);
    R3(c, d, e, a, b, w);
    MIX(44);
    R3(b, c, d, e, a, w);
    MIX(45);
    R3(a, b, c, d, e, w);
    MIX(46);
    R3(e, a, b, c, d, w);
    MIX(47);
    R3(d, e, a, b, c, w);
    MIX(48);
    R3(c, d, e, a, b, w);
    MIX(49);
    R3(b, c, d, e, a, w);
    MIX(50);
    R3(a, b, c, d, e, w);
    MIX(51);
    R3(e, a, b, c, d, w);
    MIX(52);
    R3(d, e, a, b, c, w);
    MIX(53);
    R3(c, d, e, a, b, w);
    MIX(54);
    R3(b, c, d, e, a, w);
    MIX(55);
    R3(a, b, c, d, e, w);
    MIX(56);
    R3(e, a, b, c, d, w);
    MIX(57);
    R3(d, e, a, b, c, w);
    if (s58) {
        s58[0] = c;
        s58[1] = d;
        s58[2] = e;
        s58[3] = a;
        s58[4] = b;
    }
    MIX(58);
    R3(c, d, e, a, b, w);
    MIX(59);
    R3(b, c, d, e, a, w);
    MIX(60);
    R4(a, b, c, d, e, w);
    MIX(61);
    R4(e, a, b, c, d, w);
    MIX(62);
    R4(d, e, a, b, c, w);
    MIX(63);
    R4(c, d, e, a, b, w);
    MIX(64);
    R4(b, c, d, e, a, w);
    if (s65) {
        s65[0] = a;
        s65[1] = b;
        s65[2] = c;
        s65[3] = d;
        s65[4] = e;
    }
    MIX(65);
    R4(a, b, c, d, e, w);
    MIX(66);
    R4(e, a, b, c, d, w);
    MIX(67);
    R4(d, e, a, b, c, w);
    MIX(68);
    R4(c, d, e, a, b, w);
    MIX(69);
    R4(b, c, d, e, a, w);
    MIX(70);
    R4(a, b, c, d, e, w);
    MIX(71);
    R4(e, a, b, c, d, w);
    MIX(72);
    R4(d, e, a, b, c, w);
    MIX(73);
    R4(c, d, e, a, b, w);
    MIX(74);
    R4(b, c, d, e, a, w);
    MIX(75);
    R4(a, b, c, d, e, w);
    MIX(76);
    R4(e, a, b, c, d, w);
    MIX(77);
    R4(d, e, a, b, c, w);
    MIX(78);
    R4(c, d, e, a, b, w);
    MIX(79);
    R4(b, c, d, e, a, w);
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
#undef R1
#undef R2
#undef R3
#undef R4
#undef LOAD
#undef MIX
}

static NOINLINE void
sha1_recompress(const uint32_t in_state[5],
                const uint32_t m2[80],
                uint32_t       test_step,
                uint32_t       ihvin[5],
                uint32_t       ihvout[5])
{
    uint32_t a, b, c, d, e;
#define F1(b, c, d) (d ^ (b & (c ^ d)))
#define F2(b, c, d) (b ^ c ^ d)
#define F3(b, c, d) ((b & c) + (d & (b ^ c)))
#define F4(b, c, d) (b ^ c ^ d)
#define FWD(EXPR, KV, t)                                        \
    do {                                                        \
        uint32_t tmp = rol32(a, 5) + (EXPR) + e + (KV) + m2[t]; \
        e = d;                                                  \
        d = c;                                                  \
        c = rol32(b, 30);                                       \
        b = a;                                                  \
        a = tmp;                                                \
    } while (0)
#define BW(EXPR, KV, t)                                         \
    do {                                                        \
        uint32_t A = b;                                         \
        uint32_t B = ror32(c, 30);                              \
        uint32_t C = d;                                         \
        uint32_t D = e;                                         \
        uint32_t E = a - (rol32(A, 5) + (EXPR) + (KV) + m2[t]); \
        a = A;                                                  \
        b = B;                                                  \
        c = C;                                                  \
        d = D;                                                  \
        e = E;                                                  \
    } while (0)
    if (test_step == 58) {
        a = in_state[0];
        b = in_state[1];
        c = in_state[2];
        d = in_state[3];
        e = in_state[4];
        BW(F3(B, C, D), 0x8F1BBCDCu, 57);
        BW(F3(B, C, D), 0x8F1BBCDCu, 56);
        BW(F3(B, C, D), 0x8F1BBCDCu, 55);
        BW(F3(B, C, D), 0x8F1BBCDCu, 54);
        BW(F3(B, C, D), 0x8F1BBCDCu, 53);
        BW(F3(B, C, D), 0x8F1BBCDCu, 52);
        BW(F3(B, C, D), 0x8F1BBCDCu, 51);
        BW(F3(B, C, D), 0x8F1BBCDCu, 50);
        BW(F3(B, C, D), 0x8F1BBCDCu, 49);
        BW(F3(B, C, D), 0x8F1BBCDCu, 48);
        BW(F3(B, C, D), 0x8F1BBCDCu, 47);
        BW(F3(B, C, D), 0x8F1BBCDCu, 46);
        BW(F3(B, C, D), 0x8F1BBCDCu, 45);
        BW(F3(B, C, D), 0x8F1BBCDCu, 44);
        BW(F3(B, C, D), 0x8F1BBCDCu, 43);
        BW(F3(B, C, D), 0x8F1BBCDCu, 42);
        BW(F3(B, C, D), 0x8F1BBCDCu, 41);
        BW(F3(B, C, D), 0x8F1BBCDCu, 40);
        BW(F2(B, C, D), 0x6ED9EBA1u, 39);
        BW(F2(B, C, D), 0x6ED9EBA1u, 38);
        BW(F2(B, C, D), 0x6ED9EBA1u, 37);
        BW(F2(B, C, D), 0x6ED9EBA1u, 36);
        BW(F2(B, C, D), 0x6ED9EBA1u, 35);
        BW(F2(B, C, D), 0x6ED9EBA1u, 34);
        BW(F2(B, C, D), 0x6ED9EBA1u, 33);
        BW(F2(B, C, D), 0x6ED9EBA1u, 32);
        BW(F2(B, C, D), 0x6ED9EBA1u, 31);
        BW(F2(B, C, D), 0x6ED9EBA1u, 30);
        BW(F2(B, C, D), 0x6ED9EBA1u, 29);
        BW(F2(B, C, D), 0x6ED9EBA1u, 28);
        BW(F2(B, C, D), 0x6ED9EBA1u, 27);
        BW(F2(B, C, D), 0x6ED9EBA1u, 26);
        BW(F2(B, C, D), 0x6ED9EBA1u, 25);
        BW(F2(B, C, D), 0x6ED9EBA1u, 24);
        BW(F2(B, C, D), 0x6ED9EBA1u, 23);
        BW(F2(B, C, D), 0x6ED9EBA1u, 22);
        BW(F2(B, C, D), 0x6ED9EBA1u, 21);
        BW(F2(B, C, D), 0x6ED9EBA1u, 20);
        BW(F1(B, C, D), 0x5A827999u, 19);
        BW(F1(B, C, D), 0x5A827999u, 18);
        BW(F1(B, C, D), 0x5A827999u, 17);
        BW(F1(B, C, D), 0x5A827999u, 16);
        BW(F1(B, C, D), 0x5A827999u, 15);
        BW(F1(B, C, D), 0x5A827999u, 14);
        BW(F1(B, C, D), 0x5A827999u, 13);
        BW(F1(B, C, D), 0x5A827999u, 12);
        BW(F1(B, C, D), 0x5A827999u, 11);
        BW(F1(B, C, D), 0x5A827999u, 10);
        BW(F1(B, C, D), 0x5A827999u, 9);
        BW(F1(B, C, D), 0x5A827999u, 8);
        BW(F1(B, C, D), 0x5A827999u, 7);
        BW(F1(B, C, D), 0x5A827999u, 6);
        BW(F1(B, C, D), 0x5A827999u, 5);
        BW(F1(B, C, D), 0x5A827999u, 4);
        BW(F1(B, C, D), 0x5A827999u, 3);
        BW(F1(B, C, D), 0x5A827999u, 2);
        BW(F1(B, C, D), 0x5A827999u, 1);
        BW(F1(B, C, D), 0x5A827999u, 0);
        ihvin[0] = a;
        ihvin[1] = b;
        ihvin[2] = c;
        ihvin[3] = d;
        ihvin[4] = e;
        a = in_state[0];
        b = in_state[1];
        c = in_state[2];
        d = in_state[3];
        e = in_state[4];
        FWD(F3(b, c, d), 0x8F1BBCDCu, 58);
        FWD(F3(b, c, d), 0x8F1BBCDCu, 59);
        FWD(F4(b, c, d), 0xCA62C1D6u, 60);
        FWD(F4(b, c, d), 0xCA62C1D6u, 61);
        FWD(F4(b, c, d), 0xCA62C1D6u, 62);
        FWD(F4(b, c, d), 0xCA62C1D6u, 63);
        FWD(F4(b, c, d), 0xCA62C1D6u, 64);
        FWD(F4(b, c, d), 0xCA62C1D6u, 65);
        FWD(F4(b, c, d), 0xCA62C1D6u, 66);
        FWD(F4(b, c, d), 0xCA62C1D6u, 67);
        FWD(F4(b, c, d), 0xCA62C1D6u, 68);
        FWD(F4(b, c, d), 0xCA62C1D6u, 69);
        FWD(F4(b, c, d), 0xCA62C1D6u, 70);
        FWD(F4(b, c, d), 0xCA62C1D6u, 71);
        FWD(F4(b, c, d), 0xCA62C1D6u, 72);
        FWD(F4(b, c, d), 0xCA62C1D6u, 73);
        FWD(F4(b, c, d), 0xCA62C1D6u, 74);
        FWD(F4(b, c, d), 0xCA62C1D6u, 75);
        FWD(F4(b, c, d), 0xCA62C1D6u, 76);
        FWD(F4(b, c, d), 0xCA62C1D6u, 77);
        FWD(F4(b, c, d), 0xCA62C1D6u, 78);
        FWD(F4(b, c, d), 0xCA62C1D6u, 79);
        ihvout[0] = ihvin[0] + a;
        ihvout[1] = ihvin[1] + b;
        ihvout[2] = ihvin[2] + c;
        ihvout[3] = ihvin[3] + d;
        ihvout[4] = ihvin[4] + e;
        return;
    }
    if (test_step == 65) {
        a = in_state[0];
        b = in_state[1];
        c = in_state[2];
        d = in_state[3];
        e = in_state[4];
        BW(F4(B, C, D), 0xCA62C1D6u, 64);
        BW(F4(B, C, D), 0xCA62C1D6u, 63);
        BW(F4(B, C, D), 0xCA62C1D6u, 62);
        BW(F4(B, C, D), 0xCA62C1D6u, 61);
        BW(F4(B, C, D), 0xCA62C1D6u, 60);
        BW(F3(B, C, D), 0x8F1BBCDCu, 59);
        BW(F3(B, C, D), 0x8F1BBCDCu, 58);
        BW(F3(B, C, D), 0x8F1BBCDCu, 57);
        BW(F3(B, C, D), 0x8F1BBCDCu, 56);
        BW(F3(B, C, D), 0x8F1BBCDCu, 55);
        BW(F3(B, C, D), 0x8F1BBCDCu, 54);
        BW(F3(B, C, D), 0x8F1BBCDCu, 53);
        BW(F3(B, C, D), 0x8F1BBCDCu, 52);
        BW(F3(B, C, D), 0x8F1BBCDCu, 51);
        BW(F3(B, C, D), 0x8F1BBCDCu, 50);
        BW(F3(B, C, D), 0x8F1BBCDCu, 49);
        BW(F3(B, C, D), 0x8F1BBCDCu, 48);
        BW(F3(B, C, D), 0x8F1BBCDCu, 47);
        BW(F3(B, C, D), 0x8F1BBCDCu, 46);
        BW(F3(B, C, D), 0x8F1BBCDCu, 45);
        BW(F3(B, C, D), 0x8F1BBCDCu, 44);
        BW(F3(B, C, D), 0x8F1BBCDCu, 43);
        BW(F3(B, C, D), 0x8F1BBCDCu, 42);
        BW(F3(B, C, D), 0x8F1BBCDCu, 41);
        BW(F3(B, C, D), 0x8F1BBCDCu, 40);
        BW(F2(B, C, D), 0x6ED9EBA1u, 39);
        BW(F2(B, C, D), 0x6ED9EBA1u, 38);
        BW(F2(B, C, D), 0x6ED9EBA1u, 37);
        BW(F2(B, C, D), 0x6ED9EBA1u, 36);
        BW(F2(B, C, D), 0x6ED9EBA1u, 35);
        BW(F2(B, C, D), 0x6ED9EBA1u, 34);
        BW(F2(B, C, D), 0x6ED9EBA1u, 33);
        BW(F2(B, C, D), 0x6ED9EBA1u, 32);
        BW(F2(B, C, D), 0x6ED9EBA1u, 31);
        BW(F2(B, C, D), 0x6ED9EBA1u, 30);
        BW(F2(B, C, D), 0x6ED9EBA1u, 29);
        BW(F2(B, C, D), 0x6ED9EBA1u, 28);
        BW(F2(B, C, D), 0x6ED9EBA1u, 27);
        BW(F2(B, C, D), 0x6ED9EBA1u, 26);
        BW(F2(B, C, D), 0x6ED9EBA1u, 25);
        BW(F2(B, C, D), 0x6ED9EBA1u, 24);
        BW(F2(B, C, D), 0x6ED9EBA1u, 23);
        BW(F2(B, C, D), 0x6ED9EBA1u, 22);
        BW(F2(B, C, D), 0x6ED9EBA1u, 21);
        BW(F2(B, C, D), 0x6ED9EBA1u, 20);
        BW(F1(B, C, D), 0x5A827999u, 19);
        BW(F1(B, C, D), 0x5A827999u, 18);
        BW(F1(B, C, D), 0x5A827999u, 17);
        BW(F1(B, C, D), 0x5A827999u, 16);
        BW(F1(B, C, D), 0x5A827999u, 15);
        BW(F1(B, C, D), 0x5A827999u, 14);
        BW(F1(B, C, D), 0x5A827999u, 13);
        BW(F1(B, C, D), 0x5A827999u, 12);
        BW(F1(B, C, D), 0x5A827999u, 11);
        BW(F1(B, C, D), 0x5A827999u, 10);
        BW(F1(B, C, D), 0x5A827999u, 9);
        BW(F1(B, C, D), 0x5A827999u, 8);
        BW(F1(B, C, D), 0x5A827999u, 7);
        BW(F1(B, C, D), 0x5A827999u, 6);
        BW(F1(B, C, D), 0x5A827999u, 5);
        BW(F1(B, C, D), 0x5A827999u, 4);
        BW(F1(B, C, D), 0x5A827999u, 3);
        BW(F1(B, C, D), 0x5A827999u, 2);
        BW(F1(B, C, D), 0x5A827999u, 1);
        BW(F1(B, C, D), 0x5A827999u, 0);
        ihvin[0] = a;
        ihvin[1] = b;
        ihvin[2] = c;
        ihvin[3] = d;
        ihvin[4] = e;
        a = in_state[0];
        b = in_state[1];
        c = in_state[2];
        d = in_state[3];
        e = in_state[4];
        FWD(F4(b, c, d), 0xCA62C1D6u, 65);
        FWD(F4(b, c, d), 0xCA62C1D6u, 66);
        FWD(F4(b, c, d), 0xCA62C1D6u, 67);
        FWD(F4(b, c, d), 0xCA62C1D6u, 68);
        FWD(F4(b, c, d), 0xCA62C1D6u, 69);
        FWD(F4(b, c, d), 0xCA62C1D6u, 70);
        FWD(F4(b, c, d), 0xCA62C1D6u, 71);
        FWD(F4(b, c, d), 0xCA62C1D6u, 72);
        FWD(F4(b, c, d), 0xCA62C1D6u, 73);
        FWD(F4(b, c, d), 0xCA62C1D6u, 74);
        FWD(F4(b, c, d), 0xCA62C1D6u, 75);
        FWD(F4(b, c, d), 0xCA62C1D6u, 76);
        FWD(F4(b, c, d), 0xCA62C1D6u, 77);
        FWD(F4(b, c, d), 0xCA62C1D6u, 78);
        FWD(F4(b, c, d), 0xCA62C1D6u, 79);
        ihvout[0] = ihvin[0] + a;
        ihvout[1] = ihvin[1] + b;
        ihvout[2] = ihvin[2] + c;
        ihvout[3] = ihvin[3] + d;
        ihvout[4] = ihvin[4] + e;
        return;
    }
    (void) test_step;
    ihvin[0] = ihvin[1] = ihvin[2] = ihvin[3] = ihvin[4] = 0;
    ihvout[0] = ihvout[1] = ihvout[2] = ihvout[3] = ihvout[4] = 0;
#undef FWD
#undef BW
#undef F1
#undef F2
#undef F3
#undef F4
}

#if SHA1DC_HAVE_ARM_SHA
static int
sha1_hw_usable(void)
{
#if defined(__APPLE__)
    /* All Apple silicon cores implement the ARMv8 SHA-1 extension. */
    return 1;
#elif defined(__linux__)
    static int cached = -1;
    int        usable = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (usable < 0) {
        usable = (getauxval(AT_HWCAP) & HWCAP_SHA1) != 0;
        __atomic_store_n(&cached, usable, __ATOMIC_RELAXED);
    }
    return usable;
#else
    return 0;
#endif
}

static NOINLINE void
sha1_compress_armv8(uint32_t h[5], const uint8_t block[64], uint32_t W[80])
{
    const uint32x4_t k0 = vdupq_n_u32(0x5A827999u);
    const uint32x4_t k1 = vdupq_n_u32(0x6ED9EBA1u);
    const uint32x4_t k2 = vdupq_n_u32(0x8F1BBCDCu);
    const uint32x4_t k3 = vdupq_n_u32(0xCA62C1D6u);
    uint32x4_t       m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + 0)));
    uint32x4_t       m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + 16)));
    uint32x4_t       m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + 32)));
    uint32x4_t       m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + 48)));
    vst1q_u32(W + 0, m0);
    vst1q_u32(W + 4, m1);
    vst1q_u32(W + 8, m2);
    vst1q_u32(W + 12, m3);
    uint32x4_t abcd = vld1q_u32(h);
    uint32_t   e = h[4];
    uint32x4_t m4, m5, m6, m7, m8, m9, m10, m11;
    uint32x4_t m12, m13, m14, m15, m16, m17, m18, m19;
    m4 = vsha1su1q_u32(vsha1su0q_u32(m0, m1, m2), m3);
    vst1q_u32(W + 16, m4);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1cq_u32(abcd, e, vaddq_u32(m0, k0));
        e = next_e;
    }
    m5 = vsha1su1q_u32(vsha1su0q_u32(m1, m2, m3), m4);
    vst1q_u32(W + 20, m5);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1cq_u32(abcd, e, vaddq_u32(m1, k0));
        e = next_e;
    }
    m6 = vsha1su1q_u32(vsha1su0q_u32(m2, m3, m4), m5);
    vst1q_u32(W + 24, m6);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1cq_u32(abcd, e, vaddq_u32(m2, k0));
        e = next_e;
    }
    m7 = vsha1su1q_u32(vsha1su0q_u32(m3, m4, m5), m6);
    vst1q_u32(W + 28, m7);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1cq_u32(abcd, e, vaddq_u32(m3, k0));
        e = next_e;
    }
    m8 = vsha1su1q_u32(vsha1su0q_u32(m4, m5, m6), m7);
    vst1q_u32(W + 32, m8);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1cq_u32(abcd, e, vaddq_u32(m4, k0));
        e = next_e;
    }
    m9 = vsha1su1q_u32(vsha1su0q_u32(m5, m6, m7), m8);
    vst1q_u32(W + 36, m9);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m5, k1));
        e = next_e;
    }
    m10 = vsha1su1q_u32(vsha1su0q_u32(m6, m7, m8), m9);
    vst1q_u32(W + 40, m10);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m6, k1));
        e = next_e;
    }
    m11 = vsha1su1q_u32(vsha1su0q_u32(m7, m8, m9), m10);
    vst1q_u32(W + 44, m11);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m7, k1));
        e = next_e;
    }
    m12 = vsha1su1q_u32(vsha1su0q_u32(m8, m9, m10), m11);
    vst1q_u32(W + 48, m12);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m8, k1));
        e = next_e;
    }
    m13 = vsha1su1q_u32(vsha1su0q_u32(m9, m10, m11), m12);
    vst1q_u32(W + 52, m13);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m9, k1));
        e = next_e;
    }
    m14 = vsha1su1q_u32(vsha1su0q_u32(m10, m11, m12), m13);
    vst1q_u32(W + 56, m14);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1mq_u32(abcd, e, vaddq_u32(m10, k2));
        e = next_e;
    }
    m15 = vsha1su1q_u32(vsha1su0q_u32(m11, m12, m13), m14);
    vst1q_u32(W + 60, m15);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1mq_u32(abcd, e, vaddq_u32(m11, k2));
        e = next_e;
    }
    m16 = vsha1su1q_u32(vsha1su0q_u32(m12, m13, m14), m15);
    vst1q_u32(W + 64, m16);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1mq_u32(abcd, e, vaddq_u32(m12, k2));
        e = next_e;
    }
    m17 = vsha1su1q_u32(vsha1su0q_u32(m13, m14, m15), m16);
    vst1q_u32(W + 68, m17);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1mq_u32(abcd, e, vaddq_u32(m13, k2));
        e = next_e;
    }
    m18 = vsha1su1q_u32(vsha1su0q_u32(m14, m15, m16), m17);
    vst1q_u32(W + 72, m18);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1mq_u32(abcd, e, vaddq_u32(m14, k2));
        e = next_e;
    }
    m19 = vsha1su1q_u32(vsha1su0q_u32(m15, m16, m17), m18);
    vst1q_u32(W + 76, m19);
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m15, k3));
        e = next_e;
    }
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m16, k3));
        e = next_e;
    }
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m17, k3));
        e = next_e;
    }
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m18, k3));
        e = next_e;
    }
    {
        uint32_t next_e = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        abcd = vsha1pq_u32(abcd, e, vaddq_u32(m19, k3));
        e = next_e;
    }
    uint32_t out[4];
    vst1q_u32(out, abcd);
    h[0] += out[0];
    h[1] += out[1];
    h[2] += out[2];
    h[3] += out[3];
    h[4] += e;
}
#endif

static void
sha1_process(sha1dc_ctx *ctx, const uint8_t block[64])
{
    uint32_t W[80];
    uint32_t st58[5], st65[5];
    uint32_t mask;

#if SHA1DC_HAVE_ARM_SHA
    if (sha1_hw_usable()) {
        uint32_t saved[5];
        memcpy(saved, ctx->h, sizeof(saved));
        sha1_compress_armv8(ctx->h, block, W);
        mask = sha1dc_ubc_filter(W);
        if (!mask) {
            return;
        }
        memcpy(ctx->h, saved, sizeof(saved));
        sha1_compress(ctx->h, W, st58, st65);
    } else
#endif
    {
        sha1_compress_block(ctx->h, block, W, st58, st65);
        mask = sha1dc_ubc_filter(W);
        if (!mask) {
            return;
        }
    }
    for (unsigned i = 0; i < DV_COUNT && mask; i++) {
        const dv_desc *dv = &DVS[i];
        if (!(mask & dv->mask)) {
            continue;
        }
        const uint32_t *dm = &DV_SEQ[dv->family][16 - dv->shift];
        uint32_t        m2[80];
        uint32_t        ihvin[5], ihvout[5];
        for (unsigned j = 0; j < 80; j++) {
            m2[j] = W[j] ^ dm[j];
        }
        sha1_recompress(dv->test_step == 58 ? st58 : st65, m2, dv->test_step, ihvin, ihvout);
        if (memcmp(ihvout, ctx->h, sizeof(ihvout)) == 0) {
            ctx->collision = 1;
            sha1_compress(ctx->h, W, NULL, NULL);
            sha1_compress(ctx->h, W, NULL, NULL);
            break;
        }
    }
}

void
sha1dc_init(sha1dc_ctx *ctx)
{
    ctx->h[0] = 0x67452301u;
    ctx->h[1] = 0xEFCDAB89u;
    ctx->h[2] = 0x98BADCFEu;
    ctx->h[3] = 0x10325476u;
    ctx->h[4] = 0xC3D2E1F0u;
    ctx->total = 0;
    ctx->buffered = 0;
    ctx->collision = 0;
}

void
sha1dc_update(sha1dc_ctx *ctx, const void *data, size_t len)
{
    if (!len) {
        return;
    }
    const uint8_t *p = (const uint8_t *) data;
    ctx->total += len;
    if (ctx->buffered) {
        size_t take = 64 - ctx->buffered;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->block + ctx->buffered, p, take);
        ctx->buffered += take;
        p += take;
        len -= take;
        if (ctx->buffered == 64) {
            sha1_process(ctx, ctx->block);
            ctx->buffered = 0;
        }
    }
    while (len >= 64) {
        sha1_process(ctx, p);
        p += 64;
        len -= 64;
    }
    if (len) {
        memcpy(ctx->block, p, len);
        ctx->buffered = len;
    }
}

int
sha1dc_finish(sha1dc_ctx *ctx, uint8_t digest[20])
{
    uint64_t bits = ctx->total * 8u;
    uint8_t  pad[72];
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    size_t padlen = ctx->buffered < 56 ? 56 - ctx->buffered : 120 - ctx->buffered;
    sha1dc_update(ctx, pad, padlen);
    for (unsigned i = 0; i < 8; i++) {
        pad[i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    sha1dc_update(ctx, pad, 8);
    for (unsigned i = 0; i < 5; i++) {
        digest[4 * i] = (uint8_t)(ctx->h[i] >> 24);
        digest[4 * i + 1] = (uint8_t)(ctx->h[i] >> 16);
        digest[4 * i + 2] = (uint8_t)(ctx->h[i] >> 8);
        digest[4 * i + 3] = (uint8_t)(ctx->h[i]);
    }
    return ctx->collision;
}
