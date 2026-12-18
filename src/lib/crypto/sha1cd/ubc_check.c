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

#include <stdint.h>

uint32_t
sha1dc_ubc_filter(const uint32_t W[80])
{
    uint32_t mask = 0xFFFFFFFFu;
#define UBC_CHECK(a, pa, b, pb, exp, mb)                                \
    do {                                                                \
        uint32_t v = ((W[a] >> (pa)) ^ (W[b] >> (pb))) & 1u;            \
        mask &= (v == (uint32_t)(exp)) ? 0xFFFFFFFFu : ~(uint32_t)(mb); \
    } while (0)
    UBC_CHECK(44, 29, 45, 29, 0u, 0x0283a080u);
    UBC_CHECK(43, 4, 46, 29, 0u, 0x08080225u);
    UBC_CHECK(47, 29, 48, 29, 0u, 0x30302002u);
    UBC_CHECK(46, 4, 49, 29, 0u, 0x40808888u);
    UBC_CHECK(39, 1, 40, 6, 1u, 0x00401010u);
    UBC_CHECK(40, 29, 41, 29, 0u, 0x800a00a2u);
    UBC_CHECK(40, 1, 41, 6, 1u, 0x01004040u);
    UBC_CHECK(41, 1, 42, 6, 1u, 0x04040100u);
    if (!mask)
        return 0;
    UBC_CHECK(39, 4, 42, 29, 0u, 0x40100205u);
    UBC_CHECK(40, 4, 43, 29, 0u, 0x8020080au);
    UBC_CHECK(45, 6, 47, 6, 0u, 0x00004440u);
    UBC_CHECK(52, 29, 53, 29, 0u, 0x30110200u);
    UBC_CHECK(45, 29, 46, 29, 0u, 0x0a0a8200u);
    UBC_CHECK(43, 29, 44, 29, 0u, 0x00a12820u);
    UBC_CHECK(44, 6, 46, 6, 0u, 0x00001110u);
    UBC_CHECK(49, 29, 50, 29, 0u, 0xc2810008u);
    if (!mask)
        return 0;
    UBC_CHECK(43, 1, 42, 6, 0u, 0x04040000u);
    UBC_CHECK(45, 4, 48, 29, 0u, 0x20202224u);
    UBC_CHECK(46, 29, 47, 29, 0u, 0x18180801u);
    UBC_CHECK(35, 1, 36, 6, 1u, 0x00000410u);
    UBC_CHECK(42, 4, 45, 29, 0u, 0x0202808au);
    UBC_CHECK(41, 1, 40, 6, 0u, 0x00401000u);
    UBC_CHECK(42, 1, 41, 6, 0u, 0x01004000u);
    UBC_CHECK(50, 29, 51, 29, 0u, 0x8a020020u);
    if (!mask)
        return 0;
    UBC_CHECK(36, 1, 37, 6, 1u, 0x00041040u);
    UBC_CHECK(48, 29, 49, 29, 0u, 0x60a08004u);
    UBC_CHECK(44, 4, 47, 29, 0u, 0x1010088au);
    UBC_CHECK(41, 4, 44, 29, 0u, 0x00812025u);
    UBC_CHECK(48, 1, 47, 6, 0u, 0x04000040u);
    UBC_CHECK(47, 1, 46, 6, 0u, 0x01000010u);
    UBC_CHECK(46, 6, 48, 6, 0u, 0x00001100u);
    UBC_CHECK(47, 6, 49, 6, 0u, 0x00004400u);
    if (!mask)
        return 0;
    UBC_CHECK(49, 4, 52, 29, 0u, 0x10092200u);
    UBC_CHECK(54, 29, 55, 29, 0u, 0xc0882000u);
    UBC_CHECK(51, 6, 53, 6, 0u, 0x00400000u);
    UBC_CHECK(50, 4, 53, 29, 0u, 0x20128800u);
    UBC_CHECK(51, 29, 52, 29, 0u, 0x18080080u);
    UBC_CHECK(42, 6, 44, 6, 0u, 0x00000110u);
    UBC_CHECK(51, 1, 50, 6, 0u, 0x00041000u);
    UBC_CHECK(39, 5, 43, 30, 0u, 0x04000000u);
    if (!mask)
        return 0;
    UBC_CHECK(43, 6, 45, 6, 0u, 0x00000440u);
    UBC_CHECK(52, 6, 54, 6, 0u, 0x01000000u);
    UBC_CHECK(37, 4, 40, 29, 0u, 0x50020021u);
    UBC_CHECK(53, 6, 54, 1, 0u, 0x00400000u);
    UBC_CHECK(53, 29, 54, 29, 0u, 0x60220800u);
    UBC_CHECK(47, 4, 50, 29, 0u, 0x82012220u);
    UBC_CHECK(37, 1, 38, 6, 1u, 0x00004100u);
    UBC_CHECK(45, 29, 47, 29, 1u, 0x0000008au);
    if (!mask)
        return 0;
    UBC_CHECK(56, 29, 59, 29, 1u, 0x0a000000u);
    UBC_CHECK(48, 6, 50, 6, 0u, 0x00041000u);
    UBC_CHECK(46, 1, 48, 1, 1u, 0x04000000u);
    UBC_CHECK(49, 6, 50, 1, 0u, 0x00000400u);
    UBC_CHECK(52, 4, 55, 29, 0u, 0x80908000u);
    UBC_CHECK(44, 29, 46, 29, 1u, 0x00000025u);
    UBC_CHECK(40, 4, 42, 4, 1u, 0x8000000au);
    UBC_CHECK(61, 2, 62, 7, 1u, 0x00040010u);
    if (!mask)
        return 0;
    UBC_CHECK(56, 29, 57, 29, 0u, 0x08200000u);
    UBC_CHECK(37, 5, 41, 30, 0u, 0x00400000u);
    UBC_CHECK(58, 29, 59, 29, 0u, 0x22000000u);
    UBC_CHECK(51, 1, 55, 1, 1u, 0x01000000u);
    UBC_CHECK(48, 4, 51, 29, 0u, 0x08028880u);
    UBC_CHECK(44, 1, 45, 6, 1u, 0x00404000u);
    UBC_CHECK(42, 1, 50, 1, 1u, 0x00000400u);
    UBC_CHECK(51, 6, 52, 1, 0u, 0x00004000u);
    if (!mask)
        return 0;
    UBC_CHECK(38, 5, 42, 30, 0u, 0x01000000u);
    UBC_CHECK(42, 29, 43, 29, 0u, 0x00300a08u);
    UBC_CHECK(41, 29, 42, 29, 0u, 0x00180284u);
    UBC_CHECK(47, 29, 49, 29, 1u, 0x00000888u);
    UBC_CHECK(63, 1, 64, 6, 1u, 0x00010004u);
    UBC_CHECK(62, 2, 63, 7, 1u, 0x00000040u);
    UBC_CHECK(47, 1, 51, 1, 1u, 0x00040000u);
    UBC_CHECK(53, 6, 55, 6, 0u, 0x04000000u);
    if (!mask)
        return 0;
    UBC_CHECK(53, 29, 56, 29, 1u, 0x00308000u);
    UBC_CHECK(46, 29, 48, 29, 1u, 0x00000224u);
    UBC_CHECK(37, 4, 41, 29, 0u, 0x00200800u);
    UBC_CHECK(61, 1, 62, 6, 1u, 0x00000001u);
    UBC_CHECK(41, 6, 43, 6, 0u, 0x00000040u);
    UBC_CHECK(37, 1, 37, 6, 0u, 0x00004000u);
    UBC_CHECK(57, 4, 61, 29, 0u, 0x10000000u);
    UBC_CHECK(49, 29, 51, 29, 1u, 0x00008880u);
    if (!mask)
        return 0;
    UBC_CHECK(39, 4, 41, 4, 1u, 0x40000005u);
    UBC_CHECK(38, 4, 40, 4, 1u, 0xa0000002u);
    UBC_CHECK(61, 0, 62, 5, 1u, 0x00020008u);
    UBC_CHECK(38, 4, 42, 29, 0u, 0x00802000u);
    UBC_CHECK(36, 4, 38, 4, 1u, 0x28000000u);
    UBC_CHECK(63, 2, 64, 7, 1u, 0x00000100u);
    UBC_CHECK(39, 6, 40, 1, 0u, 0x00000400u);
    UBC_CHECK(35, 5, 39, 30, 0u, 0x00004000u);
    if (!mask)
        return 0;
    UBC_CHECK(54, 6, 55, 1, 0u, 0x01000000u);
    UBC_CHECK(52, 1, 56, 1, 1u, 0x04000000u);
    UBC_CHECK(38, 4, 41, 29, 0u, 0xa0080082u);
    UBC_CHECK(55, 29, 56, 29, 0u, 0x82108000u);
    UBC_CHECK(51, 4, 54, 29, 0u, 0x40282000u);
    UBC_CHECK(36, 4, 40, 29, 0u, 0x00110208u);
    UBC_CHECK(51, 29, 54, 29, 1u, 0x000a0800u);
    UBC_CHECK(50, 29, 52, 29, 1u, 0x00012200u);
    if (!mask)
        return 0;
    UBC_CHECK(48, 29, 50, 29, 1u, 0x00002220u);
    UBC_CHECK(37, 4, 39, 4, 1u, 0x50000001u);
    UBC_CHECK(35, 4, 39, 29, 0u, 0x00080084u);
    UBC_CHECK(63, 0, 64, 5, 1u, 0x00100080u);
    UBC_CHECK(62, 0, 63, 5, 1u, 0x00080020u);
    UBC_CHECK(60, 0, 61, 5, 1u, 0x00010004u);
    UBC_CHECK(57, 29, 58, 29, 0u, 0x10800000u);
    UBC_CHECK(56, 4, 59, 29, 0u, 0x28000000u);
    if (!mask)
        return 0;
    UBC_CHECK(55, 4, 58, 29, 0u, 0x12000000u);
    UBC_CHECK(54, 4, 57, 29, 0u, 0x08800000u);
    UBC_CHECK(53, 4, 56, 29, 0u, 0x02200000u);
    UBC_CHECK(48, 29, 55, 29, 1u, 0x0000a000u);
    UBC_CHECK(39, 4, 43, 29, 0u, 0x02008000u);
    UBC_CHECK(35, 3, 39, 28, 0u, 0x00082000u);
    UBC_CHECK(59, 5, 63, 30, 0u, 0x00000001u);
    UBC_CHECK(58, 0, 63, 30, 1u, 0x00000001u);
    if (!mask)
        return 0;
    UBC_CHECK(62, 1, 63, 6, 1u, 0x00000002u);
    UBC_CHECK(60, 5, 64, 30, 0u, 0x00000002u);
    UBC_CHECK(59, 0, 64, 30, 1u, 0x00000002u);
    UBC_CHECK(40, 6, 42, 6, 0u, 0x00000010u);
    UBC_CHECK(48, 6, 49, 1, 0u, 0x00000100u);
    UBC_CHECK(38, 1, 40, 1, 1u, 0x00000400u);
    UBC_CHECK(36, 4, 37, 4, 1u, 0x00000800u);
    UBC_CHECK(43, 1, 51, 1, 1u, 0x00001000u);
    if (!mask)
        return 0;
    UBC_CHECK(37, 4, 38, 4, 1u, 0x00002000u);
    UBC_CHECK(49, 6, 51, 6, 0u, 0x00004000u);
    UBC_CHECK(38, 4, 39, 4, 1u, 0x00008000u);
    UBC_CHECK(36, 3, 40, 28, 0u, 0x00100000u);
    UBC_CHECK(35, 30, 40, 28, 1u, 0x00100000u);
    UBC_CHECK(37, 3, 41, 28, 0u, 0x00200000u);
    UBC_CHECK(36, 30, 41, 28, 1u, 0x00200000u);
    UBC_CHECK(50, 1, 54, 1, 1u, 0x00400000u);
    if (!mask)
        return 0;
    UBC_CHECK(45, 6, 46, 1, 0u, 0x00400000u);
    UBC_CHECK(36, 0, 41, 30, 1u, 0x00400000u);
    UBC_CHECK(55, 29, 58, 29, 1u, 0x00800000u);
    UBC_CHECK(38, 3, 42, 28, 0u, 0x00800000u);
    UBC_CHECK(37, 30, 42, 28, 1u, 0x00800000u);
    UBC_CHECK(45, 1, 47, 1, 1u, 0x01000000u);
    UBC_CHECK(37, 0, 42, 30, 1u, 0x01000000u);
    UBC_CHECK(39, 3, 43, 28, 0u, 0x02000000u);
    if (!mask)
        return 0;
    UBC_CHECK(38, 30, 43, 28, 1u, 0x02000000u);
    UBC_CHECK(55, 6, 56, 1, 0u, 0x04000000u);
    UBC_CHECK(38, 0, 43, 30, 1u, 0x04000000u);
    UBC_CHECK(59, 29, 60, 29, 0u, 0x08000000u);
    UBC_CHECK(40, 3, 44, 28, 0u, 0x08000000u);
    UBC_CHECK(40, 4, 44, 29, 0u, 0x08000000u);
    UBC_CHECK(39, 30, 44, 28, 1u, 0x08000000u);
    UBC_CHECK(58, 29, 61, 29, 1u, 0x10000000u);
    if (!mask)
        return 0;
    UBC_CHECK(41, 3, 45, 28, 0u, 0x10000000u);
    UBC_CHECK(41, 4, 45, 29, 0u, 0x10000000u);
    UBC_CHECK(58, 4, 62, 29, 0u, 0x20000000u);
    UBC_CHECK(42, 3, 46, 28, 0u, 0x20000000u);
    UBC_CHECK(42, 4, 46, 29, 0u, 0x20000000u);
    UBC_CHECK(59, 4, 63, 29, 0u, 0x40000000u);
    UBC_CHECK(57, 4, 59, 29, 0u, 0x40000000u);
    UBC_CHECK(43, 3, 47, 28, 0u, 0x40000000u);
    if (!mask)
        return 0;
    UBC_CHECK(43, 4, 47, 29, 0u, 0x40000000u);
    UBC_CHECK(60, 4, 64, 29, 0u, 0x80000000u);
    UBC_CHECK(44, 3, 48, 28, 0u, 0x80000000u);
    UBC_CHECK(44, 4, 48, 29, 0u, 0x80000000u);
#undef UBC_CHECK
    return mask;
}
