/*
 * Copyright (c) 2026, [Ribose Inc](https://www.ribose.com).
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

#ifndef RNP_CRYPTO_CPU_FEATURES_H_
#define RNP_CRYPTO_CPU_FEATURES_H_

/*
 * Compile-time and run-time SIMD feature detection used by the armour
 * base64/CRC-24 code (issue #2835).
 *
 * The x86_64 AVX2 path is compiled only with GCC and Clang, which provide
 * function target attributes and __builtin_cpu_supports(). Other compilers
 * and architectures build the portable scalar fallback only.
 */

#if (defined(__x86_64__) || defined(__amd64__)) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define RNP_HAVE_X86_AVX2 1
#define RNP_TARGET_AVX2 __attribute__((target("avx2")))
#define RNP_TARGET_AVX2_PCLMUL __attribute__((target("avx2,pclmul,ssse3")))
#else
#define RNP_HAVE_X86_AVX2 0
#endif

#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#define RNP_HAVE_AARCH64_NEON 1
#else
#define RNP_HAVE_AARCH64_NEON 0
#endif

/*
 * NEON carry-less multiply (PMULL) needs the optional crypto extension. Use
 * it when the compiler knows it is available, or compile the function with a
 * target attribute when GCC/Clang support that and detect it at run time.
 */
#if RNP_HAVE_AARCH64_NEON && defined(__ARM_FEATURE_CRYPTO)
#define RNP_HAVE_AARCH64_PMULL 1
#define RNP_AARCH64_CRYPTO_TARGET
#elif RNP_HAVE_AARCH64_NEON &&                        \
  ((defined(__clang__) && (__clang_major__ >= 10)) || \
   (defined(__GNUC__) && !defined(__clang__) && (__GNUC__ >= 10)))
#define RNP_HAVE_AARCH64_PMULL 1
#define RNP_AARCH64_CRYPTO_TARGET __attribute__((target("+crypto")))
#else
#define RNP_HAVE_AARCH64_PMULL 0
#endif

#if defined(__linux__) && RNP_HAVE_AARCH64_PMULL
#include <sys/auxv.h>
#ifndef HWCAP_PMULL
#define HWCAP_PMULL (1u << 4)
#endif
#endif

#if RNP_HAVE_X86_AVX2
namespace rnp {
inline bool
cpu_supports_avx2()
{
    static const bool supported = []() {
        __builtin_cpu_init();
        return __builtin_cpu_supports("avx2") != 0;
    }();
    return supported;
}

inline bool
cpu_supports_pclmul()
{
    static const bool supported = []() {
        __builtin_cpu_init();
        return __builtin_cpu_supports("pclmul") != 0;
    }();
    return supported;
}
} // namespace rnp
#endif

#if RNP_HAVE_AARCH64_PMULL
namespace rnp {
inline bool
cpu_supports_pmull()
{
#if defined(__APPLE__)
    return true;
#elif defined(__linux__)
    static const bool supported = (getauxval(AT_HWCAP) & (unsigned long) HWCAP_PMULL) != 0;
    return supported;
#elif defined(__ARM_FEATURE_CRYPTO)
    return true;
#else
    return false;
#endif
}
} // namespace rnp
#endif

#endif // RNP_CRYPTO_CPU_FEATURES_H_
