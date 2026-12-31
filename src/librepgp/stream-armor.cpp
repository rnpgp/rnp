/*
 * Copyright (c) 2017-2023, [Ribose Inc](https://www.ribose.com).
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

#include "config.h"
#include <stdlib.h>
#include <stdio.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#else
#include "uniwin.h"
#endif
#include <string>
#include <algorithm>
#include <cassert>
#include "stream-def.h"
#include "stream-armor.h"
#include "stream-packet.h"
#include "packet_metadata.hpp"
#include "str-utils.h"
#include "crypto/hash.hpp"
#include "crypto/cpu_features.h"
#include "utils.h"

#define ARMORED_BLOCK_SIZE (PGP_INPUT_CACHE_SIZE)
#define ARMORED_PEEK_BUF_SIZE 1024
#define ARMORED_MIN_LINE_LENGTH (16)
#define ARMORED_MAX_LINE_LENGTH (76)

typedef struct pgp_source_armored_param_t {
    pgp_source_t *    readsrc{}; /* source to read from */
    pgp_armored_msg_t type{};    /* type of the message */
    std::string       armorhdr;  /* minimized header, i.e. PUBLIC KEY FILE, MESSAGE, etc */
    uint8_t rest[ARMORED_BLOCK_SIZE]{}; /* unread decoded bytes, makes implementation easier */
    unsigned restlen{};                 /* number of bytes in rest */
    unsigned restpos{};    /* index of first unread byte in rest, restpos <= restlen */
    uint8_t  brest[3]{};   /* decoded 6-bit tail bytes */
    unsigned brestlen{};   /* number of bytes in brest */
    bool     eofb64{};     /* end of base64 stream reached */
    uint8_t  readcrc[3]{}; /* crc-24 from the armored data */
    bool     has_crc{};    /* message contains CRC line */
    std::unique_ptr<rnp::CRC24> crc_ctx{};   /* CTX used to calculate CRC */
    bool                        noheaders{}; /* only base64 data, no headers */
} pgp_source_armored_param_t;

/* Tracks packet boundaries and versions of the OpenPGP data flowing through
 * the armored destination, so that the CRC24 footer can be omitted where its
 * generation is prohibited by RFC 9580, 6.1: for the armored Transferable
 * (Secret) Public Key sequences of version 6 keys, the sequences of version 6
 * signatures, and the encrypted messages ending with a version 2 SEIPD packet.
 * Any parsing trouble marks the stream as untracked, keeping the footer. */
struct armor_crc_tracker_t {
    enum class State {
        Ptag, /* reading the packet tag octet */
        Len,  /* reading the length octets */
        Body  /* consuming the packet body */
    };

    State   st = State::Ptag;
    bool    new_fmt = false;   /* new-format header is being read */
    bool    chunk_len = false; /* reading a partial-length chunk length */
    bool    saw_b1 = false;    /* new-format: the first length octet is read */
    uint8_t b1 = 0;            /* the first length octet of a new-format header */
    uint8_t len_oct[4] = {0};
    size_t  len_have = 0;
    size_t  len_need = 0;
    int     pending_tag = -1; /* tag of the old-format header being completed */
    size_t  body_left = 0;
    bool    in_partial = false;
    bool    ver_seen = false;
    bool    tracked = true;
    int     first_tag = -1;
    int     last_tag = -1;
    int     last_ver = -1; /* version octet of the last packet's body, if any */
    bool    only_sigs = true;
    bool    all_sigs_v6 = true;
    bool    saw_key = false;
    bool    all_keys_v6 = true;

    static bool
    is_key_tag(int tag)
    {
        return (tag == PGP_PKT_SECRET_KEY) || (tag == PGP_PKT_PUBLIC_KEY) ||
               (tag == PGP_PKT_SECRET_SUBKEY) || (tag == PGP_PKT_PUBLIC_SUBKEY);
    }

    static bool
    tracked_tag(int tag)
    {
        return is_key_tag(tag) || (tag == PGP_PKT_SIGNATURE) || (tag == PGP_PKT_SE_IP_DATA);
    }

    void
    begin_body(int tag, size_t blen, bool partial)
    {
        if (first_tag < 0) {
            first_tag = tag;
        }
        if (tag != PGP_PKT_SIGNATURE) {
            only_sigs = false;
        }
        last_tag = tag;
        last_ver = -1;
        ver_seen = false;
        body_left = blen;
        in_partial = partial;
        st = State::Body;
    }

    void
    begin_header()
    {
        st = State::Ptag;
        saw_b1 = false;
        len_have = 0;
    }

    /* Complete a packet header (or a partial-length chunk length) and
     * switch to the body phase. */
    void
    finish_header(size_t blen, bool partial)
    {
        if (chunk_len) {
            /* no new packet: just more octets of the same body */
            body_left = blen;
            in_partial = partial;
            st = State::Body;
            return;
        }
        begin_body(pending_tag, blen, partial);
    }

    void
    account_version(uint8_t ver)
    {
        last_ver = ver;
        ver_seen = true;
        if (is_key_tag(last_tag)) {
            saw_key = true;
            /* version 6; the PGP_V6 enumerator needs the crypto-refresh build */
            all_keys_v6 = all_keys_v6 && (ver == 6);
        }
        if (last_tag == PGP_PKT_SIGNATURE) {
            all_sigs_v6 = all_sigs_v6 && (ver == 6);
        }
    }

    void
    feed(const uint8_t *buf, size_t len)
    {
        if (!tracked) {
            return;
        }
        while (len > 0) {
            switch (st) {
            case State::Ptag: {
                uint8_t ptag = *buf++;
                len--;
                if (!(ptag & PGP_PTAG_ALWAYS_SET)) {
                    tracked = false;
                    return;
                }
                new_fmt = ptag & PGP_PTAG_NEW_FORMAT;
                chunk_len = false;
                saw_b1 = false;
                len_have = 0;
                if (new_fmt) {
                    pending_tag = ptag & PGP_PTAG_NF_CONTENT_TAG_MASK;
                    st = State::Len;
                    len_need = 1;
                } else {
                    pending_tag = (ptag >> PGP_PTAG_OF_CONTENT_TAG_SHIFT) & 0x0f;
                    switch (ptag & PGP_PTAG_OF_LENGTH_TYPE_MASK) {
                    case PGP_PTAG_OLD_LEN_1:
                        len_need = 1;
                        st = State::Len;
                        break;
                    case PGP_PTAG_OLD_LEN_2:
                        len_need = 2;
                        st = State::Len;
                        break;
                    case PGP_PTAG_OLD_LEN_4:
                        len_need = 4;
                        st = State::Len;
                        break;
                    default:
                        /* indeterminate length */
                        tracked = false;
                        return;
                    }
                }
                break;
            }
            case State::Len: {
                uint8_t oct = *buf++;
                len--;
                if (!saw_b1) {
                    b1 = oct;
                    saw_b1 = true;
                    if (new_fmt) {
                        if (b1 < 192) {
                            finish_header(b1, false);
                            break;
                        }
                        if (b1 < 224) {
                            len_need = 1;
                            len_have = 0;
                            st = State::Len;
                            break;
                        }
                        if (b1 == 255) {
                            len_need = 4;
                            len_have = 0;
                            st = State::Len;
                            break;
                        }
                        /* partial body length */
                        finish_header((size_t) 1 << (b1 & 0x1f), true);
                        break;
                    }
                }
                len_oct[len_have++] = oct;
                if (len_have < len_need) {
                    break;
                }
                /* all length octets collected */
                size_t blen;
                if (new_fmt) {
                    if (b1 == 255) {
                        /* four-octet length */
                        blen = ((size_t) len_oct[0] << 24) | ((size_t) len_oct[1] << 16) |
                               ((size_t) len_oct[2] << 8) | len_oct[3];
                    } else {
                        blen = ((size_t)(b1 - 192) << 8) + len_oct[0] + 192;
                    }
                } else {
                    blen = 0;
                    for (size_t i = 0; i < len_need; i++) {
                        blen = (blen << 8) | len_oct[i];
                    }
                }
                finish_header(blen, false);
                break;
            }
            case State::Body: {
                if (!ver_seen && tracked_tag(last_tag) && (body_left > 0)) {
                    account_version(*buf++);
                    len--;
                    body_left--;
                    break;
                }
                size_t take = std::min(len, body_left);
                buf += take;
                len -= take;
                body_left -= take;
                if (body_left > 0) {
                    return;
                }
                if (in_partial) {
                    /* the next chunk length follows */
                    new_fmt = true;
                    chunk_len = true;
                    saw_b1 = false;
                    len_have = 0;
                    len_need = 1;
                    st = State::Len;
                    break;
                }
                begin_header();
                break;
            }
            }
        }
    }

    bool
    skip_crc() const
    {
        if (!tracked || (first_tag < 0)) {
            return false;
        }
        if (is_key_tag(first_tag)) {
            return saw_key && all_keys_v6;
        }
        if (only_sigs && (first_tag == PGP_PKT_SIGNATURE)) {
            return all_sigs_v6;
        }
        return (last_tag == PGP_PKT_SE_IP_DATA) && (last_ver == PGP_SE_IP_DATA_V2);
    }
};

typedef struct pgp_dest_armored_param_t {
    pgp_dest_t *      writedst{};
    pgp_armored_msg_t type{};    /* type of the message */
    char              eol[2]{};  /* end of line, all non-zeroes are written */
    unsigned          lout{};    /* chars written in current line */
    unsigned          llen{};    /* length of the base64 line, defaults to 76 as per RFC */
    uint8_t           tail[2]{}; /* bytes which didn't fit into 3-byte boundary */
    unsigned          tailc{};   /* number of bytes in tail */
    std::unique_ptr<rnp::CRC24> crc_ctx{}; /* CTX used to calculate CRC */
    armor_crc_tracker_t         tracker{}; /* packet/version tracking for the CRC decision */
} pgp_dest_armored_param_t;

static const uint8_t B64DEC[256] = {
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfd, 0xfd, 0xff, 0xff, 0xfd, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3e, 0xff,
  0xff, 0xff, 0x3f, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0xff, 0xff,
  0xff, 0xfe, 0xff, 0xff, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
  0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
  0x19, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21,
  0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
  0x31, 0x32, 0x33, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff};

#if RNP_HAVE_X86_AVX2
static inline bool
armor_use_avx2()
{
    static const bool supported = rnp::cpu_supports_avx2();
    return supported;
}

/* Map 32 base64 characters to 6-bit values. The mapped bytes are always
 * stored (the caller has spare room in its buffer); the returned mask has
 * one bit per valid byte so callers can find the first non-alphabet
 * character and only advance by that many bytes.
 *
 * lut_lo gives, for each low nibble, the bit set of high nibbles that form
 * a base64 character. roll gives the offset from the ASCII code to its
 * 6-bit value for each high nibble; '/' is the only character needing an
 * extra -3 adjustment. */
RNP_TARGET_AVX2 static inline __m256i
armor_b64_map32_avx2_vec(const uint8_t *src, uint32_t *mask)
{
    static const uint8_t lut_lo_arr[16] = {0xa8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf0,
                                           0x54,
                                           0x50,
                                           0x50,
                                           0x50,
                                           0x54};
    static const uint8_t bit_arr[16] = {1, 2, 4, 8, 16, 32, 64, 128, 0, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t roll_arr[16] = {
      0, 0, 19, 4, 0xbf, 0xbf, 0xb9, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0};
    const __m256i c = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(src));
    const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(c, 4), _mm256_set1_epi8(0x0f));
    const __m256i lo = _mm256_and_si256(c, _mm256_set1_epi8(0x0f));
    const __m256i allow =
      _mm256_shuffle_epi8(_mm256_broadcastsi128_si256(
                            _mm_loadu_si128(reinterpret_cast<const __m128i *>(lut_lo_arr))),
                          lo);
    const __m256i bit = _mm256_shuffle_epi8(
      _mm256_broadcastsi128_si256(_mm_loadu_si128(reinterpret_cast<const __m128i *>(bit_arr))),
      hi);
    const __m256i valid =
      _mm256_xor_si256(_mm256_cmpeq_epi8(_mm256_and_si256(allow, bit), _mm256_setzero_si256()),
                       _mm256_set1_epi8(-1));
    const __m256i roll = _mm256_shuffle_epi8(_mm256_broadcastsi128_si256(_mm_loadu_si128(
                                               reinterpret_cast<const __m128i *>(roll_arr))),
                                             hi);
    __m256i       val = _mm256_add_epi8(c, roll);
    const __m256i slash = _mm256_cmpeq_epi8(c, _mm256_set1_epi8('/'));
    val = _mm256_sub_epi8(val, _mm256_and_si256(slash, _mm256_set1_epi8(3)));
    *mask = static_cast<uint32_t>(_mm256_movemask_epi8(valid));
    return val;
}

RNP_TARGET_AVX2 static uint32_t
armor_b64_map_avx2(const uint8_t *src, uint8_t *dst)
{
    uint32_t mask = 0;
    __m256i  val = armor_b64_map32_avx2_vec(src, &mask);
    _mm256_storeu_si256(reinterpret_cast<__m256i *>(dst), val);
    return mask;
}
#endif

#if RNP_HAVE_AARCH64_NEON
/* Map 16 base64 characters to 6-bit values, also returning the per-byte
 * validity mask (0xff where the character is in the base64 alphabet). */
static inline uint8x16_t
armor_b64_map16_neon_vec(const uint8_t *src, uint8x16_t *valid_out)
{
    static const uint8_t lut_lo_arr[16] = {0xa8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf8,
                                           0xf0,
                                           0x54,
                                           0x50,
                                           0x50,
                                           0x50,
                                           0x54};
    static const uint8_t roll_arr[16] = {
      0, 0, 19, 4, 0xbf, 0xbf, 0xb9, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0};
    const uint8x16_t lut_lo = vld1q_u8(lut_lo_arr);
    const uint8x16_t roll = vld1q_u8(roll_arr);
    const uint8x16_t c = vld1q_u8(src);
    const uint8x16_t hi = vshrq_n_u8(c, 4);
    const uint8x16_t lo = vandq_u8(c, vdupq_n_u8(0x0f));
    const uint8x16_t allow = vqtbl1q_u8(lut_lo, lo);
    const uint8x16_t bit = vshlq_u8(vdupq_n_u8(1), vreinterpretq_s8_u8(hi));
    *valid_out = vcgtq_u8(vandq_u8(allow, bit), vdupq_n_u8(0));
    uint8x16_t       val = vaddq_u8(c, vqtbl1q_u8(roll, hi));
    const uint8x16_t slash = vceqq_u8(c, vdupq_n_u8('/'));
    return vbslq_u8(slash, vsubq_u8(val, vdupq_n_u8(3)), val);
}

/* Map 16 base64 characters to 6-bit values. The mapped bytes are always
 * stored (the caller has spare room in its buffer). Returns false and sets
 * first_invalid to the first non-alphabet position on failure. */
static inline bool
armor_b64_map_neon(const uint8_t *src, uint8_t *dst, size_t *first_invalid)
{
    uint8x16_t valid;
    uint8x16_t val = armor_b64_map16_neon_vec(src, &valid);
    vst1q_u8(dst, val);
    if (vminvq_u8(valid) == 0xff) {
        return true;
    }
    uint8_t m[16];
    vst1q_u8(m, valid);
    for (size_t i = 0; i < 16; i++) {
        if (m[i] != 0xff) {
            *first_invalid = i;
            break;
        }
    }
    return false;
}

/* Pack 16 six-bit values into the first 12 bytes of out. */
static inline void
armor_b64_pack16_neon(uint8_t *out, uint8x16_t vals)
{
    static const uint8_t shuf_arr[16] = {
      2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, 0x80, 0x80, 0x80, 0x80};
    const uint8x16_t shuf = vld1q_u8(shuf_arr);
    uint32x4_t       x = vreinterpretq_u32_u8(vals);
    uint32x4_t       y = vandq_u32(vshlq_n_u32(x, 18), vdupq_n_u32(0x00fc0000U));
    y = vorrq_u32(y, vandq_u32(vshlq_n_u32(x, 4), vdupq_n_u32(0x0003f000U)));
    y = vorrq_u32(y, vandq_u32(vshrq_n_u32(x, 10), vdupq_n_u32(0x00000fc0U)));
    y = vorrq_u32(y, vandq_u32(vshrq_n_u32(x, 24), vdupq_n_u32(0x0000003fU)));
    uint8x16_t packed = vqtbl1q_u8(vreinterpretq_u8_u32(y), shuf);
    uint64_t   low64 = vgetq_lane_u64(vreinterpretq_u64_u8(packed), 0);
    uint32_t   mid32 = vgetq_lane_u32(vreinterpretq_u32_u8(packed), 2);
    memcpy(out, &low64, 8);
    memcpy(out + 8, &mid32, 4);
}
#endif

static inline void
armor_b64_decode_scalar(uint8_t *&out, const uint8_t *in, size_t groups)
{
    for (size_t i = 0; i < groups; i++) {
        uint32_t b24 = ((uint32_t) in[0] << 18) | ((uint32_t) in[1] << 12) |
                       ((uint32_t) in[2] << 6) | (uint32_t) in[3];
        in += 4;
        *out++ = (uint8_t)(b24 >> 16);
        *out++ = (uint8_t)(b24 >> 8);
        *out++ = (uint8_t)(b24 & 0xff);
    }
}

#if RNP_HAVE_X86_AVX2
static inline void
armor_store12_avx2(uint8_t *dst, __m128i v)
{
    _mm_storel_epi64(reinterpret_cast<__m128i *>(dst), v);
    uint32_t tail = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 8)));
    memcpy(dst + 8, &tail, 4);
}

/* Pack 32 six-bit values into 24 bytes of out. */
RNP_TARGET_AVX2 static inline void
armor_b64_pack32_avx2(uint8_t *out, __m256i x)
{
    const __m256i shuf = _mm256_setr_epi8(2,
                                          1,
                                          0,
                                          6,
                                          5,
                                          4,
                                          10,
                                          9,
                                          8,
                                          14,
                                          13,
                                          12,
                                          -1,
                                          -1,
                                          -1,
                                          -1,
                                          2,
                                          1,
                                          0,
                                          6,
                                          5,
                                          4,
                                          10,
                                          9,
                                          8,
                                          14,
                                          13,
                                          12,
                                          -1,
                                          -1,
                                          -1,
                                          -1);
    __m256i y = _mm256_and_si256(_mm256_slli_epi32(x, 18), _mm256_set1_epi32(0x00fc0000));
    y = _mm256_or_si256(
      y, _mm256_and_si256(_mm256_slli_epi32(x, 4), _mm256_set1_epi32(0x0003f000)));
    y = _mm256_or_si256(
      y, _mm256_and_si256(_mm256_srli_epi32(x, 10), _mm256_set1_epi32(0x00000fc0)));
    y = _mm256_or_si256(
      y, _mm256_and_si256(_mm256_srli_epi32(x, 24), _mm256_set1_epi32(0x0000003f)));
    __m256i packed = _mm256_shuffle_epi8(y, shuf);
    armor_store12_avx2(out, _mm256_castsi256_si128(packed));
    armor_store12_avx2(out + 12, _mm256_extracti128_si256(packed, 1));
}

RNP_TARGET_AVX2 static void
armor_b64_decode_avx2(uint8_t *&out, const uint8_t *in, size_t groups)
{
    while (groups >= 8) {
        armor_b64_pack32_avx2(out, _mm256_loadu_si256(reinterpret_cast<const __m256i *>(in)));
        out += 24;
        in += 32;
        groups -= 8;
    }
    armor_b64_decode_scalar(out, in, groups);
}

RNP_TARGET_AVX2 static bool
armored_fast_decode_avx2(const uint8_t *src,
                         size_t         srclen,
                         uint8_t *      out,
                         const uint8_t *pending,
                         unsigned       pendinglen,
                         size_t *       outlen,
                         uint8_t        pending_out[3],
                         unsigned *     new_pendinglen)
{
    uint8_t  pbuf[4];
    unsigned p = pendinglen;
    for (unsigned j = 0; j < p; j++) {
        pbuf[j] = pending[j];
    }
    size_t i = 0;
    size_t op = 0;
    while (i < srclen) {
        if (((srclen - i) >= 32) && (B64DEC[src[i]] < 64)) {
            uint32_t mask = 0;
            __m256i  mapped = armor_b64_map32_avx2_vec(src + i, &mask);
            size_t   k = (mask == 0xffffffffU) ? 32 : (size_t) __builtin_ctz(~mask);
            if (p == 0) {
                size_t groups = k / 4;
                if (groups) {
                    armor_b64_pack32_avx2(out + op, mapped);
                    op += groups * 3;
                }
                size_t rem = k % 4;
                if (rem) {
                    uint8_t tmp[32];
                    _mm256_storeu_si256(reinterpret_cast<__m256i *>(tmp), mapped);
                    for (size_t j = 0; j < rem; j++) {
                        pbuf[j] = tmp[groups * 4 + j];
                    }
                    p = (unsigned) rem;
                }
            } else {
                uint8_t tmp[32];
                _mm256_storeu_si256(reinterpret_cast<__m256i *>(tmp), mapped);
                for (size_t j = 0; j < k; j++) {
                    pbuf[p++] = tmp[j];
                    if (p == 4) {
                        out[op++] = (uint8_t)((pbuf[0] << 2) | (pbuf[1] >> 4));
                        out[op++] = (uint8_t)((pbuf[1] << 4) | (pbuf[2] >> 2));
                        out[op++] = (uint8_t)((pbuf[2] << 6) | pbuf[3]);
                        p = 0;
                    }
                }
            }
            i += k;
            if (k == 32) {
                continue;
            }
        }
        uint8_t v = B64DEC[src[i]];
        if (v < 64) {
            pbuf[p++] = v;
            i++;
            if (p == 4) {
                out[op++] = (uint8_t)((pbuf[0] << 2) | (pbuf[1] >> 4));
                out[op++] = (uint8_t)((pbuf[1] << 4) | (pbuf[2] >> 2));
                out[op++] = (uint8_t)((pbuf[2] << 6) | pbuf[3]);
                p = 0;
            }
        } else if (v == 0xfd) {
            i++;
        } else {
            return false;
        }
    }
    for (unsigned j = 0; j < p; j++) {
        pending_out[j] = pbuf[j];
    }
    *new_pendinglen = p;
    *outlen = op;
    return true;
}
#endif

#if RNP_HAVE_AARCH64_NEON
static inline void
armor_b64_decode_neon(uint8_t *&out, const uint8_t *in, size_t groups)
{
    while (groups >= 4) {
        armor_b64_pack16_neon(out, vld1q_u8(in));
        out += 12;
        in += 16;
        groups -= 4;
    }
    armor_b64_decode_scalar(out, in, groups);
}

static bool
armored_fast_decode_neon(const uint8_t *src,
                         size_t         srclen,
                         uint8_t *      out,
                         const uint8_t *pending,
                         unsigned       pendinglen,
                         size_t *       outlen,
                         uint8_t        pending_out[3],
                         unsigned *     new_pendinglen)
{
    uint8_t  pbuf[4];
    unsigned p = pendinglen;
    for (unsigned j = 0; j < p; j++) {
        pbuf[j] = pending[j];
    }
    size_t i = 0;
    size_t op = 0;
    while (i < srclen) {
        if (((srclen - i) >= 16) && (B64DEC[src[i]] < 64)) {
            uint8x16_t valid;
            uint8x16_t mapped = armor_b64_map16_neon_vec(src + i, &valid);
            size_t     k;
            if (vminvq_u8(valid) == 0xff) {
                k = 16;
            } else {
                uint8_t m[16];
                vst1q_u8(m, valid);
                k = 0;
                while ((k < 16) && (m[k] == 0xff)) {
                    k++;
                }
            }
            if (p == 0) {
                size_t groups = k / 4;
                if (groups) {
                    armor_b64_pack16_neon(out + op, mapped);
                    op += groups * 3;
                }
                size_t rem = k % 4;
                if (rem) {
                    uint8_t tmp[16];
                    vst1q_u8(tmp, mapped);
                    for (size_t j = 0; j < rem; j++) {
                        pbuf[j] = tmp[groups * 4 + j];
                    }
                    p = (unsigned) rem;
                }
            } else {
                uint8_t tmp[16];
                vst1q_u8(tmp, mapped);
                for (size_t j = 0; j < k; j++) {
                    pbuf[p++] = tmp[j];
                    if (p == 4) {
                        out[op++] = (uint8_t)((pbuf[0] << 2) | (pbuf[1] >> 4));
                        out[op++] = (uint8_t)((pbuf[1] << 4) | (pbuf[2] >> 2));
                        out[op++] = (uint8_t)((pbuf[2] << 6) | pbuf[3]);
                        p = 0;
                    }
                }
            }
            i += k;
            if (k == 16) {
                continue;
            }
        }
        uint8_t v = B64DEC[src[i]];
        if (v < 64) {
            pbuf[p++] = v;
            i++;
            if (p == 4) {
                out[op++] = (uint8_t)((pbuf[0] << 2) | (pbuf[1] >> 4));
                out[op++] = (uint8_t)((pbuf[1] << 4) | (pbuf[2] >> 2));
                out[op++] = (uint8_t)((pbuf[2] << 6) | pbuf[3]);
                p = 0;
            }
        } else if (v == 0xfd) {
            i++;
        } else {
            return false;
        }
    }
    for (unsigned j = 0; j < p; j++) {
        pending_out[j] = pbuf[j];
    }
    *new_pendinglen = p;
    *outlen = op;
    return true;
}
#endif

static inline void
armored_decode_b64(uint8_t *&out, const uint8_t *in, size_t groups)
{
#if RNP_HAVE_AARCH64_NEON
    armor_b64_decode_neon(out, in, groups);
#elif RNP_HAVE_X86_AVX2
    if (armor_use_avx2()) {
        armor_b64_decode_avx2(out, in, groups);
    } else {
        armor_b64_decode_scalar(out, in, groups);
    }
#else
    armor_b64_decode_scalar(out, in, groups);
#endif
}

static inline bool
armored_fast_decode(const uint8_t *src,
                    size_t         srclen,
                    uint8_t *      out,
                    const uint8_t *pending,
                    unsigned       pendinglen,
                    size_t *       outlen,
                    uint8_t        pending_out[3],
                    unsigned *     new_pendinglen)
{
#if RNP_HAVE_AARCH64_NEON
    return armored_fast_decode_neon(
      src, srclen, out, pending, pendinglen, outlen, pending_out, new_pendinglen);
#elif RNP_HAVE_X86_AVX2
    if (armor_use_avx2()) {
        return armored_fast_decode_avx2(
          src, srclen, out, pending, pendinglen, outlen, pending_out, new_pendinglen);
    }
    return false;
#else
    (void) src;
    (void) srclen;
    (void) out;
    (void) pending;
    (void) pendinglen;
    (void) outlen;
    (void) pending_out;
    (void) new_pendinglen;
    return false;
#endif
}

/* Scan base64 input, stripping whitespace and decoding 6-bit values into
 * dptr, exactly like the historical scalar loop, with a SIMD fast path for
 * runs of alphabet characters. */
static bool
armored_scan_b64(
  uint8_t *&bptr, const uint8_t *bend, uint8_t *&dptr, bool noheaders, bool &eofb64)
{
    while (bptr < bend) {
#if RNP_HAVE_AARCH64_NEON
        if (((size_t)(bend - bptr) >= 16) && (B64DEC[*bptr] < 64)) {
            size_t first_invalid = 0;
            if (armor_b64_map_neon(bptr, dptr, &first_invalid)) {
                bptr += 16;
                dptr += 16;
                continue;
            }
            bptr += first_invalid;
            dptr += first_invalid;
        }
#elif RNP_HAVE_X86_AVX2
        if (armor_use_avx2() && ((size_t)(bend - bptr) >= 32) && (B64DEC[*bptr] < 64)) {
            uint32_t mask = armor_b64_map_avx2(bptr, dptr);
            if (mask == 0xffffffffU) {
                bptr += 32;
                dptr += 32;
                continue;
            }
            unsigned first_invalid = (unsigned) __builtin_ctz(~mask);
            bptr += first_invalid;
            dptr += first_invalid;
        }
#endif
        uint8_t bval = B64DEC[*(bptr++)];
        if (bval < 64) {
            *(dptr++) = bval;
        } else if (bval == 0xfe) {
            /* '=' means the base64 padding or the beginning of checksum */
            eofb64 = true;
            break;
        } else if (bval == 0xff) {
            auto ch = *(bptr - 1);
            /* OpenPGP message headers without the crc and without trailing = */
            if ((ch == CH_DASH) && !noheaders) {
                eofb64 = true;
                break;
            }
            RNP_LOG("wrong base64 character 0x%02hhX", ch);
            return false;
        }
    }
    return true;
}

static bool
armor_read_padding(pgp_source_t &src, size_t *read)
{
    char   st[64];
    size_t stlen = 0;

    if (!src.peek_line(st, 64, &stlen)) {
        return false;
    }

    if ((stlen == 1) || (stlen == 2)) {
        if ((st[0] != CH_EQ) || ((stlen == 2) && (st[1] != CH_EQ))) {
            return false;
        }

        *read = stlen;
        src.skip(stlen);
        return src.skip_eol_tolerant();
    } else if (stlen == 5) {
        *read = 0;
        return true;
    } else if ((stlen > 5) && !memcmp(st, ST_DASHES, 5)) {
        /* case with absent crc and 3-byte last chunk */
        *read = 0;
        return true;
    }
    return false;
}

static bool
base64_read_padding(pgp_source_t &src, size_t *read)
{
    uint8_t pad[16];
    size_t  padlen = sizeof(pad);

    /* we would allow arbitrary number of whitespaces/eols after the padding */
    if (!src.read(pad, padlen, &padlen)) {
        return false;
    }
    /* strip trailing whitespaces */
    while (padlen && (B64DEC[(uint8_t) pad[padlen - 1]] == 0xfd)) {
        padlen--;
    }
    /* check for '=' */
    for (size_t i = 0; i < padlen; i++) {
        if (pad[i] != CH_EQ) {
            RNP_LOG("wrong base64 padding: %.*s", (int) padlen, (const char *) pad);
            return false;
        }
    }
    if (padlen > 2) {
        RNP_LOG("wrong base64 padding length %zu.", padlen);
        return false;
    }
    if (!src.eof()) {
        RNP_LOG("warning: extra data after the base64 stream.");
    }
    *read = padlen;
    return true;
}

static bool
armor_read_crc(pgp_source_armored_param_t *param)
{
    uint8_t dec[4] = {0};
    char    crc[8] = {0};
    size_t  clen = 0;

    /* A blank or whitespace-only line may precede the CRC line, see issue #2642 */
    if (!param->readsrc->skip_chars("\r\n \t")) {
        return false;
    }
    if (!param->readsrc->peek_line(crc, sizeof(crc), &clen)) {
        return false;
    }

    if ((clen != 5) || (crc[0] != CH_EQ)) {
        return false;
    }

    for (size_t i = 0; i < sizeof(dec); i++) {
        const uint8_t value = B64DEC[(uint8_t) crc[i + 1]];
        if (value >= 64) {
            return false;
        }
        dec[i] = value;
    }

    param->readcrc[0] = (dec[0] << 2) | ((dec[1] >> 4) & 0x0F);
    param->readcrc[1] = (dec[1] << 4) | ((dec[2] >> 2) & 0x0F);
    param->readcrc[2] = (dec[2] << 6) | dec[3];

    param->has_crc = true;

    param->readsrc->skip(5);
    return param->readsrc->skip_eol_tolerant();
}

static bool
armor_read_trailer(pgp_source_armored_param_t *param)
{
    /* Space or tab could get between armor and trailer, see issue #2199 */
    if (!param->readsrc->skip_chars("\r\n \t")) {
        return false;
    }

    std::string st = ST_ARMOR_END + param->armorhdr + ST_DASHES;
    std::string str(st.size(), 0);
    if (!param->readsrc->peek_eq(&str.front(), str.size()) || (st != str)) {
        return false;
    }
    param->readsrc->skip(st.size());
    (void) param->readsrc->skip_chars("\t ");
    (void) param->readsrc->skip_eol_tolerant();
    return true;
}

static bool
armored_update_crc(pgp_source_armored_param_t *param,
                   const void *                buf,
                   size_t                      len,
                   bool                        finish = false)
{
    if (param->noheaders) {
        return true;
    }
    try {
        param->crc_ctx->add(buf, len);
        if (!finish) {
            return true;
        }
        auto crc = param->crc_ctx->finish();
        if (param->has_crc && (memcmp(param->readcrc, crc.data(), 3) != 0)) {
            RNP_LOG("Warning: CRC mismatch");
        }
        return true;
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return false;
    }
}

static bool
armored_src_read(pgp_source_t *src, void *buf, size_t len, size_t *readres)
{
    pgp_source_armored_param_t *param = (pgp_source_armored_param_t *) src->param;
    uint8_t                     decbuf[ARMORED_BLOCK_SIZE + 4 + 64]; /* decoded 6-bit values */
    uint8_t *                   bufptr = (uint8_t *) buf; /* for better readability below */
    uint8_t *b64buf, *bptr, *bend; /* pointer to input data in source cache */
    uint8_t *dptr, *dend, *pend;   /* pointers to decoded data in decbuf: working pointer, last
                                      available byte, last byte to process */
    uint32_t b24;
    size_t   read = 0;
    size_t   left = len;
    size_t   eqcount = 0; /* number of '=' at the end of base64 stream */

    if (!param) {
        return false;
    }

    /* checking whether there are some decoded bytes */
    if (param->restpos < param->restlen) {
        if (param->restlen - param->restpos >= len) {
            memcpy(bufptr, &param->rest[param->restpos], len);
            param->restpos += len;
            try {
                param->crc_ctx->add(bufptr, len);
            } catch (const std::exception &e) {
                RNP_LOG("%s", e.what());
                return false;
            }
            *readres = len;
            return true;
        } else {
            left = len - (param->restlen - param->restpos);
            memcpy(bufptr, &param->rest[param->restpos], len - left);
            param->restpos = param->restlen = 0;
            bufptr += len - left;
        }
    }

    if (param->eofb64) {
        *readres = len - left;
        return true;
    }

    memcpy(decbuf, param->brest, param->brestlen);
    dend = decbuf + param->brestlen;

    do {
        if (!param->readsrc->peek(NULL, sizeof(param->readsrc->cache->buf), &read)) {
            return false;
        }
        if (!read) {
            RNP_LOG("premature end of armored input");
            return false;
        }

        b64buf = param->readsrc->cache->buf + param->readsrc->cache->pos;

        /* Fast path: decode a clean chunk directly into the output buffer,
         * fusing the SIMD character mapping and 3-byte packing. Anything
         * for the generic path (padding, trailer or an invalid character)
         * is left for the code below. */
        if (!param->noheaders && ((size_t)(dend - decbuf) <= 3)) {
            unsigned plen = (unsigned) (dend - decbuf);
            size_t   max_out = ((size_t)(dend - decbuf) + read) / 4 * 3;
            size_t   produced = 0;
            uint8_t  newpend[3] = {0};
            unsigned newplen = 0;
            if ((left >= max_out + 32) &&
                armored_fast_decode(
                  b64buf, read, bufptr, decbuf, plen, &produced, newpend, &newplen)) {
                if (newplen) {
                    memcpy(decbuf, newpend, newplen);
                }
                dend = decbuf + newplen;
                bufptr += produced;
                left -= produced;
                param->readsrc->skip(read);
                continue;
            }
        }

        dptr = dend;
        bptr = b64buf;
        bend = b64buf + read;
        if (!armored_scan_b64(bptr, bend, dptr, param->noheaders, param->eofb64)) {
            return false;
        }

        dend = dptr;
        dptr = decbuf;
        /* Processing full 4s which will go directly to the buf.
           After this left < 3 or decbuf has < 4 bytes */
        if ((size_t)(dend - dptr) / 4 * 3 < left) {
            pend = decbuf + (dend - dptr) / 4 * 4;
            left -= (dend - dptr) / 4 * 3;
        } else {
            pend = decbuf + (left / 3) * 4;
            left -= left / 3 * 3;
        }

        /* this one would the most performance-consuming part for large chunks */
        armored_decode_b64(bufptr, dptr, (size_t)(pend - dptr) / 4);
        dptr = pend;

        /* moving rest to the beginning of decbuf */
        memmove(decbuf, dptr, dend - dptr);
        dend = decbuf + (dend - dptr);

        /* skip already processed data */
        if (!param->eofb64) {
            /* all input is base64 data or eol/spaces, so skipping it */
            param->readsrc->skip(read);
            /* check for eof for base64-encoded data without headers */
            if (param->noheaders && param->readsrc->eof()) {
                param->readsrc->skip(read);
                param->eofb64 = true;
            } else {
                continue;
            }
        } else {
            /* '=' reached, bptr points on it */
            param->readsrc->skip(bptr - b64buf - 1);
        }

        /* end of base64 data */
        if (param->noheaders) {
            if (!base64_read_padding(*param->readsrc, &eqcount)) {
                return false;
            }
            break;
        }
        /* reading b64 padding if any */
        if (!armor_read_padding(*param->readsrc, &eqcount)) {
            RNP_LOG("wrong padding");
            return false;
        }
        /* reading crc */
        if (!armor_read_crc(param)) {
            RNP_LOG("Warning: missing or malformed CRC line");
        }
        /* reading armor trailing line */
        if (!armor_read_trailer(param)) {
            RNP_LOG("wrong armor trailer");
            return false;
        }
        break;
    } while (left >= 3);

    /* process bytes left in decbuf */

    dptr = decbuf;
    pend = decbuf + (dend - decbuf) / 4 * 4;
    bptr = param->rest;
    armored_decode_b64(bptr, dptr, (size_t)(pend - dptr) / 4);
    dptr = pend;

    if (!armored_update_crc(param, buf, bufptr - (uint8_t *) buf)) {
        return false;
    }

    if (param->eofb64) {
        if ((dend - dptr + eqcount) % 4 != 0) {
            RNP_LOG("wrong b64 padding");
            return false;
        }

        if (eqcount == 1) {
            b24 = (*dptr << 10) | (*(dptr + 1) << 4) | (*(dptr + 2) >> 2);
            *bptr++ = b24 >> 8;
            *bptr++ = b24 & 0xff;
        } else if (eqcount == 2) {
            *bptr++ = (*dptr << 2) | (*(dptr + 1) >> 4);
        }

        /* Calculate CRC after reading whole input stream */
        if (!armored_update_crc(param, param->rest, bptr - param->rest, true)) {
            return false;
        }
    } else {
        /* few bytes which do not fit to 4 boundary */
        for (int i = 0; i < dend - dptr; i++) {
            param->brest[i] = *(dptr + i);
        }
        param->brestlen = dend - dptr;
    }

    param->restlen = bptr - param->rest;

    /* check whether we have some bytes to add */
    if ((left > 0) && (param->restlen > 0)) {
        read = left > param->restlen ? param->restlen : left;
        memcpy(bufptr, param->rest, read);
        if (!param->eofb64 && !armored_update_crc(param, bufptr, read)) {
            return false;
        }
        left -= read;
        param->restpos += read;
    }

    *readres = len - left;
    return true;
}

static void
armored_src_close(pgp_source_t *src)
{
    auto param = (pgp_source_armored_param_t *) src->param;
    delete param;
    src->param = NULL;
}

/** @brief finds armor header position in the buffer, returning position of header or
           *std::string::npos. hdrlen will contain the length of the header.
           type will contain content type, i.e. MESSAGE, PUBLIC KEY, whatever.
 **/
static size_t
find_armor_header(const std::string &str, size_t &hdrlen, std::string &type)
{
    size_t bg_len = strlen(ST_ARMOR_BEGIN);
    size_t pos = str.find(ST_ARMOR_BEGIN);
    if (pos == std::string::npos) {
        return pos;
    }
    size_t end = str.find(ST_DASHES, pos + bg_len);
    if (end == std::string::npos) {
        return end;
    }
    hdrlen = end + 5;
    type.assign(str.begin() + pos + bg_len, str.begin() + end);
    return pos;
}

static pgp_armored_msg_t
armor_str_to_data_type(const std::string &str)
{
    if ((str == "MESSAGE") || (str == "ARMORED FILE")) {
        return PGP_ARMORED_MESSAGE;
    }
    if ((str == "PUBLIC KEY BLOCK") || (str == "PUBLIC KEY")) {
        return PGP_ARMORED_PUBLIC_KEY;
    }
    if ((str == "SECRET KEY BLOCK") || (str == "SECRET KEY") || (str == "PRIVATE KEY BLOCK") ||
        (str == "PRIVATE KEY")) {
        return PGP_ARMORED_SECRET_KEY;
    }
    if (str == "SIGNATURE") {
        return PGP_ARMORED_SIGNATURE;
    }
    return PGP_ARMORED_UNKNOWN;
}

pgp_armored_msg_t
rnp_armor_guess_type(pgp_source_t *src)
{
    uint8_t ptag;

    if (!src->peek_eq(&ptag, 1)) {
        return PGP_ARMORED_UNKNOWN;
    }

    int type = get_packet_type(ptag);
    if (type < 0) {
        return PGP_ARMORED_UNKNOWN;
    }
    return pgp::packet_spec(static_cast<pgp_pkt_type_t>(type)).armor;
}

static pgp_armored_msg_t
rnp_armored_guess_type_by_readahead(pgp_source_t *src)
{
    if (!src->cache) {
        return PGP_ARMORED_UNKNOWN;
    }

    pgp_source_t armorsrc = {0};
    pgp_source_t memsrc = {0};
    size_t       read;
    // peek as much as the cache can take
    bool cache_res = src->peek(NULL, sizeof(src->cache->buf), &read);
    if (!cache_res || !read ||
        init_mem_src(&memsrc,
                     src->cache->buf + src->cache->pos,
                     src->cache->len - src->cache->pos,
                     false)) {
        return PGP_ARMORED_UNKNOWN;
    }
    pgp_armored_msg_t guessed = PGP_ARMORED_UNKNOWN;
    {
        /* The readahead window may cut a valid armored message in half, so
         * this speculative parse must not report a missing CRC line or a
         * wrong trailer: the real parse that follows logs real problems
         * (issue #1801). */
        rnp::LogStop logstop;
        rnp_result_t res = init_armored_src(&armorsrc, &memsrc);
        if (res) {
            memsrc.close();
            return PGP_ARMORED_UNKNOWN;
        }
        guessed = rnp_armor_guess_type(&armorsrc);
    }
    armorsrc.close();
    memsrc.close();
    return guessed;
}

static std::string
peek_armor_header(pgp_source_t &src, size_t *skip, bool check)
{
    std::string hdr(ARMORED_PEEK_BUF_SIZE, '\0');
    size_t      read = 0;
    if (skip) {
        *skip = 0;
    }
    if (!src.peek(&hdr.front(), hdr.size(), &read) || (read < 20)) {
        return "";
    }
    hdr.resize(read);

    std::string type;
    size_t      armhdrlen = 0;
    size_t      pos = find_armor_header(hdr, armhdrlen, type);
    if (pos == std::string::npos) {
        return "";
    }

    /* if there are non-whitespaces before the armor header then issue warning */
    for (size_t idx = 0; check && (idx < pos); idx++) {
        if (B64DEC[(uint8_t) hdr[idx]] != 0xfd) {
            RNP_LOG("extra data before the header line");
            break;
        }
    }

    if (skip) {
        *skip = armhdrlen;
    }
    return type;
}

pgp_armored_msg_t
rnp_armored_get_type(pgp_source_t *src)
{
    auto guessed = rnp_armored_guess_type_by_readahead(src);
    if (guessed != PGP_ARMORED_UNKNOWN) {
        return guessed;
    }
    return armor_str_to_data_type(peek_armor_header(*src, nullptr, false));
}

static bool
armor_parse_header(pgp_source_armored_param_t *param)
{
    size_t      skip = 0;
    std::string hdr = peek_armor_header(*param->readsrc, &skip, true);
    if (hdr.empty()) {
        RNP_LOG("no armor header");
        return false;
    }

    param->type = armor_str_to_data_type(hdr);
    if (param->type == PGP_ARMORED_UNKNOWN) {
        RNP_LOG("unknown armor header");
        return false;
    }

    param->armorhdr = std::move(hdr);
    param->readsrc->skip(skip);
    param->readsrc->skip_chars("\t ");
    return true;
}

static bool
armor_skip_line(pgp_source_t &src)
{
    char header[ARMORED_PEEK_BUF_SIZE] = {0};
    do {
        size_t hdrlen = 0;
        bool   res = src.peek_line(header, sizeof(header), &hdrlen);
        if (hdrlen) {
            src.skip(hdrlen);
        }
        if (res || (hdrlen < sizeof(header) - 1)) {
            return res;
        }
    } while (1);
}

static bool
is_base64_line(const char *line, size_t len)
{
    for (size_t i = 0; i < len && line[i]; i++) {
        if (B64DEC[(uint8_t) line[i]] == 0xff)
            return false;
    }
    return true;
}

static bool
armor_header_known(const std::string &name)
{
    return (name == ST_HEADER_VERSION) || (name == ST_HEADER_COMMENT) ||
           (name == ST_HEADER_CHARSET) || (name == ST_HEADER_HASH);
}

static bool
armor_parse_headers(pgp_source_armored_param_t *param)
{
    std::vector<char> header(ARMORED_PEEK_BUF_SIZE, '\0');

    do {
        /* stray carriage returns may be left after the previous line, e.g. in
         * files round-tripped through windows text mode */
        (void) param->readsrc->skip_chars("\r");
        size_t hdrlen = 0;
        if (!param->readsrc->peek_line(header.data(), header.size(), &hdrlen)) {
            /* if line is too long let's cut it to the reasonable size */
            param->readsrc->skip(hdrlen);
            if ((hdrlen != header.size() - 1) || !armor_skip_line(*param->readsrc)) {
                RNP_LOG("failed to peek line: unexpected end of data");
                return false;
            }
            RNP_LOG("Too long armor header - truncated.");
        } else if (hdrlen) {
            if (is_base64_line(header.data(), hdrlen)) {
                RNP_LOG("Warning: no empty line after the base64 headers");
                return true;
            }
            param->readsrc->skip(hdrlen);
            if (rnp::is_blank_line(header.data(), hdrlen)) {
                return param->readsrc->skip_eol_tolerant();
            }
        } else {
            /* empty line - end of the headers */
            return param->readsrc->skip_eol_tolerant();
        }

        std::string hdrst(header.begin(), header.begin() + hdrlen);
        size_t      pos = hdrst.find(": ");
        if ((pos != std::string::npos) && armor_header_known(hdrst.substr(0, pos + 2))) {
            // do nothing at the moment, just check whether header is known
        } else {
            RNP_LOG("unknown header '%s'", hdrst.c_str());
        }

        if (!param->readsrc->skip_eol_tolerant()) {
            return false;
        }
    } while (1);
}

rnp_result_t
init_armored_src(pgp_source_t *src, pgp_source_t *readsrc, bool noheaders)
{
    if (!init_src_common(src, 0)) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    pgp_source_armored_param_t *param = new (std::nothrow) pgp_source_armored_param_t();
    if (!param) {
        RNP_LOG("allocation failed");
        return RNP_ERROR_OUT_OF_MEMORY;
    }

    param->readsrc = readsrc;
    param->noheaders = noheaders;
    src->param = param;
    src->raw_read = armored_src_read;
    src->raw_close = armored_src_close;
    src->type = PGP_STREAM_ARMORED;

    /* base64 data only */
    if (noheaders) {
        return RNP_SUCCESS;
    }

    /* initialize crc context */
    param->crc_ctx = rnp::CRC24::create();
    /* parsing armored header */
    rnp_result_t errcode = RNP_ERROR_GENERIC;
    if (!armor_parse_header(param)) {
        errcode = RNP_ERROR_BAD_FORMAT;
        goto finish;
    }
    /* eol */
    if (!param->readsrc->skip_eol_tolerant()) {
        RNP_LOG("no eol after the armor header");
        errcode = RNP_ERROR_BAD_FORMAT;
        goto finish;
    }
    /* parsing headers */
    if (!armor_parse_headers(param)) {
        RNP_LOG("failed to parse headers");
        errcode = RNP_ERROR_BAD_FORMAT;
        goto finish;
    }

    /* now we are good to go with base64-encoded data */
    errcode = RNP_SUCCESS;
finish:
    if (errcode) {
        src->close();
    }
    return errcode;
}

/** @brief Write message header to the dst. */
static void
armor_write_message_header(pgp_dest_armored_param_t *param, bool finish)
{
    const char *str = finish ? ST_ARMOR_END : ST_ARMOR_BEGIN;
    dst_write(param->writedst, str, strlen(str));
    switch (param->type) {
    case PGP_ARMORED_PUBLIC_KEY:
        str = "PUBLIC KEY BLOCK";
        break;
    case PGP_ARMORED_SECRET_KEY:
        str = "PRIVATE KEY BLOCK";
        break;
    case PGP_ARMORED_SIGNATURE:
        str = "SIGNATURE";
        break;
    case PGP_ARMORED_MESSAGE:
    default:
        str = "MESSAGE";
        break;
    }
    dst_write(param->writedst, str, strlen(str));
    dst_write(param->writedst, ST_DASHES, strlen(ST_DASHES));
}

static void
armor_write_eol(pgp_dest_armored_param_t *param)
{
    if (param->eol[0]) {
        dst_write(param->writedst, &param->eol[0], 1);
    }
    if (param->eol[1]) {
        dst_write(param->writedst, &param->eol[1], 1);
    }
}

static void
armor_append_eol(pgp_dest_armored_param_t *param, uint8_t *&ptr)
{
    if (param->eol[0]) {
        *ptr++ = param->eol[0];
    }
    if (param->eol[1]) {
        *ptr++ = param->eol[1];
    }
}

/* Base 64 encoded table, quadruplicated to save cycles on use & 0x3f operation  */
static const uint8_t B64ENC[256] = {
  'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R',
  'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j',
  'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '0', '1',
  '2', '3', '4', '5', '6', '7', '8', '9', '+', '/', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H',
  'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
  'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r',
  's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
  '+', '/', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
  'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h',
  'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '+', '/', 'A', 'B', 'C', 'D', 'E', 'F',
  'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X',
  'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p',
  'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7',
  '8', '9', '+', '/'};

static void
armored_encode3(uint8_t *out, uint8_t *in)
{
    out[0] = B64ENC[in[0] >> 2];
    out[1] = B64ENC[((in[0] << 4) | (in[1] >> 4)) & 0xff];
    out[2] = B64ENC[((in[1] << 2) | (in[2] >> 6)) & 0xff];
    out[3] = B64ENC[in[2] & 0xff];
}

static inline uint8_t *
armored_encode_b64_scalar(uint8_t *out, const uint8_t *in, size_t groups)
{
    for (size_t i = 0; i < groups; i++) {
        uint32_t t = ((uint32_t) in[0] << 16) | ((uint32_t) in[1] << 8) | (uint32_t) in[2];
        in += 3;
        *out++ = B64ENC[(t >> 18) & 0xff];
        *out++ = B64ENC[(t >> 12) & 0xff];
        *out++ = B64ENC[(t >> 6) & 0xff];
        *out++ = B64ENC[t & 0xff];
    }
    return out;
}

#if RNP_HAVE_X86_AVX2
RNP_TARGET_AVX2 static inline __m256i
armor_b64_ascii_avx2(__m256i idx)
{
    __m256i r = _mm256_add_epi8(idx, _mm256_set1_epi8(65));
    r = _mm256_add_epi8(
      r, _mm256_and_si256(_mm256_cmpgt_epi8(idx, _mm256_set1_epi8(25)), _mm256_set1_epi8(6)));
    r = _mm256_add_epi8(
      r,
      _mm256_and_si256(_mm256_cmpgt_epi8(idx, _mm256_set1_epi8(51)), _mm256_set1_epi8(-75)));
    r = _mm256_add_epi8(
      r,
      _mm256_and_si256(_mm256_cmpgt_epi8(idx, _mm256_set1_epi8(61)), _mm256_set1_epi8(-15)));
    r = _mm256_add_epi8(
      r, _mm256_and_si256(_mm256_cmpgt_epi8(idx, _mm256_set1_epi8(62)), _mm256_set1_epi8(3)));
    return r;
}

RNP_TARGET_AVX2 static uint8_t *
armored_encode_b64_avx2(uint8_t *out, const uint8_t *in, size_t groups)
{
    const __m256i shuf = _mm256_setr_epi8(0,
                                          1,
                                          2,
                                          -1,
                                          3,
                                          4,
                                          5,
                                          -1,
                                          6,
                                          7,
                                          8,
                                          -1,
                                          9,
                                          10,
                                          11,
                                          -1,
                                          0,
                                          1,
                                          2,
                                          -1,
                                          3,
                                          4,
                                          5,
                                          -1,
                                          6,
                                          7,
                                          8,
                                          -1,
                                          9,
                                          10,
                                          11,
                                          -1);
    const __m256i m0 = _mm256_set1_epi32(0x0000003f);
    const __m256i m1 = _mm256_set1_epi32(0x00000f00);
    const __m256i m2 = _mm256_set1_epi32(0x00003000);
    const __m256i m3 = _mm256_set1_epi32(0x003c0000);
    const __m256i m4 = _mm256_set1_epi32(0x00030000);
    const __m256i m5 = _mm256_set1_epi32(0x3f000000);
    while (groups >= 8) {
        __m128i lo = _mm_loadu_si128(reinterpret_cast<const __m128i *>(in));
        __m128i hi;
        if (groups >= 10) {
            hi = _mm_loadu_si128(reinterpret_cast<const __m128i *>(in + 12));
        } else {
            hi = _mm_loadl_epi64(reinterpret_cast<const __m128i *>(in + 12));
            uint32_t tail4;
            memcpy(&tail4, in + 20, 4);
            hi =
              _mm_or_si128(hi, _mm_slli_si128(_mm_cvtsi32_si128(static_cast<int>(tail4)), 8));
        }
        __m256i v = _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);
        __m256i x = _mm256_shuffle_epi8(v, shuf);
        __m256i y = _mm256_and_si256(_mm256_srli_epi32(x, 2), m0);
        y = _mm256_or_si256(y, _mm256_and_si256(_mm256_srli_epi32(x, 4), m1));
        y = _mm256_or_si256(y, _mm256_and_si256(_mm256_slli_epi32(x, 12), m2));
        y = _mm256_or_si256(y, _mm256_and_si256(_mm256_slli_epi32(x, 10), m3));
        y = _mm256_or_si256(y, _mm256_and_si256(_mm256_srli_epi32(x, 6), m4));
        y = _mm256_or_si256(y, _mm256_and_si256(_mm256_slli_epi32(x, 8), m5));
        _mm256_storeu_si256(reinterpret_cast<__m256i *>(out), armor_b64_ascii_avx2(y));
        in += 24;
        out += 32;
        groups -= 8;
    }
    return armored_encode_b64_scalar(out, in, groups);
}
#endif

#if RNP_HAVE_AARCH64_NEON
static inline uint8_t *
armored_encode_b64_neon(uint8_t *out, const uint8_t *in, size_t groups)
{
    static const uint8_t shuf_arr[16] = {
      0, 1, 2, 0x80, 3, 4, 5, 0x80, 6, 7, 8, 0x80, 9, 10, 11, 0x80};
    const uint8x16_t shuf = vld1q_u8(shuf_arr);
    uint8x16x4_t     alphabet;
    alphabet.val[0] = vld1q_u8(B64ENC + 0);
    alphabet.val[1] = vld1q_u8(B64ENC + 16);
    alphabet.val[2] = vld1q_u8(B64ENC + 32);
    alphabet.val[3] = vld1q_u8(B64ENC + 48);
    const uint32x4_t m0 = vdupq_n_u32(0x0000003fU);
    const uint32x4_t m1 = vdupq_n_u32(0x00000f00U);
    const uint32x4_t m2 = vdupq_n_u32(0x00003000U);
    const uint32x4_t m3 = vdupq_n_u32(0x003c0000U);
    const uint32x4_t m4 = vdupq_n_u32(0x00030000U);
    const uint32x4_t m5 = vdupq_n_u32(0x3f000000U);
    while (groups >= 4) {
        uint8x16_t raw;
        if (groups >= 6) {
            raw = vld1q_u8(in);
        } else {
            uint64_t lo64;
            uint32_t hi32;
            memcpy(&lo64, in, 8);
            memcpy(&hi32, in + 8, 4);
            raw = vreinterpretq_u8_u64(
              vcombine_u64(vcreate_u64(lo64), vcreate_u64((uint64_t) hi32)));
        }
        uint32x4_t x = vreinterpretq_u32_u8(vqtbl1q_u8(raw, shuf));
        uint32x4_t y = vandq_u32(vshrq_n_u32(x, 2), m0);
        y = vorrq_u32(y, vandq_u32(vshrq_n_u32(x, 4), m1));
        y = vorrq_u32(y, vandq_u32(vshlq_n_u32(x, 12), m2));
        y = vorrq_u32(y, vandq_u32(vshlq_n_u32(x, 10), m3));
        y = vorrq_u32(y, vandq_u32(vshrq_n_u32(x, 6), m4));
        y = vorrq_u32(y, vandq_u32(vshlq_n_u32(x, 8), m5));
        vst1q_u8(out, vqtbl4q_u8(alphabet, vreinterpretq_u8_u32(y)));
        in += 12;
        out += 16;
        groups -= 4;
    }
    return armored_encode_b64_scalar(out, in, groups);
}
#endif

static inline uint8_t *
armored_encode_b64(uint8_t *out, const uint8_t *in, size_t nbytes)
{
    size_t groups = nbytes / 3;
#if RNP_HAVE_AARCH64_NEON
    return armored_encode_b64_neon(out, in, groups);
#elif RNP_HAVE_X86_AVX2
    if (armor_use_avx2()) {
        return armored_encode_b64_avx2(out, in, groups);
    }
    return armored_encode_b64_scalar(out, in, groups);
#else
    return armored_encode_b64_scalar(out, in, groups);
#endif
}

static rnp_result_t
armored_dst_write(pgp_dest_t *dst, const void *buf, size_t len)
{
    pgp_dest_armored_param_t *param = (pgp_dest_armored_param_t *) dst->param;
    if (!param) {
        RNP_LOG("wrong param");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    /* update crc */
    bool base64 = param->type == PGP_ARMORED_BASE64;
    if (!base64) {
        param->tracker.feed((const uint8_t *) buf, len);
        try {
            param->crc_ctx->add(buf, len);
        } catch (const std::exception &e) {
            RNP_LOG("%s", e.what());
            return RNP_ERROR_BAD_STATE;
        }
    }

    uint8_t  encbuf[PGP_INPUT_CACHE_SIZE / 2];
    uint8_t *bufptr = (uint8_t *) buf;
    uint8_t *bufend = bufptr + len;
    uint8_t *encptr = encbuf;
    /* processing tail if any */
    if (len + param->tailc < 3) {
        memcpy(&param->tail[param->tailc], buf, len);
        param->tailc += len;
        return RNP_SUCCESS;
    } else if (param->tailc > 0) {
        uint8_t dec3[3] = {0};
        memcpy(dec3, param->tail, param->tailc);
        memcpy(&dec3[param->tailc], bufptr, 3 - param->tailc);
        bufptr += 3 - param->tailc;
        param->tailc = 0;
        armored_encode3(encptr, dec3);
        encptr += 4;
        param->lout += 4;
        if (param->lout == param->llen) {
            armor_append_eol(param, encptr);
            param->lout = 0;
        }
    }

    /* this version prints whole chunks, so rounding down to the closest 4 */
    auto adjusted_llen = param->llen & ~3;
    /* number of input bytes to form a whole line of output, param->llen / 4 * 3 */
    auto inllen = (adjusted_llen >> 2) + (adjusted_llen >> 1);
    /* pointer to the last full line space in encbuf */
    auto enclast = encbuf + sizeof(encbuf) - adjusted_llen - 2;

    /* processing line chunks, this is the main performance-hitting cycle */
    while (bufptr + 3 <= bufend) {
        /* checking whether we have enough space in encbuf */
        if (encptr > enclast) {
            dst_write(param->writedst, encbuf, encptr - encbuf);
            encptr = encbuf;
        }
        /* setup length of the input to process in this iteration */
        uint8_t *inlend =
          !param->lout ? bufptr + inllen : bufptr + ((adjusted_llen - param->lout) >> 2) * 3;
        if (inlend > bufend) {
            /* no enough input for the full line */
            inlend = bufptr + (bufend - bufptr) / 3 * 3;
            param->lout += (inlend - bufptr) / 3 * 4;
        } else {
            /* we have full line of input */
            param->lout = 0;
        }

        /* processing one line */
        encptr = armored_encode_b64(encptr, bufptr, (size_t)(inlend - bufptr));
        bufptr = inlend;

        /* adding line ending */
        if (!param->lout) {
            armor_append_eol(param, encptr);
        }
    }

    dst_write(param->writedst, encbuf, encptr - encbuf);

    /* saving tail */
    param->tailc = bufend - bufptr;
    memcpy(param->tail, bufptr, param->tailc);

    return RNP_SUCCESS;
}

static rnp_result_t
armored_dst_finish(pgp_dest_t *dst)
{
    pgp_dest_armored_param_t *param = (pgp_dest_armored_param_t *) dst->param;

    /* writing tail */
    uint8_t buf[5];
    if (param->tailc == 1) {
        buf[0] = B64ENC[param->tail[0] >> 2];
        buf[1] = B64ENC[(param->tail[0] << 4) & 0xff];
        buf[2] = CH_EQ;
        buf[3] = CH_EQ;
        dst_write(param->writedst, buf, 4);
    } else if (param->tailc == 2) {
        buf[0] = B64ENC[(param->tail[0] >> 2)];
        buf[1] = B64ENC[((param->tail[0] << 4) | (param->tail[1] >> 4)) & 0xff];
        buf[2] = B64ENC[(param->tail[1] << 2) & 0xff];
        buf[3] = CH_EQ;
        dst_write(param->writedst, buf, 4);
    }
    /* Check for base64 */
    if (param->type == PGP_ARMORED_BASE64) {
        return param->writedst->werr;
    }

    /* writing EOL if needed */
    if ((param->tailc > 0) || (param->lout > 0)) {
        armor_write_eol(param);
    }

    /* RFC 9580, 6.1: the CRC24 footer must not be generated for the armored
     * version 6 keys, version 6 signature sequences, and the messages ending
     * with a version 2 SEIPD packet. The trailer below is written either way:
     * without it the armored data cannot be parsed back. */
    if (!param->tracker.skip_crc()) {
        /* writing CRC and EOL */
        // At this point crc_ctx is initialized, so call can't fail
        buf[0] = CH_EQ;
        try {
            auto crc = param->crc_ctx->finish();
            armored_encode3(&buf[1], crc.data());
        } catch (const std::exception &e) {
            RNP_LOG("%s", e.what());
        }
        dst_write(param->writedst, buf, 5);
        armor_write_eol(param);
    }

    /* writing armor trailer */
    armor_write_message_header(param, true);
    armor_write_eol(param);
    return param->writedst->werr;
}

static void
armored_dst_close(pgp_dest_t *dst, bool discard)
{
    pgp_dest_armored_param_t *param = (pgp_dest_armored_param_t *) dst->param;

    if (!param) {
        return;
    }
    /* dst_close may be called without dst_finish on error */
    delete param;
    dst->param = NULL;
}

rnp_result_t
init_armored_dst(pgp_dest_t *dst, pgp_dest_t *writedst, pgp_armored_msg_t msgtype, bool crlf)
{
    try {
        *dst = pgp_dest_t();
    } catch (const std::exception &e) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    pgp_dest_armored_param_t *param = new (std::nothrow) pgp_dest_armored_param_t();
    if (!param) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }

    dst->param = param;
    dst->write = armored_dst_write;
    dst->finish = armored_dst_finish;
    dst->close = armored_dst_close;
    dst->type = PGP_STREAM_ARMORED;
    dst->writeb = 0;
    dst->clen = 0;

    param->writedst = writedst;
    param->type = msgtype;
    /* Base64 message */
    if (msgtype == PGP_ARMORED_BASE64) {
        /* Base64 encoding will not output EOLs but we need this to not duplicate code for a
         * separate base64_dst_write function */
        param->eol[0] = 0;
        param->eol[1] = 0;
        param->llen = 256;
        return RNP_SUCCESS;
    }
    /* create crc context */
    param->crc_ctx = rnp::CRC24::create();
    param->eol[0] = crlf ? CH_CR : CH_LF;
    param->eol[1] = crlf ? CH_LF : 0;
    param->llen = 76; /* must be multiple of 4 */
    /* armor header */
    armor_write_message_header(param, false);
    armor_write_eol(param);
    /* empty line */
    armor_write_eol(param);
    return RNP_SUCCESS;
}

bool
is_armored_dest(pgp_dest_t *dst)
{
    return dst->type == PGP_STREAM_ARMORED;
}

rnp_result_t
armored_dst_set_line_length(pgp_dest_t *dst, size_t llen)
{
    if (!dst || (llen < ARMORED_MIN_LINE_LENGTH) || (llen > ARMORED_MAX_LINE_LENGTH) ||
        !dst->param || !is_armored_dest(dst)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto param = (pgp_dest_armored_param_t *) dst->param;
    param->llen = llen;
    return RNP_SUCCESS;
}

bool
pgp_source_t::is_armored()
{
    char   buf[ARMORED_PEEK_BUF_SIZE] = {0};
    size_t read = 0;

    if (!peek(buf, sizeof(buf) - 1, &read) || (read < strlen(ST_ARMOR_BEGIN) + 1)) {
        return false;
    }
    buf[read] = 0;
    if (!!strstr(buf, ST_CLEAR_BEGIN)) {
        return false;
    }
    return !!strstr(buf, ST_ARMOR_BEGIN);
}

bool
pgp_source_t::is_cleartext()
{
    char   buf[ARMORED_PEEK_BUF_SIZE] = {0};
    size_t read = 0;

    if (!peek(buf, sizeof(buf) - 1, &read) || (read < strlen(ST_CLEAR_BEGIN))) {
        return false;
    }
    buf[read] = 0;
    return !!strstr(buf, ST_CLEAR_BEGIN);
}

bool
pgp_source_t::is_base64()
{
    char   buf[128] = {0};
    size_t read = 0;

    if (!peek(buf, sizeof(buf), &read) || (read < 4)) {
        return false;
    }
    return is_base64_line(buf, read);
}

rnp_result_t
rnp_dearmor_source(pgp_source_t *src, pgp_dest_t *dst)
{
    rnp_result_t res = RNP_ERROR_BAD_FORMAT;
    pgp_source_t armorsrc = {0};

    /* initializing armored message */
    res = init_armored_src(&armorsrc, src);
    if (res) {
        return res;
    }
    /* Reading data from armored source and writing it to the output */
    res = dst_write_src(&armorsrc, dst);
    if (res) {
        RNP_LOG("dearmoring failed");
    }

    armorsrc.close();
    return res;
}

rnp_result_t
rnp_armor_source(pgp_source_t *src, pgp_dest_t *dst, pgp_armored_msg_t msgtype)
{
    pgp_dest_t   armordst = {};
    rnp_result_t res = init_armored_dst(&armordst, dst, msgtype);
    if (res) {
        return res;
    }

    res = dst_write_src(src, &armordst);
    if (res) {
        RNP_LOG("armoring failed");
    }

    if (!res) {
        /* report the flush/finish failure instead of silently succeeding
         * while the data may not have been saved at all (issue #1168) */
        res = dst_finish(&armordst);
    }
    dst_close(&armordst, res != RNP_SUCCESS);
    return res;
}

namespace rnp {

const uint32_t ArmoredSource::AllowBinary = 0x01;
const uint32_t ArmoredSource::AllowBase64 = 0x02;
const uint32_t ArmoredSource::AllowMultiple = 0x04;

ArmoredSource::ArmoredSource(pgp_source_t &readsrc, uint32_t flags)
    : Source(), readsrc_(readsrc), multiple_(false)
{
    /* Do not dearmor already armored stream */
    bool already = readsrc_->type == PGP_STREAM_ARMORED;
    /* Check for base64 source: no multiple streams allowed */
    if (!already && (flags & AllowBase64) && (readsrc.is_base64())) {
        auto res = init_armored_src(&src_, &readsrc_.get(), true);
        if (res) {
            RNP_LOG("Failed to parse base64 data.");
            throw rnp::rnp_exception(res);
        }
        armored_ = true;
        return;
    }
    /* Check for armored source */
    if (!already && readsrc.is_armored()) {
        auto res = init_armored_src(&src_, &readsrc_.get());
        if (res) {
            RNP_LOG("Failed to parse armored data.");
            throw rnp::rnp_exception(res);
        }
        armored_ = true;
        multiple_ = flags & AllowMultiple;
        return;
    }
    /* Use binary source if allowed */
    if (!(flags & AllowBinary)) {
        RNP_LOG("Non-armored data is not allowed here.");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    armored_ = false;
}

void
ArmoredSource::restart()
{
    if (!armored_ || readsrc_->eof() || readsrc_->error()) {
        return;
    }
    close();
    auto res = init_armored_src(&src_, &readsrc_.get());
    if (res) {
        throw rnp::rnp_exception(res);
    }
    closed_ = false;
}

pgp_source_t &
ArmoredSource::src()
{
    return armored_ ? src_ : readsrc_.get();
}
} // namespace rnp
