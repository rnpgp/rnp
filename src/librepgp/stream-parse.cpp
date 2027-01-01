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
#include "defaults.h"
#include <sys/stat.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>
#include <iterator>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <exception>
#include <mutex>
#include <system_error>
#include <thread>
#include <time.h>
#include <cinttypes>
#include <cassert>
#include <chrono>
#include <rnp/rnp_def.h>
#include "stream-ctx.h"
#include "stream-def.h"
#include "stream-parse.h"
#include "stream-pipeline.h"
#include "stream-armor.h"
#include "stream-packet.h"
#include "stream-sig.h"
#include "packet_metadata.hpp"
#include "str-utils.h"
#include "types.h"
#include "sec_strength.hpp"
#include "crypto/s2k.h"
#include "crypto/signatures.h"
#include "crypto/mem.h"
#include "fingerprint.hpp"
#include "key.hpp"
#include "smartcard.hpp"
#include "pkcs11.hpp"
#if defined(ENABLE_TPM)
#include "tpm.hpp"
#endif
#ifdef ENABLE_CRYPTO_REFRESH
#include "crypto/hkdf.hpp"
#include "v2_seipd.h"
#endif

#ifdef HAVE_ZLIB_H
#include <zlib.h>
#endif
#ifdef HAVE_BZLIB_H
#include <bzlib.h>
#endif

typedef enum pgp_message_t {
    PGP_MESSAGE_UNKNOWN = 0,
    PGP_MESSAGE_NORMAL,
    PGP_MESSAGE_DETACHED,
    PGP_MESSAGE_CLEARTEXT
} pgp_message_t;

typedef struct pgp_processing_ctx_t {
    pgp_parse_handler_t handler{};
    pgp_source_t *      signed_src{};
    pgp_source_t *      literal_src{};
    pgp_message_t       msg_type{};
    pgp_dest_t          output;
    uint64_t            decomp_left{}; /* remaining decompressed bytes over all layers */
    std::vector<std::unique_ptr<rnp::Source>> sources;

    ~pgp_processing_ctx_t();
} pgp_processing_ctx_t;

/* Resource limits of the verification/decryption operation (issue #2847). When a limit is
 * hit, the outcome is recorded in the operation context so it is reported as
 * RNP_ERROR_RESOURCE_LIMIT instead of a generic or malformed-data error. */
static bool
resource_time_exceeded(rnp_ctx_t *rctx)
{
    if (!rctx || !rctx->res_has_deadline) {
        return false;
    }
    if (std::chrono::steady_clock::now() <= rctx->res_deadline) {
        return false;
    }
    if (!rctx->resource_error) {
        RNP_LOG("the verification time budget is exhausted");
        rctx->resource_error = RNP_ERROR_RESOURCE_LIMIT;
    }
    return true;
}

/* Account for one packet seen against the resource profile. Returns false, with the
 * resource error recorded in the operation context, when the time or packet count limit
 * is exceeded. */
static bool
resource_packet_seen(rnp_ctx_t *rctx)
{
    if (!rctx) {
        return true;
    }
    if (resource_time_exceeded(rctx)) {
        return false;
    }
    rctx->res_packets++;
    if (rctx->max_packets && (rctx->res_packets > rctx->max_packets)) {
        RNP_LOG("the packet count exceeds the resource limit");
        rctx->resource_error = RNP_ERROR_RESOURCE_LIMIT;
        return false;
    }
    return true;
}

struct PartialSourceDeleter {
    void
    operator()(pgp_source_t *src) const noexcept
    {
        if (src) {
            src->close();
            delete src;
        }
    }
};

/* common fields for encrypted, compressed and literal data */
typedef struct pgp_source_packet_param_t {
    pgp_source_t *   readsrc = nullptr; /* source to read from, could be partial */
    pgp_source_t *   origsrc = nullptr; /* original source passed to init_*_src */
    pgp_packet_hdr_t hdr{};             /* packet header info */
    /* owning holder for the partial-length packet reader, when present */
    std::unique_ptr<pgp_source_t, PartialSourceDeleter> partial;
} pgp_source_packet_param_t;

typedef struct pgp_source_encrypted_param_t {
    pgp_source_packet_param_t     pkt{};     /* underlying packet-related params */
    std::vector<pgp_sk_sesskey_t> symencs;   /* array of sym-encrypted session keys */
    std::vector<pgp_pk_sesskey_t> pubencs;   /* array of pk-encrypted session keys */
    rnp::AuthType                 auth_type; /* Authentication type */
    bool              auth_validated{};      /* Auth tag (MDC or AEAD) was already validated */
    bool              auth_output_only{};  /* hold plaintext until the auth check completes */
    uint64_t          auth_output_limit{}; /* held plaintext limit, 0 = unlimited */
    rnp::secure_bytes auth_buf;            /* plaintext held until authentication */
    size_t            auth_bufpos{};       /* read offset in auth_buf */
    bool              auth_buf_released{}; /* authentication passed; auth_buf is readable */
    rnp_result_t      auth_output_error{}; /* error to report from finish(), when set */
    pgp_crypt_t       decrypt{};           /* decrypting crypto */
    std::unique_ptr<rnp::Hash> mdc;        /* mdc SHA1 hash */
    size_t                     chunklen{}; /* size of AEAD chunk in bytes */
    size_t                     chunkin{};  /* number of bytes read from the current chunk */
    size_t                     chunkidx{}; /* index of the current chunk */
    size_t  rawbytes{};                  /* number of bytes in cache read but not decrypted */
    uint8_t cache[PGP_AEAD_CACHE_LEN]{}; /* read cache */
    size_t  cachelen{};                  /* number of bytes in the cache */
    size_t  cachepos{};                  /* index of first unread byte in the cache */
    /* RFC 9580 §5.16.2: plaintext from a chunk must NOT be released until the
     * chunk's auth tag is verified. We accumulate decrypted-but-unverified
     * plaintext in chunk_buf and only copy to cache after the tag succeeds. */
    rnp::secure_bytes    chunk_buf;        /* plaintext accumulator for current chunk */
    size_t               chunk_buflen{};   /* bytes accumulated so far in chunk_buf */
    size_t               chunk_bufpos{};   /* read offset for releasing verified data */
    bool                 chunk_verified{}; /* chunk tag verified; chunk_buf is releasable */
    pgp_aead_hdr_t       aead_hdr;         /* AEAD encryption parameters */
    uint8_t              aead_ad[PGP_AEAD_MAX_AD_LEN]{}; /* additional data */
    size_t               aead_adlen{};                   /* length of the additional data */
    pgp_symm_alg_t       salg;                           /* data encryption algorithm */
    pgp_parse_handler_t *handler{};                      /* parsing handler with callbacks */
#ifdef ENABLE_CRYPTO_REFRESH
    pgp_seipdv2_hdr_t seipdv2_hdr; /* SEIPDv2 encryption parameters */
#endif

    pgp_source_encrypted_param_t() : auth_type(rnp::AuthType::None), salg(PGP_SA_UNKNOWN)
    {
    }

    bool
    use_cfb()
    {
        return (auth_type != rnp::AuthType::AEADv1
#ifdef ENABLE_CRYPTO_REFRESH
                && auth_type != rnp::AuthType::AEADv2
#endif
        );
    }

#ifdef ENABLE_CRYPTO_REFRESH
    bool
    is_v2_seipd() const
    {
        return auth_type == rnp::AuthType::AEADv2;
    }
#endif

} pgp_source_encrypted_param_t;

/* Helpers of the authenticated-output mode: the plaintext of the encrypted packet is held
 * in auth_buf until the authentication of the encryption layer (the SEIPD v1 MDC or the
 * SEIPD v2 summary tag) has been verified. Nothing is released before that check; a failure
 * or an exceeded limit drops the held plaintext, and encrypted_src_finish() reports
 * auth_output_error. */

static void
encrypted_auth_buf_drop(pgp_source_encrypted_param_t *param)
{
    if (!param->auth_buf.empty()) {
        secure_clear(param->auth_buf.data(), param->auth_buf.size());
        param->auth_buf.clear();
    }
    param->auth_bufpos = 0;
    param->auth_buf_released = false;
}

static bool
encrypted_auth_buf_append(pgp_source_encrypted_param_t *param, const uint8_t *data, size_t len)
{
    if (!len) {
        return true;
    }
    if (param->auth_output_limit &&
        (param->auth_buf.size() + len > param->auth_output_limit)) {
        RNP_LOG("decrypted data exceeds the authenticated output limit");
        encrypted_auth_buf_drop(param);
        param->auth_output_error = RNP_ERROR_OUTPUT_LIMIT_EXCEEDED;
        return false;
    }
    try {
        size_t old = param->auth_buf.size();
        param->auth_buf.resize(old + len);
        memcpy(param->auth_buf.data() + old, data, len);
    } catch (const std::exception &e) {
        RNP_LOG("failed to hold decrypted data: %s", e.what());
        encrypted_auth_buf_drop(param);
        param->auth_output_error = RNP_ERROR_OUT_OF_MEMORY;
        return false;
    }
    return true;
}

static bool
encrypted_auth_buf_read(pgp_source_encrypted_param_t *param,
                        void *                        buf,
                        size_t                        len,
                        size_t *                      readres)
{
    *readres = 0;
    if (!param->auth_buf_released) {
        /* authentication failed or was not verified, or the limit was exceeded:
         * the plaintext is withheld and finish() reports the reason */
        return true;
    }
    size_t left = param->auth_buf.size() - param->auth_bufpos;
    size_t to_copy = left < len ? left : len;
    if (!to_copy) {
        return true;
    }
    memcpy(buf, param->auth_buf.data() + param->auth_bufpos, to_copy);
    param->auth_bufpos += to_copy;
    *readres = to_copy;
    if (param->auth_bufpos == param->auth_buf.size()) {
        /* everything handed out: drop the secret buffer */
        secure_clear(param->auth_buf.data(), param->auth_buf.size());
        param->auth_buf.clear();
        param->auth_bufpos = 0;
    }
    return true;
}

typedef struct pgp_source_signed_param_t {
    pgp_parse_handler_t *handler{};   /* parsing handler with callbacks */
    pgp_source_t *       readsrc{};   /* source to read from */
    bool                 detached{};  /* detached signature */
    bool                 cleartext{}; /* source is cleartext signed */
    bool                 clr_eod{};   /* cleartext data is over */
    bool                 clr_fline{}; /* first line of the cleartext */
    bool                 clr_mline{}; /* in the middle of the very long line */
    bool                 clrError{};  /* invalid dash-escaped line was encountered */
    /* line ending of the last processed cleartext line, held back until the next line
     * is known to be cleartext too: the line ending right before the signature armor
     * is the separator and is not part of the signed message */
    uint8_t           clr_pending_eol[2]{};
    size_t            clr_pending_eollen{};
    /* Cleartext output cache for easier parsing. It normally holds one read chunk; it
     * can grow when trailing whitespace held back from a long line turns out to be
     * interior and must be output before the rest of the line. */
    std::vector<uint8_t> out;
    size_t               outlen{}; /* total bytes in out */
    size_t               outpos{}; /* offset of first available byte in out */
    /* Trailing spaces/tabs of the current cleartext line which have not yet been
     * hashed or output. It is not known until the next byte whether they are interior
     * (kept) or line-trailing (stripped), so they are held across read chunks. */
    std::vector<uint8_t> clr_pending_ws;
    bool              max_line_warn{}; /* warning about too long line is already issued */
    size_t            text_line_len{}; /* length of a current line in a text document */
    bool              text_last_cr{};  /* last processed text byte was a CR */
    pgp_literal_hdr_t lhdr{};
    bool              has_lhdr = false;
    /* Hash bytes as they are read through this source (a signature wrapping a non-literal
     * OpenPGP message), rather than relying on the final plaintext output. */
    bool hash_content = false;
    /* The signature wraps literal data, or is detached: hash the literal body from the
     * final output stream and use lhdr for the literal header fields. */
    bool hash_plaintext = false;

    std::vector<pgp_one_pass_sig_t> onepasses;  /* list of one-pass signatures */
    std::list<pgp::pkt::Signature>  sigs;       /* list of signatures */
    std::vector<rnp::SignatureInfo> siginfos;   /* signature validation info */
    rnp::HashList                   hashes;     /* hash contexts */
    rnp::HashList                   txt_hashes; /* hash contexts for text-mode sigs */
    /* Hash contexts for timestamp signatures (type 0x40). They are never fed document
     * data: a timestamp signature hashes only its own hashed subpacket area and trailer
     * (standalone construction, see Signature::is_timestamp()). The embedded/target
     * signature is covered because it lives in the hashed subpacket area. */
    rnp::HashList standalone_hashes;
#if defined(ENABLE_CRYPTO_REFRESH)
    /* canonical cleartext hash input, buffered for v6 cleartext signatures */
    std::vector<uint8_t> clr_data;
    /* set once clr_data exceeds MAXIMUM_CLEARTEXT_BUFFER_SIZE; the buffer is
     * dropped and v6 cleartext signature verification will fail */
    bool clr_data_overflow{};
#endif

    size_t skipped_onepasses{}; /* one-pass signatures which failed to parse */

    pgp_source_signed_param_t() = default;
    ~pgp_source_signed_param_t() = default;
} pgp_source_signed_param_t;

typedef struct pgp_source_compressed_param_t {
    pgp_source_packet_param_t pkt{}; /* underlying packet-related params */
    pgp_compression_type_t    alg{};
    uint64_t * decomp_left{}; /* shared decompressed-data budget of the message */
    rnp_ctx_t *rctx{};        /* operation context for resource limit reporting */
    union {
        z_stream z;
#ifdef HAVE_BZLIB_H
        bz_stream bz;
#endif
    };
    uint8_t in[PGP_INPUT_CACHE_SIZE / 2]{};
    size_t  inpos{};
    size_t  inlen{};
    bool    zend{};
} pgp_source_compressed_param_t;

typedef struct pgp_source_literal_param_t {
    pgp_source_packet_param_t pkt{}; /* underlying packet-related params */
    pgp_literal_hdr_t         hdr{}; /* literal packet fields */
} pgp_source_literal_param_t;

typedef struct pgp_source_partial_param_t {
    pgp_source_t *readsrc; /* source to read from */
    int           type;    /* type of the packet */
    size_t        psize;   /* size of the current part */
    size_t        pleft;   /* bytes left to read from the current part */
    bool          last;    /* current part is last */
} pgp_source_partial_param_t;

namespace {

bool
is_valid_seipd_version(uint8_t version)
{
    return pgp::packet_spec(PGP_PKT_SE_IP_DATA).supports_version(version);
}

} // namespace

static bool
is_pgp_source(pgp_source_t &src)
{
    uint8_t buf;
    if (!src.peek_eq(&buf, 1)) {
        return false;
    }

    int type = get_packet_type(buf);
    if (type >= 0) {
        const auto armor = pgp::packet_spec(static_cast<pgp_pkt_type_t>(type)).armor;
        if ((armor == PGP_ARMORED_MESSAGE) || (armor == PGP_ARMORED_SIGNATURE)) {
            return true;
        }
    }
    /* RFC 9580, 4.3 and 5.14: a message may begin with an unknown
     * non-critical packet (type IDs 40-63) or a padding packet, which
     * are then skipped */
    return ((type >= 40) && (type <= 63)) || (type == PGP_PKT_PADDING);
}

static bool
partial_pkt_src_read(pgp_source_t *src, void *buf, size_t len, size_t *readres)
{
    if (src->eof_) {
        *readres = 0;
        return true;
    }

    pgp_source_partial_param_t *param = (pgp_source_partial_param_t *) src->param;
    if (!param) {
        return false;
    }

    size_t read;
    size_t write = 0;
    while (len > 0) {
        if (!param->pleft && param->last) {
            // we have the last chunk
            *readres = write;
            return true;
        }
        if (!param->pleft) {
            // reading next chunk
            if (!stream_read_partial_chunk_len(param->readsrc, &read, &param->last)) {
                return false;
            }
            param->psize = read;
            param->pleft = read;
        }

        if (!param->pleft) {
            *readres = write;
            return true;
        }

        read = param->pleft > len ? len : param->pleft;
        if (!param->readsrc->read(buf, read, &read)) {
            RNP_LOG("failed to read data chunk");
            return false;
        }
        if (!read) {
            RNP_LOG("unexpected eof");
            *readres = write;
            return true;
        }
        write += read;
        len -= read;
        buf = (uint8_t *) buf + read;
        param->pleft -= read;
    }

    *readres = write;
    return true;
}

static void
partial_pkt_src_close(pgp_source_t *src)
{
    pgp_source_partial_param_t *param = (pgp_source_partial_param_t *) src->param;
    if (param) {
        free(src->param);
        src->param = NULL;
    }
}

static rnp_result_t
init_bounded_pkt_src(pgp_source_t * src,
                     pgp_source_t * readsrc,
                     pgp_pkt_type_t type,
                     size_t         size)
{
    pgp_source_partial_param_t *param;
    if (!init_src_common(src, sizeof(*param))) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }

    param = (pgp_source_partial_param_t *) src->param;
    param->type = type;
    param->psize = size;
    param->pleft = size;
    param->last = true;
    param->readsrc = readsrc;

    src->raw_read = partial_pkt_src_read;
    src->raw_close = partial_pkt_src_close;
    src->type = PGP_STREAM_PARLEN_PACKET;
    return RNP_SUCCESS;
}

static rnp_result_t
init_partial_pkt_src(pgp_source_t *src, pgp_source_t *readsrc, pgp_packet_hdr_t &hdr)
{
    pgp_source_partial_param_t *param;
    if (!init_src_common(src, sizeof(*param))) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }

    assert(hdr.partial);
    /* we are sure that header is indeterminate */
    param = (pgp_source_partial_param_t *) src->param;
    param->type = hdr.tag;
    param->psize = get_partial_pkt_len(hdr.hdr[1]);
    param->pleft = param->psize;
    param->last = false;
    param->readsrc = readsrc;

    src->raw_read = partial_pkt_src_read;
    src->raw_close = partial_pkt_src_close;
    src->type = PGP_STREAM_PARLEN_PACKET;

    if (param->psize < PGP_PARTIAL_PKT_FIRST_PART_MIN_SIZE) {
        RNP_LOG("first part of partial length packet sequence has size %d and that's less "
                "than allowed by the protocol",
                (int) param->psize);
    }

    return RNP_SUCCESS;
}

static bool
literal_src_read(pgp_source_t *src, void *buf, size_t len, size_t *read)
{
    pgp_source_literal_param_t *param = (pgp_source_literal_param_t *) src->param;
    if (!param) {
        return false;
    }
    return param->pkt.readsrc->read(buf, len, read);
}

static void
literal_src_close(pgp_source_t *src)
{
    pgp_source_literal_param_t *param = (pgp_source_literal_param_t *) src->param;
    if (param) {
        delete param;
        src->param = NULL;
    }
}

static bool
compressed_budget_consume(pgp_source_compressed_param_t *param, size_t produced)
{
    if (!param->decomp_left) {
        /* no budget set: the caller bounds the data itself (dump layer) */
        return true;
    }
    if (produced > *param->decomp_left) {
        RNP_LOG("decompressed data exceeds the allowed limit");
        if (param->rctx && !param->rctx->resource_error) {
            param->rctx->resource_error = RNP_ERROR_RESOURCE_LIMIT;
        }
        return false;
    }
    *param->decomp_left -= produced;
    return true;
}

static bool
compressed_src_read(pgp_source_t *src, void *buf, size_t len, size_t *readres)
{
    pgp_source_compressed_param_t *param = (pgp_source_compressed_param_t *) src->param;
    if (!param) {
        return false; // LCOV_EXCL_LINE
    }

    if (src->eof_ || param->zend) {
        *readres = 0;
        return true;
    }

    if (param->alg == PGP_C_NONE) {
        if (!param->pkt.readsrc->read(buf, len, readres)) {
            RNP_LOG("failed to read uncompressed data");
            return false;
        }
        return compressed_budget_consume(param, *readres);
    }
    if ((param->alg == PGP_C_ZIP) || (param->alg == PGP_C_ZLIB)) {
        param->z.next_out = (Bytef *) buf;
        param->z.avail_out = len;
        param->z.next_in = param->in + param->inpos;
        param->z.avail_in = param->inlen - param->inpos;

        while ((param->z.avail_out > 0) && (!param->zend)) {
            if (param->z.avail_in == 0) {
                size_t read = 0;
                if (!param->pkt.readsrc->read(param->in, sizeof(param->in), &read)) {
                    RNP_LOG("failed to read data");
                    return false;
                }
                param->z.next_in = param->in;
                param->z.avail_in = read;
                param->inlen = read;
                param->inpos = 0;
            }
            int ret = inflate(&param->z, Z_SYNC_FLUSH);
            if (ret == Z_STREAM_END) {
                param->zend = true;
                if (param->z.avail_in > 0) {
                    RNP_LOG("data beyond the end of z stream");
                }
                break;
            }
            if (ret != Z_OK) {
                RNP_LOG("inflate error %d", ret);
                return false;
            }
            if (!param->z.avail_in && param->pkt.readsrc->eof()) {
                RNP_LOG("unexpected end of zlib stream");
                return false;
            }
        }
        param->inpos = param->z.next_in - param->in;
        *readres = len - param->z.avail_out;
        return compressed_budget_consume(param, *readres);
    }
#ifdef HAVE_BZLIB_H
    if (param->alg == PGP_C_BZIP2) {
        param->bz.next_out = (char *) buf;
        param->bz.avail_out = len;
        param->bz.next_in = (char *) (param->in + param->inpos);
        param->bz.avail_in = param->inlen - param->inpos;

        while ((param->bz.avail_out > 0) && (!param->zend)) {
            if (param->bz.avail_in == 0) {
                size_t read = 0;
                if (!param->pkt.readsrc->read(param->in, sizeof(param->in), &read)) {
                    RNP_LOG("failed to read data");
                    return false;
                }
                param->bz.next_in = (char *) param->in;
                param->bz.avail_in = read;
                param->inlen = read;
                param->inpos = 0;
            }
            int ret = BZ2_bzDecompress(&param->bz);
            if (ret == BZ_STREAM_END) {
                param->zend = true;
                if (param->bz.avail_in > 0) {
                    RNP_LOG("data beyond the end of z stream");
                }
                break;
            }
            if (ret != BZ_OK) {
                RNP_LOG("bzdecompress error %d", ret);
                return false;
            }
            if (!param->bz.avail_in && param->pkt.readsrc->eof()) {
                RNP_LOG("unexpected end of bzip stream");
                return false;
            }
        }

        param->inpos = (uint8_t *) param->bz.next_in - param->in;
        *readres = len - param->bz.avail_out;
        return compressed_budget_consume(param, *readres);
    }
#endif
    return false;
}

static void
compressed_src_close(pgp_source_t *src)
{
    pgp_source_compressed_param_t *param = (pgp_source_compressed_param_t *) src->param;
    if (!param) {
        return; // LCOV_EXCL_LINE
    }

#ifdef HAVE_BZLIB_H
    if (param->alg == PGP_C_BZIP2) {
        BZ2_bzDecompressEnd(&param->bz);
    }
#endif
    if ((param->alg == PGP_C_ZIP) || (param->alg == PGP_C_ZLIB)) {
        inflateEnd(&param->z);
    }

    delete param;
    src->param = NULL;
}

#if defined(ENABLE_AEAD)
static bool
encrypted_start_aead_chunk(pgp_source_encrypted_param_t *param, size_t idx, bool last)
{
    size_t default_ad_len = param->aead_adlen;

    if (last) {
        uint64_t total = idx * param->chunklen;
        if (idx && param->chunkin) {
            total -= param->chunklen - param->chunkin;
        }

        if (!param->chunkin) {
            /* reset the crypto in case we had empty chunk before the last one */
            pgp_cipher_aead_reset(&param->decrypt);
        }
        write_uint64(param->aead_ad + param->aead_adlen, total);
        param->aead_adlen += 8;
    }

    switch (param->auth_type) {
    case rnp::AuthType::MDC:
        break; // cannot happen
    case rnp::AuthType::None:
        break; // cannot happen
    case rnp::AuthType::AEADv1:
        /* set chunk index for additional data */
        write_uint64(param->aead_ad + default_ad_len - 8, idx);

        if (!pgp_cipher_aead_set_ad(&param->decrypt, param->aead_ad, param->aead_adlen)) {
            RNP_LOG("failed to set ad");
            return false;
        }
        break;

#ifdef ENABLE_CRYPTO_REFRESH
    case rnp::AuthType::AEADv2:
        /* chunk index for the last chunk is already written at
         * param->aead_ad + default_ad_len by the if (last) block above */
        std::vector<uint8_t> add_data_seipd_v2 = {
          static_cast<uint8_t>(PGP_PKT_SE_IP_DATA | PGP_PTAG_ALWAYS_SET | PGP_PTAG_NEW_FORMAT),
          static_cast<uint8_t>(param->seipdv2_hdr.version),
          static_cast<uint8_t>(param->seipdv2_hdr.cipher_alg),
          static_cast<uint8_t>(param->seipdv2_hdr.aead_alg),
          param->seipdv2_hdr.chunk_size_octet};

        if (param->is_v2_seipd()) {
            if (last) {
                std::copy(&param->aead_ad[5],
                          &param->aead_ad[5 + 8],
                          std::back_inserter(add_data_seipd_v2));
            }
            if (!pgp_cipher_aead_set_ad(
                  &param->decrypt, add_data_seipd_v2.data(), add_data_seipd_v2.size())) {
                RNP_LOG("failed to set ad");
                return false;
            }
        }
        break;

#endif
    }

    /* setup chunk */
    param->chunkidx = idx;
    param->chunkin = 0;

    /* set chunk index for nonce */
    uint8_t nonce[PGP_AEAD_MAX_NONCE_LEN];
    size_t  nlen = pgp_cipher_aead_nonce(param->aead_hdr.aalg, param->aead_hdr.iv, nonce, idx);

    /* start cipher */
    return pgp_cipher_aead_start(&param->decrypt, nonce, nlen);
}

/* Append decrypted, not yet verified plaintext of the current chunk to chunk_buf. The buffer
 * grows with the data actually decrypted: the chunk size comes from the packet header, which
 * allows chunks of up to 2^62 bytes, so it must not decide the allocation. */
static void
encrypted_chunk_buf_append(pgp_source_encrypted_param_t *param,
                           const uint8_t *               data,
                           size_t                        len)
{
    if (!len) {
        return;
    }
    size_t need = param->chunk_buflen + len;
    if (param->chunk_buf.size() < need) {
        /* double the buffer, but do not go beyond the chunk size */
        size_t alloc = 2 * param->chunk_buf.size();
        if (alloc > param->chunklen) {
            alloc = param->chunklen;
        }
        param->chunk_buf.reserve(alloc > need ? alloc : need);
        param->chunk_buf.resize(need);
    }
    memcpy(param->chunk_buf.data() + param->chunk_buflen, data, len);
    param->chunk_buflen += len;
}

/* read and decrypt bytes to the cache. Should be called only on empty cache. */
static bool
encrypted_src_read_aead_part(pgp_source_encrypted_param_t *param)
{
    param->cachepos = 0;
    param->cachelen = 0;

    /* Hand back the next batch of already-verified plaintext. */
    if (param->chunk_verified && param->chunk_bufpos < param->chunk_buflen) {
        size_t to_copy = param->chunk_buflen - param->chunk_bufpos;
        if (to_copy > sizeof(param->cache)) {
            to_copy = sizeof(param->cache);
        }
        memcpy(param->cache, param->chunk_buf.data() + param->chunk_bufpos, to_copy);
        param->cachelen = to_copy;
        param->chunk_bufpos += to_copy;
        return true;
    }

    if (param->auth_validated) {
        return true;
    }

    /* Previous chunk fully drained: re-arm the accumulator for the next chunk.
     * The next chunk is not decrypted until this point, so verified plaintext
     * is never overwritten before the reader has consumed it. */
    if (param->chunk_verified) {
        param->chunk_verified = false;
        param->chunk_buflen = 0;
        param->chunk_bufpos = 0;
    }

    /* Un-decrypted remainder from the previous call is kept at the front of
     * cache (the intermediate path compacts it), so no shift is needed here. */

    /* it is always 16 for defined EAX and OCB, however this may change in future */
    size_t taglen = pgp_cipher_aead_tag_len(param->aead_hdr.aalg);

    /* Withheld plaintext must not surface as a zero-length read: the caller
     * (src_read_aead) treats a successful part-read with cachelen == 0 as end
     * of data. Keep consuming input until a whole chunk is verified and can
     * be released (or the stream ends). */
    for (;;) {
        size_t read = sizeof(param->cache) - 2 * PGP_AEAD_MAX_TAG_LEN - param->rawbytes;
        bool   chunkend = false;

        if (read >= param->chunklen - param->chunkin) {
            /* param->rawbytes is smaller then param->chunklen - param->chunkin due to the
             * previous call */
            read = param->chunklen - param->chunkin - param->rawbytes;
            chunkend = true;
        } else {
            read =
              read - (read + param->rawbytes) % pgp_cipher_aead_granularity(&param->decrypt);
        }

        if (!param->pkt.readsrc->read(param->cache + param->rawbytes, read, &read)) {
            return false;
        }

        /* checking whether we have enough input for the final tags */
        size_t tagread = 0;
        if (!param->pkt.readsrc->peek(
              param->cache + param->rawbytes + read, taglen * 2, &tagread)) {
            return false;
        }

        bool   lastchunk = false;
        size_t avail = param->rawbytes + read + tagread;
        if (tagread < taglen * 2) {
            /* this would mean the end of the stream */
            if ((param->chunkin == 0) && (avail == taglen)) {
                /* we have empty chunk and final tag */
                chunkend = false;
                lastchunk = true;
            } else if (avail >= 2 * taglen) {
                /* we have end of chunk and final tag */
                chunkend = true;
                lastchunk = true;
            } else {
                RNP_LOG("unexpected end of data");
                return false;
            }
        } else if (chunkend && (tagread == taglen * 2)) {
            /* A chunk boundary with exactly two tags ahead is ambiguous: it
             * may be the end of the stream - the plaintext can end exactly at
             * the chunk boundary, e.g. when a Padding packet fills the length
             * bucket - or a following chunk with exactly taglen bytes of data
             * peeked. Probe one byte beyond the tags: the stream end has
             * nothing there, a following chunk always has data. Without this
             * the final chunk would be treated as non-final and the summary
             * tag validation left to a reader which stops at the Padding
             * packet. */
            uint8_t probeb = 0;
            size_t  more = 0;
            if (!param->pkt.readsrc->peek(&probeb, 1, &more)) {
                return false;
            }
            lastchunk = (more == 0);
        }

        if (!chunkend && !lastchunk) {
            size_t used = 0;
            bool   res = pgp_cipher_aead_update(
              param->decrypt, param->cache, param->cache, param->rawbytes + read, used);

            param->chunkin += used;
            if (res) {
                /* Withhold plaintext until the chunk tag is verified: accumulate
                 * it in chunk_buf instead of exposing it via cachelen. */
                encrypted_chunk_buf_append(param, param->cache, used);
                param->rawbytes = param->rawbytes + read - used;
                /* Compact the un-decrypted remainder to the front of cache. */
                if (used > 0 && param->rawbytes > 0) {
                    memmove(param->cache, param->cache + used, param->rawbytes);
                }
            }
            if (!res) {
                return false;
            }
            /* Plaintext withheld until the chunk completes: read more input. */
            continue;
        }

        /* Processing end of chunk */
        if (chunkend) {
            if (tagread > taglen) {
                param->pkt.readsrc->skip(tagread - taglen);
            }

            size_t finlen = param->rawbytes + read + tagread - taglen;
            if (!pgp_cipher_aead_finish(&param->decrypt, param->cache, param->cache, finlen)) {
                RNP_LOG("failed to finalize aead chunk");
                /* Zero unverified plaintext — tag verification failed. */
                if (!param->chunk_buf.empty() && param->chunk_buflen > 0) {
                    secure_clear(param->chunk_buf.data(), param->chunk_buflen);
                }
                param->chunk_buflen = 0;
                param->chunk_verified = false;
                if (param->auth_output_only) {
                    encrypted_auth_buf_drop(param);
                    param->auth_output_error = RNP_ERROR_AUTHENTICATION_FAILED;
                }
                return false;
            }
            /* Chunk tag verified: the whole chunk's plaintext is authenticated.
             * Append the final piece (now in cache[0..final_used]) to whatever the
             * intermediate reads accumulated. Do NOT copy chunk_buf back into cache
             * here: the last-chunk finish() below still needs the summary tag that
             * sits right after this piece in cache. */
            size_t final_used = finlen - taglen;
            param->chunkin += final_used;
            encrypted_chunk_buf_append(param, param->cache, final_used);
            param->rawbytes = 0;
            param->chunk_verified = true;
            param->chunk_bufpos = 0;
        }

        /* Starting a new chunk (cipher only; its plaintext is held back until the
         * reader drains the current chunk_buf). */
        size_t chunkidx = param->chunkidx;
        if (chunkend && param->chunkin) {
            chunkidx++;
        }

        if (!encrypted_start_aead_chunk(param, chunkidx, lastchunk)) {
            RNP_LOG("failed to start aead chunk");
            return false;
        }

        if (lastchunk) {
            /* Verify the summary tag. It sits at offset (avail - taglen) in cache
             * in both the chunkend and empty-final-chunk cases, because the chunk
             * finish() above left the peeked tag region untouched. */
            if (tagread > 0) {
                param->pkt.readsrc->skip(tagread);
            }
            size_t off = avail - taglen;
            if (!pgp_cipher_aead_finish(
                  &param->decrypt, param->cache + off, param->cache + off, taglen)) {
                RNP_LOG("wrong last chunk");
                if (!param->chunk_buf.empty() && param->chunk_buflen > 0) {
                    secure_clear(param->chunk_buf.data(), param->chunk_buflen);
                }
                param->chunk_buflen = 0;
                param->chunk_verified = false;
                if (param->auth_output_only) {
                    encrypted_auth_buf_drop(param);
                    param->auth_output_error = RNP_ERROR_AUTHENTICATION_FAILED;
                }
                return false;
            }
            param->auth_validated = true;
        }

        break;
    } /* for (;;) */

    /* Release the first batch of verified plaintext. Subsequent calls drain the
     * rest from chunk_buf before any new chunk is decrypted. */
    if (param->chunk_verified && param->chunk_buflen > 0) {
        size_t to_copy = param->chunk_buflen;
        if (to_copy > sizeof(param->cache)) {
            to_copy = sizeof(param->cache);
        }
        memcpy(param->cache, param->chunk_buf.data(), to_copy);
        param->cachelen = to_copy;
        param->chunk_bufpos = to_copy;
    }
    param->rawbytes = 0;
    return true;
}
/* Authenticated-output mode for AEAD/SEIPD v2: decrypt all chunks into auth_buf and
 * release nothing until the summary tag is verified (or report the failure). */
static bool
encrypted_src_read_aead_held(pgp_source_encrypted_param_t *param,
                             void *                        buf,
                             size_t                        len,
                             size_t *                      readres)
{
    *readres = 0;
    while (!param->auth_validated && !param->auth_output_error) {
        if (!encrypted_src_read_aead_part(param)) {
            if (!param->auth_output_error) {
                /* a stream that cannot be read to its final tag cannot be authenticated */
                encrypted_auth_buf_drop(param);
                param->auth_output_error = RNP_ERROR_AUTHENTICATION_FAILED;
            }
            break;
        }
        size_t have = param->cachelen - param->cachepos;
        if (have) {
            if (!encrypted_auth_buf_append(param, param->cache + param->cachepos, have)) {
                break;
            }
            param->cachepos = param->cachelen = 0;
        }
    }
    if (param->auth_output_error) {
        return true;
    }
    param->auth_buf_released = true;
    return encrypted_auth_buf_read(param, buf, len, readres);
}
#endif

static bool
encrypted_src_read_aead(pgp_source_t *src, void *buf, size_t len, size_t *read)
{
#if !defined(ENABLE_AEAD)
    return false;
#else
    auto param = (pgp_source_encrypted_param_t *) src->param;
    if (param->auth_output_only) {
        return encrypted_src_read_aead_held(param, buf, len, read);
    }
    size_t left = len;

    do {
        /* check whether we have something in the cache */
        size_t cbytes = param->cachelen - param->cachepos;
        if (cbytes > 0) {
            if (cbytes >= left) {
                memcpy(buf, param->cache + param->cachepos, left);
                param->cachepos += left;
                if (param->cachepos == param->cachelen) {
                    param->cachepos = param->cachelen = 0;
                }
                *read = len;
                return true;
            }
            memcpy(buf, param->cache + param->cachepos, cbytes);
            buf = (uint8_t *) buf + cbytes;
            left -= cbytes;
        }

        /* read something into cache */
        if (!encrypted_src_read_aead_part(param)) {
            return false;
        }
    } while ((left > 0) && (param->cachelen > 0));

    *read = len - left;
    return true;
#endif
}

/* Decrypt the whole CFB packet into auth_buf without releasing plaintext, then verify
 * the MDC. Returns false only on an internal read or format error; an authentication
 * failure or an exceeded limit is recorded in auth_output_error and reported from
 * encrypted_src_finish(). */
static bool
encrypted_decrypt_cfb_held(pgp_source_encrypted_param_t *param)
{
    std::vector<uint8_t> buf(PGP_INPUT_CACHE_SIZE);
    for (;;) {
        size_t read = 0;
        if (!param->pkt.readsrc->read(buf.data(), buf.size(), &read)) {
            /* the stream cannot be read to its MDC, so it cannot be authenticated */
            RNP_LOG("failed to read the encrypted data");
            encrypted_auth_buf_drop(param);
            param->auth_output_error = RNP_ERROR_AUTHENTICATION_FAILED;
            return true;
        }
        if (!read) {
            /* the input ended without a verified MDC; finish() reports it */
            return true;
        }

        bool    parsemdc = false;
        uint8_t mdcbuf[MDC_V1_SIZE];
        if (param->auth_type == rnp::AuthType::MDC) {
            size_t mdcread = 0;
            /* make sure there are always 22 bytes left on input */
            if (!param->pkt.readsrc->peek(mdcbuf, MDC_V1_SIZE, &mdcread) ||
                (mdcread + read < MDC_V1_SIZE)) {
                RNP_LOG("wrong mdc read state");
                encrypted_auth_buf_drop(param);
                param->auth_output_error = RNP_ERROR_AUTHENTICATION_FAILED;
                return true;
            }
            if (mdcread < MDC_V1_SIZE) {
                param->pkt.readsrc->skip(mdcread);
                size_t mdcsub = MDC_V1_SIZE - mdcread;
                memmove(&mdcbuf[mdcsub], mdcbuf, mdcread);
                memcpy(mdcbuf, buf.data() + read - mdcsub, mdcsub);
                read -= mdcsub;
                parsemdc = true;
            }
        }

        pgp_cipher_cfb_decrypt(&param->decrypt, buf.data(), buf.data(), read);

        if (param->auth_type == rnp::AuthType::MDC) {
            try {
                param->mdc->add(buf.data(), read);
            } catch (const std::exception &e) {
                /* LCOV_EXCL_START */
                RNP_LOG("mdc update failed: %s", e.what());
                return false;
                /* LCOV_EXCL_END */
            }
        }
        if (!encrypted_auth_buf_append(param, buf.data(), read)) {
            return true;
        }

        if (parsemdc) {
            try {
                pgp_cipher_cfb_decrypt(&param->decrypt, mdcbuf, mdcbuf, MDC_V1_SIZE);
                pgp_cipher_cfb_finish(&param->decrypt);
                param->mdc->add(mdcbuf, 2);
                uint8_t hash[PGP_SHA1_HASH_SIZE] = {0};
                param->mdc->finish(hash);
                param->mdc = nullptr;

                if ((mdcbuf[0] != MDC_PKT_TAG) || (mdcbuf[1] != MDC_V1_SIZE - 2)) {
                    RNP_LOG("mdc header check failed");
                    encrypted_auth_buf_drop(param);
                    param->auth_output_error = RNP_ERROR_AUTHENTICATION_FAILED;
                    return true;
                }
                if (memcmp(&mdcbuf[2], hash, PGP_SHA1_HASH_SIZE) != 0) {
                    RNP_LOG("mdc hash check failed");
                    encrypted_auth_buf_drop(param);
                    param->auth_output_error = RNP_ERROR_AUTHENTICATION_FAILED;
                    return true;
                }
            } catch (const std::exception &e) {
                /* LCOV_EXCL_START */
                RNP_LOG("mdc update failed: %s", e.what());
                return false;
                /* LCOV_EXCL_END */
            }
            param->auth_validated = true;
            param->auth_buf_released = true;
            return true;
        }
    }
}

static bool
encrypted_src_read_cfb(pgp_source_t *src, void *buf, size_t len, size_t *readres)
{
    pgp_source_encrypted_param_t *param = (pgp_source_encrypted_param_t *) src->param;
    if (!param) {
        return false; // LCOV_EXCL_LINE
    }

    if (src->eof_) {
        *readres = 0;
        return true;
    }

    if (param->auth_output_only) {
        if (!param->auth_buf_released && !param->auth_output_error) {
            if (!encrypted_decrypt_cfb_held(param)) {
                return false;
            }
        }
        return encrypted_auth_buf_read(param, buf, len, readres);
    }

    size_t read;
    if (!param->pkt.readsrc->read(buf, len, &read)) {
        return false;
    }
    if (!read) {
        *readres = 0;
        return true;
    }

    bool    parsemdc = false;
    uint8_t mdcbuf[MDC_V1_SIZE];
    if (param->auth_type == rnp::AuthType::MDC) {
        size_t mdcread = 0;
        /* make sure there are always 22 bytes left on input */
        if (!param->pkt.readsrc->peek(mdcbuf, MDC_V1_SIZE, &mdcread) ||
            (mdcread + read < MDC_V1_SIZE)) {
            RNP_LOG("wrong mdc read state");
            return false;
        }
        if (mdcread < MDC_V1_SIZE) {
            param->pkt.readsrc->skip(mdcread);
            size_t mdcsub = MDC_V1_SIZE - mdcread;
            memmove(&mdcbuf[mdcsub], mdcbuf, mdcread);
            memcpy(mdcbuf, (uint8_t *) buf + read - mdcsub, mdcsub);
            read -= mdcsub;
            parsemdc = true;
        }
    }

    pgp_cipher_cfb_decrypt(&param->decrypt, (uint8_t *) buf, (uint8_t *) buf, read);

    if (param->auth_type == rnp::AuthType::MDC) {
        try {
            param->mdc->add(buf, read);

            if (parsemdc) {
                pgp_cipher_cfb_decrypt(&param->decrypt, mdcbuf, mdcbuf, MDC_V1_SIZE);
                pgp_cipher_cfb_finish(&param->decrypt);
                param->mdc->add(mdcbuf, 2);
                uint8_t hash[PGP_SHA1_HASH_SIZE] = {0};
                param->mdc->finish(hash);
                param->mdc = nullptr;

                if ((mdcbuf[0] != MDC_PKT_TAG) || (mdcbuf[1] != MDC_V1_SIZE - 2)) {
                    RNP_LOG("mdc header check failed");
                    return false;
                }

                if (memcmp(&mdcbuf[2], hash, PGP_SHA1_HASH_SIZE) != 0) {
                    RNP_LOG("mdc hash check failed");
                    return false;
                }
                param->auth_validated = true;
            }
        } catch (const std::exception &e) {
            /* LCOV_EXCL_START */
            RNP_LOG("mdc update failed: %s", e.what());
            return false;
            /* LCOV_EXCL_END */
        }
    }
    *readres = read;
    return true;
}

static rnp_result_t
encrypted_src_finish(pgp_source_t *src)
{
    pgp_source_encrypted_param_t *param = (pgp_source_encrypted_param_t *) src->param;

#if defined(ENABLE_AEAD)
    if (!param->auth_validated && !param->auth_output_only &&
        (param->auth_type == rnp::AuthType::AEADv1
#if defined(ENABLE_CRYPTO_REFRESH)
         || param->auth_type == rnp::AuthType::AEADv2
#endif
         )) {
        /* The message may end with a Padding packet, which ends the
         * Optionally Padded Message: no reader then pulls the final AEAD
         * chunk and its summary tag, leaving the auth unvalidated even for
         * an intact message. Drain the remaining framing here. */
        while (!param->auth_validated) {
            if (!encrypted_src_read_aead_part(param)) {
                break;
            }
        }
    }
#endif
    /* report to the handler that decryption is finished, with the final
     * authentication result including any drained padding */
    if (param->handler->on_decryption_done) {
        bool validated = (param->auth_type != rnp::AuthType::None) && param->auth_validated;
        param->handler->on_decryption_done(validated, param->handler->param);
    }
    if (param->auth_output_error) {
        return param->auth_output_error;
    }
    if ((param->auth_type == rnp::AuthType::None) || param->auth_validated) {
        return RNP_SUCCESS;
    }
    switch (param->auth_type) {
    case rnp::AuthType::MDC:
        RNP_LOG("mdc was not validated");
        break;
    case rnp::AuthType::AEADv1:
        RNP_LOG("aead last chunk was not validated");
        break;
    default:
        RNP_LOG("auth was not validated");
        break;
    }
    return param->auth_output_only ? RNP_ERROR_AUTHENTICATION_FAILED : RNP_ERROR_BAD_STATE;
}

static void
encrypted_src_close(pgp_source_t *src)
{
    pgp_source_encrypted_param_t *param = (pgp_source_encrypted_param_t *) src->param;
    if (!param) {
        return;
    }

    if (!param->use_cfb()) {
#if defined(ENABLE_AEAD)
        pgp_cipher_aead_destroy(&param->decrypt);
#endif
    } else {
        pgp_cipher_cfb_finish(&param->decrypt);
    }

    delete param;
    src->param = NULL;
}

static void
add_hash_for_sig(pgp_source_signed_param_t *param, pgp_sig_type_t stype, pgp_hash_alg_t halg)
{
    /* Timestamp signatures hash no document data: keep their hash contexts separate so
     * signed_src_update() never feeds them (standalone hash construction). */
    if (stype == PGP_SIG_TIMESTAMP) {
        param->standalone_hashes.add_alg(halg);
        return;
    }
    /* Cleartext always uses param->hashes instead of param->txt_hashes */
    if (!param->cleartext && (stype == PGP_SIG_TEXT)) {
        param->txt_hashes.add_alg(halg);
    }
    param->hashes.add_alg(halg);
}

#if defined(ENABLE_CRYPTO_REFRESH)
static void
add_hash_for_sig_v6(pgp_source_signed_param_t *param,
                    pgp_sig_type_t             stype,
                    pgp_hash_alg_t             halg,
                    std::vector<uint8_t>       salt)
{
    if (stype == PGP_SIG_TIMESTAMP) {
        param->standalone_hashes.add_alg(halg, salt);
        return;
    }
    /* Cleartext always uses param->hashes instead of param->txt_hashes */
    if (!param->cleartext && (stype == PGP_SIG_TEXT)) {
        param->txt_hashes.add_alg(halg, salt);
    }
    param->hashes.add_alg(halg, salt);
}
#endif

static const rnp::Hash *
get_hash_for_sig(pgp_source_signed_param_t &param, rnp::SignatureInfo &sinfo)
{
    /* Timestamp signatures (type 0x40) are hashed like standalone signatures: only the
     * signature header/hashed subpackets and trailer, with no document data. */
    if (sinfo.sig->type() == PGP_SIG_TIMESTAMP) {
#if defined(ENABLE_CRYPTO_REFRESH)
        if (sinfo.sig->version == PGP_V6) {
            return param.standalone_hashes.get(sinfo.sig->halg, sinfo.sig->salt);
        }
#endif
        return param.standalone_hashes.get(sinfo.sig->halg);
    }
    /* Cleartext always uses param->hashes instead of param->txt_hashes */
#if defined(ENABLE_CRYPTO_REFRESH)
    if (sinfo.sig->version == PGP_V6) {
        if (!param.cleartext && (sinfo.sig->type() == PGP_SIG_TEXT)) {
            return param.txt_hashes.get(sinfo.sig->halg, sinfo.sig->salt);
        }
        return param.hashes.get(sinfo.sig->halg, sinfo.sig->salt);
    }
#endif
    if (!param.cleartext && (sinfo.sig->type() == PGP_SIG_TEXT)) {
        return param.txt_hashes.get(sinfo.sig->halg);
    }
    return param.hashes.get(sinfo.sig->halg);
}

static void
signed_validate_signature(pgp_source_signed_param_t &param, rnp::SignatureInfo &sinfo)
{
    /* Check signature type. Signed-data verification accepts document signatures
     * (0x00/0x01) and timestamp signatures (0x40). In self-contained timestamp
     * verification mode (ctx->timestamp_only) only timestamp signatures are accepted. */
    if (param.handler->ctx && param.handler->ctx->timestamp_only &&
        (sinfo.sig->type() != PGP_SIG_TIMESTAMP)) {
        RNP_LOG("Not a timestamp signature: type %d", (int) sinfo.sig->type());
        sinfo.validity.add_error(RNP_ERROR_SIG_NOT_TIMESTAMP);
    }
    if (!sinfo.sig->is_data_signature()) {
        RNP_LOG("Invalid document signature type: %d", (int) sinfo.sig->type());
        sinfo.validity.add_error(RNP_ERROR_SIG_NOT_DOCUMENT);
    }
    /* Find signing key */
    std::unique_ptr<rnp::KeySearch> search;
    /* Get signer's fp or keyid */
    if (sinfo.sig->has_keyfp()) {
        search = rnp::KeySearch::create(sinfo.sig->keyfp());
    } else if (sinfo.sig->has_keyid()) {
        search = rnp::KeySearch::create(sinfo.sig->keyid());
    } else {
        RNP_LOG("cannot get signer's key fp or id from signature.");
        sinfo.validity.mark_validated(RNP_ERROR_SIG_NO_SIGNER_ID);
        return;
    }
    /* Get the public key */
    auto key = param.handler->key_provider->request_key(*search, PGP_OP_VERIFY);
    if (!key) {
        /* fallback to secret key */
        if (!(key = param.handler->key_provider->request_key(*search, PGP_OP_VERIFY, true))) {
            RNP_LOG("signer's key not found");
            sinfo.validity.mark_validated(RNP_ERROR_SIG_NO_SIGNER_KEY);
            return;
        }
    }
    if (!key->can_sign()) {
        RNP_LOG("key is not usable for verification");
        sinfo.validity.mark_validated(RNP_ERROR_SIG_UNUSABLE_KEY);
        return;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    /* A persistent symmetric key verifies signatures with its symmetric key
     * material: unlock it if protected, like the signing path does. */
    std::unique_ptr<rnp::KeyLocker> psklock;
    if ((key->alg() == PGP_PKA_PERSISTENT_SYMMETRIC) && key->encrypted()) {
        psklock.reset(new rnp::KeyLocker(*key));
        if (!param.handler->password_provider) {
            RNP_LOG("failed to unlock persistent symmetric key");
            sinfo.validity.mark_validated(RNP_ERROR_BAD_PASSWORD);
            return;
        }
        if (param.handler->ctx) {
            if (const rnp_result_t policy = key->check_protection_policy(
                  param.handler->ctx->sec_ctx, rnp::SecurityAction::Decrypt)) {
                RNP_LOG("Key protection parameters are disallowed by the security profile");
                sinfo.validity.mark_validated(policy);
                return;
            }
        }
        if (!key->unlock(*param.handler->password_provider,
                         PGP_OP_VERIFY,
                         param.handler->ctx ? &param.handler->ctx->sec_ctx : nullptr)) {
            RNP_LOG("failed to unlock persistent symmetric key");
            sinfo.validity.mark_validated(RNP_ERROR_BAD_PASSWORD);
            return;
        }
    }
#endif
    /* Get the hash context and clone it. */
    auto hash = get_hash_for_sig(param, sinfo);
    if (!hash) {
        RNP_LOG("failed to get hash context.");
        sinfo.validity.mark_validated(RNP_ERROR_SIG_NO_HASH_CTX);
        return;
    }
    auto shash = hash->clone();
    key->validate_sig(
      sinfo, *shash, param.handler->ctx->sec_ctx, param.has_lhdr ? &param.lhdr : NULL);
}

static void
signed_src_set_literal_hdr(pgp_source_t &src, const pgp_literal_hdr_t &hdr)
{
    auto param = static_cast<pgp_source_signed_param_t *>(src.param);
    param->lhdr = hdr;
    param->has_lhdr = true;
}

static void
signed_src_update(pgp_source_t *src, const void *buf, size_t len)
{
    if (!len) {
        return;
    }
    /* check for extremely unlikely pointer overflow/wrap case; use integer
     * arithmetic because pointer overflow itself is undefined behaviour */
    if (reinterpret_cast<uintptr_t>(buf) + len < reinterpret_cast<uintptr_t>(buf)) {
        signed_src_update(src, buf, len - 1);
        uint8_t last = *((uint8_t *) buf + len - 1);
        signed_src_update(src, &last, 1);
    }
    pgp_source_signed_param_t *param = (pgp_source_signed_param_t *) src->param;
    try {
#if defined(ENABLE_CRYPTO_REFRESH)
        if (param->cleartext && !param->clr_data_overflow) {
            /* v6 cleartext signatures carry their salt in the signature packet,
             * which follows the text: keep the canonical text so it can be
             * hashed once the signature is known */
            if ((len > MAXIMUM_CLEARTEXT_BUFFER_SIZE) ||
                (param->clr_data.size() > MAXIMUM_CLEARTEXT_BUFFER_SIZE - len)) {
                std::vector<uint8_t>().swap(param->clr_data);
                param->clr_data_overflow = true;
                RNP_LOG("Cleartext message is too large to buffer for v6 signature "
                        "verification");
            } else {
                const uint8_t *begin = (const uint8_t *) buf;
                param->clr_data.insert(param->clr_data.end(), begin, begin + len);
            }
        }
#endif
        param->hashes.add(buf, len);
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what()); // LCOV_EXCL_LINE
    }
    /* update text-mode sig hashes */
    if (param->txt_hashes.hashes.empty()) {
        return;
    }

    /* Canonicalize line endings by converting LF and CRLF to CRLF; any other
     * byte, including extra CRs before LF and a lone CR, is hashed as-is. */
    const uint8_t *ch = (const uint8_t *) buf;
    const uint8_t *end = ch + len;
    while (ch < end) {
        const uint8_t *lf = (const uint8_t *) memchr(ch, CH_LF, end - ch);
        const uint8_t *stop = lf ? lf : end;
        if (stop > ch) {
            size_t span = (size_t)(stop - ch);
            if (!param->max_line_warn &&
                (param->text_line_len + span > MAXIMUM_GNUPG_LINELEN)) {
                RNP_LOG("Canonical text document signature: line is too long, may cause "
                        "incompatibility with other implementations. Consider using binary "
                        "signature instead.");
                param->max_line_warn = true;
            }
            try {
                param->txt_hashes.add(ch, span);
            } catch (const std::exception &e) {
                RNP_LOG("%s", e.what()); // LCOV_EXCL_LINE
            }
            param->text_line_len += span;
            param->text_last_cr = (ch[span - 1] == CH_CR);
            ch = stop;
        }
        if (ch < end) {
            /* *ch is LF: a preceding CR was already hashed as part of the line
             * ending, otherwise add the missing CR. */
            try {
                if (param->text_last_cr) {
                    param->txt_hashes.add(ch, 1);
                } else {
                    param->txt_hashes.add(ST_CRLF, 2);
                }
            } catch (const std::exception &e) {
                RNP_LOG("%s", e.what()); // LCOV_EXCL_LINE
            }
            param->text_last_cr = false;
            param->text_line_len = 0;
            ch++;
        }
    }
}

static bool
signed_src_read(pgp_source_t *src, void *buf, size_t len, size_t *read)
{
    pgp_source_signed_param_t *param = (pgp_source_signed_param_t *) src->param;
    if (!param) {
        return false;
    }
    if (!param->readsrc->read(buf, len, read)) {
        return false;
    }
    if (param->hash_content && *read) {
        signed_src_update(src, buf, *read);
    }
    return true;
}

static void
signed_src_close(pgp_source_t *src)
{
    pgp_source_signed_param_t *param = (pgp_source_signed_param_t *) src->param;
    delete param;
    src->param = NULL;
}

#define MAX_SIGNATURES 16384

static rnp_result_t
signed_read_single_signature(pgp_source_signed_param_t *param,
                             pgp_source_t *             readsrc,
                             pgp::pkt::Signature **     sig)
{
    uint8_t ptag;
    if (!readsrc->peek_eq(&ptag, 1)) {
        RNP_LOG("failed to read signature packet header");
        return RNP_ERROR_READ;
    }

    int ptype = get_packet_type(ptag);
    if (ptype != PGP_PKT_SIGNATURE) {
        RNP_LOG("unexpected packet %d", ptype);
        return RNP_ERROR_BAD_FORMAT;
    }

    rnp_ctx_t *rctx = (param->handler) ? param->handler->ctx : nullptr;
    uint64_t   max_sigs = rctx ? rctx->max_signatures : MAX_SIGNATURES;
    if (max_sigs && (param->siginfos.size() >= max_sigs)) {
        RNP_LOG("Too many signatures in the stream.");
        if (rctx) {
            rctx->resource_error = RNP_ERROR_RESOURCE_LIMIT;
        }
        return RNP_ERROR_RESOURCE_LIMIT;
    }
    if (resource_time_exceeded(rctx)) {
        return RNP_ERROR_RESOURCE_LIMIT;
    }

    try {
        param->siginfos.emplace_back();
        rnp::SignatureInfo &siginfo = param->siginfos.back();
        pgp::pkt::Signature readsig;
        if (readsig.parse(*readsrc)) {
            RNP_LOG("failed to parse signature");
            siginfo.validity.add_error(RNP_ERROR_SIG_PARSE_ERROR);
            if (sig) {
                *sig = NULL;
            }
            return RNP_SUCCESS;
        }
        param->sigs.push_back(std::move(readsig));
        siginfo.sig = &param->sigs.back();
        if (sig) {
            *sig = siginfo.sig;
        }
        return RNP_SUCCESS;
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        RNP_LOG("%s", e.what());
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }
}

static rnp_result_t
signed_read_cleartext_signatures(pgp_source_t &src, pgp_source_signed_param_t *param)
{
    try {
        rnp::ArmoredSource armor(*param->readsrc);
        while (!armor.eof()) {
            auto ret = signed_read_single_signature(param, &armor.src(), NULL);
            if (ret) {
                return ret;
            }
        }
        return RNP_SUCCESS;
    } catch (const rnp::rnp_exception &e) {
        /* LCOV_EXCL_START */
        RNP_LOG("%s", e.what());
        return e.code();
        /* LCOV_EXCL_END */
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        RNP_LOG("%s", e.what());
        return RNP_ERROR_BAD_FORMAT;
        /* LCOV_EXCL_END */
    }
}

static rnp_result_t
signed_read_signatures(pgp_source_t *src)
{
    pgp_source_signed_param_t *param = (pgp_source_signed_param_t *) src->param;

    /* reading signatures, including the ones for skipped one-passes */
    size_t total = param->onepasses.size() + param->skipped_onepasses;
    auto   op = param->onepasses.rbegin();
    for (size_t i = 0; i < total; i++) {
        pgp::pkt::Signature *sig = NULL;
        rnp_result_t         ret = signed_read_single_signature(param, src, &sig);
        /* we have more onepasses then signatures */
        if (ret == RNP_ERROR_READ) {
            RNP_LOG("Warning: premature end of signatures");
            if (!param->siginfos.empty()) {
                return RNP_SUCCESS;
            }
        }
        if (ret) {
            return ret;
        }
        if (!sig || (op == param->onepasses.rend())) {
            continue;
        }
        if (!sig->matches_onepass(*op)) {
            RNP_LOG("Warning: signature doesn't match one-pass");
        }
        op++;
    }
    return RNP_SUCCESS;
}

static rnp_result_t
signed_src_finish(pgp_source_t *src)
{
    pgp_source_signed_param_t *param = (pgp_source_signed_param_t *) src->param;
    rnp_result_t               ret = RNP_ERROR_GENERIC;

    /* The signature packets follow the signed data and must not be hashed. */
    param->hash_content = false;

    if (param->cleartext) {
        ret = signed_read_cleartext_signatures(*src, param);
    } else {
        ret = signed_read_signatures(src);
    }

    if (ret) {
        return ret;
    }

    /* See https://dev.gnupg.org/T6615 for the details */
    if (param->cleartext) {
        param->lhdr.format = 't';
        param->lhdr.fname_len = 0;
        param->lhdr.timestamp = 0;
        param->has_lhdr = true;
    }

    if (!src->eof()) {
        RNP_LOG("warning: unexpected data on the stream end");
    }

    /* validating signatures */
    ret = RNP_ERROR_SIGNATURE_INVALID;
    for (auto &sinfo : param->siginfos) {
        if (!sinfo.sig) {
            continue;
        }
#if defined(ENABLE_CRYPTO_REFRESH)
        if (sinfo.sig->version == PGP_V6 && param->cleartext) {
            if (param->clr_data_overflow) {
                RNP_LOG("Cannot verify v6 cleartext signature: cleartext message exceeds "
                        "the buffering limit");
                sinfo.validity.mark_validated(RNP_ERROR_SIG_ERROR);
                continue;
            }
            try {
                param->hashes.add_alg(sinfo.sig->halg, sinfo.sig->salt, param->clr_data);
            } catch (const std::exception &e) {
                /* LCOV_EXCL_START */
                RNP_LOG("Failed to create hash for v6 cleartext signature: %s", e.what());
                continue;
                /* LCOV_EXCL_END */
            }
        }
#endif
        try {
            signed_validate_signature(*param, sinfo);
        } catch (const std::exception &e) {
            /* LCOV_EXCL_START */
            RNP_LOG("Signature validation failed: %s", e.what());
            sinfo.validity.mark_validated(RNP_ERROR_SIG_ERROR);
            /* LCOV_EXCL_END */
        }
        if (sinfo.validity.valid()) {
            /* If we have at least one valid signature then data is safe to process */
            ret = RNP_SUCCESS;
        }
    }

    /* call the callback with signature infos */
#if defined(ENABLE_CRYPTO_REFRESH)
    /* v6 cleartext signatures have been validated: release the buffered text */
    std::vector<uint8_t>().swap(param->clr_data);
#endif
    if (param->handler->on_signatures) {
        param->handler->on_signatures(param->siginfos, param->handler->param);
    }
    return ret;
}

/*
 * str is a string to tokenize.
 * delims is a string containing a list of delimiter characters.
 * result is a container<string_type> that supports push_back.
 */
template <typename T>
static void
tokenize(const typename T::value_type &str, const typename T::value_type &delims, T &result)
{
    typedef typename T::value_type::size_type string_size_t;
    const string_size_t                       npos = T::value_type::npos;

    result.clear();
    string_size_t current;
    string_size_t next = 0;
    do {
        next = str.find_first_not_of(delims, next);
        if (next == npos) {
            break;
        }
        current = next;
        next = str.find_first_of(delims, current);
        string_size_t count = (next == npos) ? npos : (next - current);
        result.push_back(str.substr(current, count));
    } while (next != npos);
}

static bool
cleartext_parse_headers(pgp_source_signed_param_t *param)
{
    char           hdr[1024] = {0};
    char *         hval;
    pgp_hash_alg_t halg;
    size_t         hdrlen;

    do {
        if (!param->readsrc->peek_line(hdr, sizeof(hdr), &hdrlen)) {
            RNP_LOG("failed to peek line");
            return false;
        }

        if (!hdrlen) {
            break;
        }

        if (rnp::is_blank_line(hdr, hdrlen)) {
            param->readsrc->skip(hdrlen);
            break;
        }

        try {
            if ((hdrlen >= 6) && !strncmp(hdr, ST_HEADER_HASH, 6)) {
                hval = hdr + 6;

                std::string remainder = hval;

                const std::string        delimiters = ", \t";
                std::vector<std::string> tokens;

                tokenize(remainder, delimiters, tokens);

                for (const auto &token : tokens) {
                    if ((halg = rnp::Hash::alg(token.c_str())) == PGP_HASH_UNKNOWN) {
                        RNP_LOG("unknown halg: %s", token.c_str());
                        continue;
                    }
                    add_hash_for_sig(param, PGP_SIG_TEXT, halg);
                }
            } else {
                RNP_LOG("unknown header '%s'", hdr);
            }
        } catch (const std::exception &e) {
            /* LCOV_EXCL_START */
            RNP_LOG("%s", e.what());
            return false;
            /* LCOV_EXCL_END */
        }

        param->readsrc->skip(hdrlen);

        if (!param->readsrc->skip_eol_tolerant()) {
            return false;
        }
    } while (1);

    /* we have exactly one empty line after the headers. Stray carriage
     * returns around it are part of this very line ending, so tolerating
     * them does not touch the signed text which follows. */
    return param->readsrc->skip_eol_tolerant();
}

static void
cleartext_out_append(pgp_source_signed_param_t *param, const uint8_t *buf, size_t len)
{
    if (!len) {
        return;
    }
    if (param->outlen + len > param->out.size()) {
        param->out.resize(param->outlen + len);
    }
    memcpy(param->out.data() + param->outlen, buf, len);
    param->outlen += len;
}

static void
cleartext_flush_pending_eol(pgp_source_signed_param_t *param)
{
    if (!param->clr_pending_eollen) {
        return;
    }
    cleartext_out_append(param, param->clr_pending_eol, param->clr_pending_eollen);
    param->clr_pending_eollen = 0;
}

/* Append already-canonical line content to the cleartext output and the signature
 * hashes. */
static void
cleartext_emit_line(pgp_source_signed_param_t *param,
                    pgp_source_t *             src,
                    const uint8_t *            buf,
                    size_t                     len)
{
    cleartext_out_append(param, buf, len);
    signed_src_update(src, buf, len);
}

static void
cleartext_process_line(pgp_source_t *src, const uint8_t *buf, size_t len, bool eol)
{
    pgp_source_signed_param_t *param = (pgp_source_signed_param_t *) src->param;

    /* check for dashes only if we are not in the middle */
    if (!param->clr_mline && (len > 0) && (buf[0] == CH_DASH)) {
        if ((len > 1) && (buf[1] == CH_SPACE)) {
            buf += 2;
            len -= 2;
        } else if ((len > 5) && !memcmp(buf, ST_DASHES, 5)) {
            param->clr_eod = true;
            /* the line ending before the signature armor is the separator, not
             * part of the cleartext */
            param->clr_pending_eollen = 0;
            return;
        } else {
            /* RFC 4880/9580 require every line starting with a dash to be
             * dash-escaped; treat the malformed message as invalid the
             * same way GnuPG does. */
            RNP_LOG("dash at the line begin");
            param->clrError = true;
        }
    }

    cleartext_flush_pending_eol(param);

    /* hash eol if it is not the first line and we are not in the middle */
    if (!param->clr_fline && !param->clr_mline) {
        /* we hash \r\n after the previous line to not hash the last eol before the sig */
        signed_src_update(src, ST_CRLF, 2);
    }

    if (!len) {
        if (eol) {
            /* spaces/tabs held from a previous chunk were trailing this line */
            param->clr_pending_ws.clear();
        }
        return;
    }

    /* Find the end of the content in this segment. Spaces and tabs at the end of a
     * chunk may be the line-trailing whitespace which RFC 4880 strips before hashing,
     * or interior whitespace when more of the line follows in the next chunk. Hold
     * them in clr_pending_ws until that is known, so canonicalization does not depend
     * on the read chunk boundary.
     * A carriage return that is not the CR of the line-ending CRLF is signed content
     * and must be kept. */
    size_t end = len;
    while ((end > 0) && ((buf[end - 1] == CH_SPACE) || (buf[end - 1] == CH_TAB))) {
        end--;
    }
    if (!end) {
        if (eol) {
            /* the whole segment and any held whitespace are trailing */
            param->clr_pending_ws.clear();
        } else {
            param->clr_pending_ws.insert(param->clr_pending_ws.end(), buf, buf + len);
        }
        return;
    }
    /* Non-whitespace content follows the held whitespace: it is interior, keep it. */
    if (!param->clr_pending_ws.empty()) {
        cleartext_emit_line(
          param, src, param->clr_pending_ws.data(), param->clr_pending_ws.size());
        param->clr_pending_ws.clear();
    }
    cleartext_emit_line(param, src, buf, end);
    if (!eol && (end < len)) {
        param->clr_pending_ws.insert(param->clr_pending_ws.end(), buf + end, buf + len);
    }
}

static bool
cleartext_src_read(pgp_source_t *src, void *buf, size_t len, size_t *readres)
{
    pgp_source_signed_param_t *param = (pgp_source_signed_param_t *) src->param;
    if (!param) {
        return false; // LCOV_EXCL_LINE
    }

    uint8_t  srcb[CT_BUF_LEN];
    uint8_t *cur, *en, *bg;
    size_t   read = 0;
    size_t   origlen = len;

    read = param->outlen - param->outpos;
    if (read >= len) {
        if (len) {
            memcpy(buf, param->out.data() + param->outpos, len);
            param->outpos += len;
            if (param->outpos == param->outlen) {
                param->outpos = param->outlen = 0;
            }
        }
        *readres = len;
        return true;
    } else if (read > 0) {
        memcpy(buf, param->out.data() + param->outpos, read);
        len -= read;
        buf = (uint8_t *) buf + read;
        param->outpos = param->outlen = 0;
    }

    if (param->clr_eod) {
        *readres = origlen - len;
        return true;
    }

    do {
        if (!param->readsrc->peek(srcb, sizeof(srcb), &read)) {
            return false;
        } else if (!read) {
            /* trailing spaces/tabs of a final line without a line ending are content */
            if (!param->clr_pending_ws.empty()) {
                cleartext_emit_line(
                  param, src, param->clr_pending_ws.data(), param->clr_pending_ws.size());
                param->clr_pending_ws.clear();
            }
            /* no signature armor: keep the last line ending in the output */
            if (param->clr_pending_eollen) {
                cleartext_flush_pending_eol(param);
                read = param->outlen > len ? len : param->outlen;
                if (read) {
                    memcpy(buf, param->out.data(), read);
                    buf = (uint8_t *) buf + read;
                    len -= read;
                }
                if (read == param->outlen) {
                    param->outlen = 0;
                } else {
                    param->outpos = read;
                }
            }
            break;
        }

        /* processing data line by line, eol could be \n or \r\n */
        for (cur = srcb, bg = srcb, en = cur + read; cur < en; cur++) {
            if ((*cur == CH_LF) ||
                ((*cur == CH_CR) && (cur + 1 < en) && (*(cur + 1) == CH_LF))) {
                cleartext_process_line(src, bg, cur - bg, true);
                /* processing eol */
                if (param->clrError) {
                    return false;
                }
                if (param->clr_eod) {
                    break;
                }

                /* defer the eol: it is dropped if the next line is the signature armor */
                param->clr_fline = false;
                param->clr_mline = false;
                param->clr_pending_eollen = 0;
                if (*cur == CH_CR) {
                    param->clr_pending_eol[param->clr_pending_eollen++] = *cur++;
                }
                param->clr_pending_eol[param->clr_pending_eollen++] = *cur;
                bg = cur + 1;
            }
        }

        /* if line is larger then 4k then just dump it out */
        if ((bg == srcb) && !param->clr_eod) {
            /* if last char is \r, and it's not the end of stream, then do not dump it */
            if ((en > bg) && (*(en - 1) == CH_CR) && (read > 1)) {
                en--;
            }
            cleartext_process_line(src, bg, en - bg, false);
            if (param->clrError) {
                return false;
            }
            param->clr_mline = true;
            bg = en;
        }
        param->readsrc->skip(bg - srcb);

        /* put data from the param->out to buf */
        read = param->outlen > len ? len : param->outlen;
        if (read) {
            memcpy(buf, param->out.data(), read);
            buf = (uint8_t *) buf + read;
            len -= read;
        }

        if (read == param->outlen) {
            param->outlen = 0;
        } else {
            param->outpos = read;
        }

        /* we got to the signature marker */
        if (param->clr_eod || !len) {
            break;
        }
    } while (1);

    *readres = origlen - len;
    return true;
}

static void
append_security_finding_safe(std::vector<rnp::SecurityFinding> *findings,
                             std::mutex *                       mtx,
                             const rnp::SecurityFinding &       finding)
{
    if (!findings) {
        return;
    }
    std::unique_lock<std::mutex> lock;
    if (mtx) {
        lock = std::unique_lock<std::mutex>(*mtx);
    }
    for (const auto &existing : *findings) {
        if ((existing.type == finding.type) && (existing.feature == finding.feature) &&
            (existing.algorithm == finding.algorithm) && (existing.action == finding.action) &&
            (existing.verdict == finding.verdict) && (existing.rule == finding.rule) &&
            (existing.origin == finding.origin) && (existing.source == finding.source)) {
            return;
        }
    }
    findings->push_back(finding);
}

/* Evaluate the security profile for a subject and collect any warn/deny finding in the
 * operation context. The mutex is also used by append_security_finding_safe() from the
 * parallel hidden-recipient trial decryption workers, so every access to
 * security_findings takes it. */
static rnp::SecurityDecision
check_security(rnp_ctx_t &                           ctx,
               const rnp::SecuritySubject &          subject,
               const std::vector<rnp::SecurityRule> *extra_rules = nullptr)
{
    std::lock_guard<std::mutex> lock(ctx.security_findings_mtx);
    if (extra_rules) {
        return ctx.sec_ctx.profile.check_with_extra_rules(
          subject, ctx.sec_ctx.time(), *extra_rules, &ctx.security_findings);
    }
    return ctx.sec_ctx.profile.check(subject, ctx.sec_ctx.time(), &ctx.security_findings);
}

static bool
cipher_decryption_allowed(pgp_source_encrypted_param_t *param, pgp_symm_alg_t alg)
{
    if (!param || !param->handler || !param->handler->ctx) {
        return true;
    }
    rnp::SecuritySubject subject;
    subject.type = rnp::FeatureType::Cipher;
    subject.feature = static_cast<int>(alg);
    subject.action = rnp::SecurityAction::Decrypt;
    rnp::SecurityDecision decision = check_security(*param->handler->ctx, subject);
    /* warn is accepted (with a finding); only deny refuses processing. */
    return decision.verdict != rnp::SecurityVerdict::Deny;
}

static bool
s2k_hash_decryption_allowed(pgp_source_encrypted_param_t *param, pgp_hash_alg_t halg)
{
    if (!param || !param->handler || !param->handler->ctx) {
        return true;
    }
    rnp::SecuritySubject subject;
    subject.type = rnp::FeatureType::Hash;
    subject.feature = static_cast<int>(halg);
    subject.action = rnp::SecurityAction::Decrypt;
    subject.usage = rnp::SecurityUsage::S2kKdf;
    rnp::SecurityDecision decision = check_security(*param->handler->ctx, subject);
    /* Deprecated S2K hashes remain decryptable as legacy use (warn finding);
     * only a deny verdict rejects. */
    return decision.verdict != rnp::SecurityVerdict::Deny;
}

static bool
encrypted_decrypt_cfb_header(pgp_source_encrypted_param_t *param,
                             pgp_symm_alg_t                alg,
                             uint8_t *                     key,
                             bool                          check_prefix)
{
    if (!cipher_decryption_allowed(param, alg)) {
        RNP_LOG("Symmetric cipher is disallowed for decryption by the security profile");
        return false;
    }
    pgp_crypt_t crypt;
    uint8_t     enchdr[PGP_MAX_BLOCK_SIZE + 2];
    uint8_t     dechdr[PGP_MAX_BLOCK_SIZE + 2];
    unsigned    blsize;

    if (!(blsize = pgp_block_size(alg))) {
        return false;
    }

    /* reading encrypted header to check the password validity */
    if (!param->pkt.readsrc->peek_eq(enchdr, blsize + 2)) {
        RNP_LOG("failed to read encrypted header");
        return false;
    }

    /* having symmetric key in keybuf let's decrypt blocksize + 2 bytes and check them */
    if (!pgp_cipher_cfb_start(&crypt, alg, key, NULL)) {
        RNP_LOG("failed to start cipher");
        return false;
    }

    pgp_cipher_cfb_decrypt(&crypt, dechdr, enchdr, blsize + 2);

    if (check_prefix && ((dechdr[blsize] != dechdr[blsize - 2]) ||
                         (dechdr[blsize + 1] != dechdr[blsize - 1]))) {
        RNP_LOG("Decryption failed");
        goto error;
    }

    param->pkt.readsrc->skip(blsize + 2);
    param->decrypt = crypt;

    /* init mdc if it is here */
    /* RFC 4880, 5.13: Unlike the Symmetrically Encrypted Data Packet, no special CFB
     * resynchronization is done after encrypting this prefix data. */
    if (param->auth_type == rnp::AuthType::None) {
        pgp_cipher_cfb_resync(&param->decrypt, enchdr + 2);
        return true;
    }

    try {
        param->mdc = rnp::Hash::create(PGP_HASH_SHA1);
        param->mdc->add(dechdr, blsize + 2);
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        RNP_LOG("cannot create sha1 hash: %s", e.what());
        goto error;
        /* LCOV_EXCL_END */
    }
    return true;
error:
    pgp_cipher_cfb_finish(&crypt);
    return false;
}

static bool
encrypted_start_aead(pgp_source_encrypted_param_t *param, pgp_symm_alg_t alg, uint8_t *key)
{
#if !defined(ENABLE_AEAD)
    RNP_LOG("AEAD is not enabled.");
    return false;
#else
    size_t gran;

    if (!cipher_decryption_allowed(param, alg)) {
        RNP_LOG("AEAD cipher is disallowed for decryption by the security profile");
        return false;
    }

    if (alg != param->aead_hdr.ealg) {
        return false;
    }
#ifdef ENABLE_CRYPTO_REFRESH
    std::vector<uint8_t> seipd_v2_key;
    if (param->is_v2_seipd()) {
        seipd_v2_aead_fields_t aead_fields =
          seipd_v2_key_and_nonce_derivation(param->seipdv2_hdr, key);
        seipd_v2_key = aead_fields.key;
        key = std::move(seipd_v2_key.data());
        // param->seipd_v2_nonce = std::move(aead_fields.nonce);
        if (aead_fields.nonce.size() > sizeof(param->aead_hdr.iv)) {
            // signalling error would be better here
            aead_fields.nonce.resize(sizeof(param->aead_hdr.iv));
        }
        memcpy(param->aead_hdr.iv, aead_fields.nonce.data(), aead_fields.nonce.size());
    }
#endif

    /* initialize cipher with key */
    if (!pgp_cipher_aead_init(
          &param->decrypt, param->aead_hdr.ealg, param->aead_hdr.aalg, key, true)) {
        return false;
    }

    gran = pgp_cipher_aead_granularity(&param->decrypt);
    if (gran > sizeof(param->cache)) {
        RNP_LOG("wrong granularity");
        return false;
    }

    return encrypted_start_aead_chunk(param, 0, false);
#endif
}

static void
record_session_key(pgp_source_encrypted_param_t *param,
                   pgp_symm_alg_t                alg,
                   const uint8_t *               key,
                   size_t                        keylen)
{
    if (!param->handler || !param->handler->ctx ||
        param->handler->ctx->used_session_key.size() || !keylen) {
        return;
    }
    try {
        param->handler->ctx->used_session_key.assign(key, key + keylen);
        param->handler->ctx->used_session_key_alg = alg;
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
    }
}

static bool
encrypted_try_session_key(pgp_source_encrypted_param_t *param,
                          pgp_symm_alg_t                alg,
                          rnp::secure_bytes &           key)
{
    size_t keylen = pgp_key_size(alg);
    if (!keylen || (key.size() != keylen)) {
        return false;
    }
    if (param->use_cfb()) {
        if (!encrypted_decrypt_cfb_header(param, alg, key.data(), true)) {
            return false;
        }
        param->salg = alg;
        return true;
    }
    if (alg != param->aead_hdr.ealg) {
        return false;
    }
    if (!encrypted_start_aead(param, alg, key.data())) {
        return false;
    }
    param->salg = alg;
    return true;
}

static bool
check_decrypted_symkey(pgp_pubkey_alg_t alg, size_t keylen, rnp::secure_bytes &decbuf)
{
    /* Validate size */
    size_t inc = have_pkesk_checksum(alg) ? 2 : 0;
    if (decbuf.size() != keylen + inc) {
        RNP_LOG("Decryption failed");
        return false;
    }
    /* Will be always true for non-experimental pqc/crypto-refresh */
    if (!inc) {
        return true;
    }
    /* Validate checksum */
    rnp::secure_array<uint16_t, 1> checksum;
    for (size_t i = 0; i < decbuf.size() - 2; i++) {
        checksum[0] += decbuf[i];
    }
    if (checksum[0] != (decbuf[keylen + 1] | ((uint16_t) decbuf[keylen] << 8))) {
        RNP_LOG("Decryption failed");
        return false;
    }
    decbuf.resize(keylen);
    return true;
}

static bool
external_decryption_supported(pgp_pubkey_alg_t alg)
{
    switch (alg) {
    case PGP_PKA_RSA:
    case PGP_PKA_RSA_ENCRYPT_ONLY:
    case PGP_PKA_ECDH:
        return true;
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_X25519:
    case PGP_PKA_X448:
        return true;
#endif
#if defined(ENABLE_PQC)
    case PGP_PKA_KYBER768_X25519:
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_KYBER1024_X448:
    case PGP_PKA_KYBER768_P384:
    case PGP_PKA_KYBER1024_P521:
    case PGP_PKA_KYBER768_BP384:
    case PGP_PKA_KYBER1024_BP512:
#endif
        return true;
#endif
    default:
        return false;
    }
}

static rnp_result_t
encrypted_decrypt_external(const rnp::Key &                seckey,
                           const pgp_pk_sesskey_t &        sesskey,
                           const pgp::EncMaterial &        encmaterial,
                           const rnp_external_decryptor_t &decryptor,
                           rnp::secure_bytes &             out)
{
    if (!decryptor.cb) {
        RNP_LOG("External decryptor callback is not set.");
        return RNP_ERROR_DECRYPT_FAILED;
    }
    if (!external_decryption_supported(sesskey.alg)) {
        RNP_LOG("External decryption is not supported for algorithm %d", (int) sesskey.alg);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    /* Serialize the algorithm-specific PKESK material in its wire encoding. */
    pgp_packet_body_t body(PGP_PKT_PK_SESSION_KEY);
    try {
        encmaterial.write(body);
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    const auto &fp = seckey.fp();
    uint8_t *   raw = NULL;
    size_t      rawlen = 0;
    auto        ret = decryptor.cb(decryptor.app_ctx,
                            fp.data(),
                            fp.size(),
                            (uint8_t) sesskey.alg,
                            (uint8_t) sesskey.version,
                            body.data(),
                            body.size(),
                            &raw,
                            &rawlen);
    if (ret) {
        if (raw) {
            secure_clear(raw, rawlen);
        }
        free(raw);
        return ret;
    }
    if (!raw || !rawlen) {
        free(raw);
        RNP_LOG("External decryptor returned no session key.");
        return RNP_ERROR_DECRYPT_FAILED;
    }
    try {
        out.assign(raw, raw + rawlen);
    } catch (const std::exception &e) {
        secure_clear(raw, rawlen);
        free(raw);
        RNP_LOG("%s", e.what());
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    secure_clear(raw, rawlen);
    free(raw);
    return RNP_SUCCESS;
}

/* Everything a session-key decryption attempt needs besides the candidate key and
 * the PKESK: the values which would otherwise be read from the shared encrypted
 * source state. Copied before worker threads start, so the concurrent trial only
 * touches its own PKESK copy, the key material and thread-safe process state. */
struct encrypted_key_try_env {
    rnp::SecurityContext &             sec_ctx;
    const rnp_external_decryptor_t &   decryptor;
    const pgp_password_provider_t &    password_provider;
    rnp::AuthType                      auth_type;
    pgp_symm_alg_t                     aead_ealg;
    bool                               v2_seipd;
    std::vector<rnp::SecurityFinding> *findings;
    std::mutex *                       findings_mtx;

    encrypted_key_try_env(rnp::SecurityContext &             sctx,
                          const rnp_external_decryptor_t &   decryptor,
                          const pgp_password_provider_t &    password_provider,
                          rnp::AuthType                      auth_type,
                          pgp_symm_alg_t                     aead_ealg,
                          bool                               v2_seipd,
                          std::vector<rnp::SecurityFinding> *findings,
                          std::mutex *                       findings_mtx)
        : sec_ctx(sctx), decryptor(decryptor), password_provider(password_provider),
          auth_type(auth_type), aead_ealg(aead_ealg), v2_seipd(v2_seipd), findings(findings),
          findings_mtx(findings_mtx)
    {
    }
};

static encrypted_key_try_env
encrypted_key_env_from_param(pgp_source_encrypted_param_t &     param,
                             rnp::SecurityContext &             ctx,
                             const rnp_external_decryptor_t &   decryptor,
                             const pgp_password_provider_t &    password_provider,
                             std::vector<rnp::SecurityFinding> *findings = nullptr,
                             std::mutex *                       findings_mtx = nullptr)
{
#if defined(ENABLE_CRYPTO_REFRESH)
    bool v2_seipd = param.is_v2_seipd();
#else
    bool v2_seipd = false;
#endif
    return encrypted_key_try_env(ctx,
                                 decryptor,
                                 password_provider,
                                 param.auth_type,
                                 param.aead_hdr.ealg,
                                 v2_seipd,
                                 findings,
                                 findings_mtx);
}

/* Outcome of decrypting one PKESK with one candidate key. `key` and `salg` are
 * only valid when `decrypted` is set; starting the stream cipher in `param` is
 * done separately by encrypted_commit_session_key() on the calling thread. */
struct encrypted_key_trial_t {
    rnp::secure_bytes  key;                  /* decrypted session key */
    pgp_symm_alg_t     salg{PGP_SA_UNKNOWN}; /* session key cipher algorithm */
    rnp_result_t       keyerr{RNP_SUCCESS};  /* BAD_PASSWORD or KEY_ON_TOKEN */
    bool               decrypted{false};     /* key decrypted, checksum matched */
    bool               done{false};          /* result is available (worker pool) */
    std::exception_ptr exception;            /* error thrown by the trial */
};

static bool
encrypted_decrypt_session_key(const encrypted_key_try_env &env,
                              pgp_pk_sesskey_t             sesskey,
                              rnp::Key &                   seckey,
                              encrypted_key_trial_t &      trial)
{
    trial.keyerr = RNP_SUCCESS;
    trial.decrypted = false;
    auto encmaterial = sesskey.parse_material();
    if (!encmaterial || !seckey.material()) {
        RNP_LOG("Decryption failed");
        return false;
    }
    seckey.material()->validate(env.sec_ctx, false);
    if (!seckey.material()->valid()) {
        /* LCOV_EXCL_START */
        RNP_LOG("Attempt to decrypt using the key with invalid material.");
        return false;
        /* LCOV_EXCL_END */
    }
    {
        uint32_t bits = 0;
        if (seckey.material()) {
            bits = static_cast<uint32_t>(seckey.material()->bits());
        }
        rnp::SecuritySubject pk_subject;
        pk_subject.type = rnp::FeatureType::PublicKey;
        pk_subject.feature = static_cast<int>(sesskey.alg);
        pk_subject.bits = bits;
        pk_subject.curve = static_cast<int16_t>(seckey.curve());
        pk_subject.key_version = static_cast<uint8_t>(seckey.version());
        pk_subject.action = rnp::SecurityAction::Decrypt;
        rnp::normalize_security_subject(pk_subject);
        rnp::SecurityDecision pdecision =
          env.sec_ctx.profile.check(pk_subject, env.sec_ctx.time(), nullptr);
        if (pdecision.verdict != rnp::SecurityVerdict::Allow) {
            rnp::SecurityFinding finding = rnp::make_security_finding(pk_subject, pdecision);
            append_security_finding_safe(env.findings, env.findings_mtx, finding);
        }
        if (pdecision.verdict == rnp::SecurityVerdict::Deny) {
            RNP_LOG(
              "Public key algorithm is disallowed for decryption by the security profile");
            return false;
        }
        /* Composite algorithms evaluate both components as well. */
        const rnp::CompositeComponent *components = nullptr;
        size_t                         comp_count =
          rnp::composite_components(pk_subject.algorithm_name.c_str(), components);
        for (size_t i = 0; i < comp_count; i++) {
            const auto &         comp = components[i];
            rnp::SecuritySubject cs;
            cs.type = rnp::FeatureType::PublicKey;
            cs.feature = comp.feature;
            cs.bits = comp.bits;
            cs.curve = static_cast<int16_t>(comp.curve);
            cs.key_version = pk_subject.key_version;
            cs.action = rnp::SecurityAction::Decrypt;
            cs.algorithm_name = comp.name;
            rnp::normalize_security_subject(cs);
            rnp::SecurityDecision cd =
              env.sec_ctx.profile.check(cs, env.sec_ctx.time(), nullptr);
            if (cd.verdict != rnp::SecurityVerdict::Allow) {
                rnp::SecurityFinding finding = rnp::make_security_finding(cs, cd);
                append_security_finding_safe(env.findings, env.findings_mtx, finding);
            }
            if (cd.verdict == rnp::SecurityVerdict::Deny) {
                RNP_LOG("Composite public key component %s is disallowed for decryption",
                        comp.name);
                return false;
            }
        }
        /* ECDH KDF hash use. */
        if (sesskey.alg == PGP_PKA_ECDH) {
            auto *ecdh = dynamic_cast<pgp::ECDHKeyMaterial *>(seckey.material());
            if (ecdh && ecdh->kdf_hash_alg()) {
                rnp::SecuritySubject kdf_subject;
                kdf_subject.type = rnp::FeatureType::Hash;
                kdf_subject.feature = static_cast<int>(ecdh->kdf_hash_alg());
                kdf_subject.usage = rnp::SecurityUsage::EcdhKdf;
                kdf_subject.action = rnp::SecurityAction::Decrypt;
                rnp::normalize_security_subject(kdf_subject);
                rnp::SecurityDecision kd =
                  env.sec_ctx.profile.check(kdf_subject, env.sec_ctx.time(), nullptr);
                if (kd.verdict != rnp::SecurityVerdict::Allow) {
                    rnp::SecurityFinding finding = rnp::make_security_finding(kdf_subject, kd);
                    append_security_finding_safe(env.findings, env.findings_mtx, finding);
                }
                if (kd.verdict == rnp::SecurityVerdict::Deny) {
                    RNP_LOG("ECDH KDF hash is disallowed for decryption by the security "
                            "profile");
                    return false;
                }
            }
        }
    }

#if defined(ENABLE_CRYPTO_REFRESH)
    /* Crypto Refresh:
        - The payload following any v6 PKESK or v6 SKESK packet MUST be a v2 SEIPD.
        - implementations MUST NOT precede a v2 SEIPD payload with either v3 PKESK or v4
       SKESK packets. */
    if ((env.v2_seipd && (sesskey.version != PGP_PKSK_V6)) ||
        (env.auth_type == rnp::AuthType::MDC && (sesskey.version != PGP_PKSK_V3))) {
        RNP_LOG("Attempt to mix SEIPD v1 with PKESK v6 or SEIPD v2 with PKESK v3");
        return false;
    }
#endif

#if defined(ENABLE_CRYPTO_REFRESH) || defined(ENABLE_PQC)
    /* If AES is forced then salg must be stored plaintext in material */
    sesskey.salg = encmaterial->salg;
    /* check that AES is used when mandated by the standard */
    if (!check_enforce_aes_v3_pkesk(sesskey.alg, sesskey.salg, sesskey.version)) {
        RNP_LOG("For the given asymmetric encryption algorithm in the PKESK, only AES is "
                "allowed but another algorithm has been detected.");
        return false;
    }
#endif

    /* Decrypting session key value */
    rnp::secure_bytes decbuf;
    if (sesskey.alg == PGP_PKA_ECDH) {
        auto ecdh = dynamic_cast<pgp::ECDHEncMaterial *>(encmaterial.get());
        assert(ecdh);
        ecdh->enc.fp = seckey.fp().vec();
    }
    rnp_result_t err;
    if (seckey.external()) {
        /* the private-key operation is delegated to the external decryptor callback */
        err = encrypted_decrypt_external(seckey, sesskey, *encmaterial, env.decryptor, decbuf);
    } else if (seckey.is_on_token()) {
        /* the private-key operation is performed by the PC/SC smartcard driver */
        err = rnp::smartcard::decrypt_session_key(
          seckey, sesskey, *encmaterial, env.password_provider, decbuf);
    } else if (seckey.has_pkcs11()) {
        /* the private-key operation is performed by the PKCS#11 token */
        err = rnp::pkcs11::decrypt_session_key(
          seckey, sesskey, *encmaterial, env.password_provider, decbuf);
#if defined(ENABLE_TPM)
    } else if (seckey.has_tpm()) {
        /* the private-key operation is performed by the TPM */
        err = rnp::tpm::decrypt_session_key(
          seckey, sesskey, *encmaterial, env.password_provider, decbuf);
#endif
    } else {
        err = seckey.material()->decrypt(env.sec_ctx, decbuf, *encmaterial);
    }
    if (err) {
        if ((err == RNP_ERROR_BAD_PASSWORD) || (err == RNP_ERROR_KEY_ON_TOKEN)) {
            trial.keyerr = err;
        }
        return false;
    }
    /* decrypt() may report success yet return an empty buffer (for example
     * PKCS#1 v1.5 unpadding of a zero-length payload), so guard the decbuf[0]
     * read and the erase() below against an empty session-key buffer. */
    if (decbuf.empty()) {
        RNP_LOG("Decryption failed");
        return false;
    }

    /* Only a v3 PKESK encrypts a leading symmetric-algorithm octet with the
     * session key (RFC 9580 §5.1.1, §5.1.3, §11.5). A v6 PKESK does not: the
     * cipher is carried in the v2 SEIPD header. Stripping a byte here shifts
     * the following checksum and rejects a valid ECDH/RSA/ElGamal session key. */
    if (do_encrypt_pkesk_v3_alg_id(sesskey.alg) && (sesskey.version == PGP_PKSK_V3)) {
        sesskey.salg = static_cast<pgp_symm_alg_t>(decbuf[0]);
        decbuf.erase(decbuf.begin());
    }
    size_t keylen = 0;
    if (sesskey.version == PGP_PKSK_V3) {
        keylen = pgp_key_size(sesskey.salg);
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    else if (sesskey.version == PGP_PKSK_V6) { // V6 PKESK
        keylen = pgp_key_size(env.aead_ealg);
    }
#endif
    /* Check checksum if there is one */
    if (!check_decrypted_symkey(sesskey.alg, keylen, decbuf)) {
        return false;
    }

#if defined(ENABLE_PQC_DBG_LOG)
    RNP_LOG_U8VEC("Session Key: %s",
                  std::vector<uint8_t>(decbuf.data(), decbuf.data() + keylen));
#endif

#if defined(ENABLE_CRYPTO_REFRESH)
    if (sesskey.version == PGP_PKSK_V6) { // PGP_PKSK_V6
        /* The cipher id is not inside the v6 PKESK. It comes from the v2 SEIPD. */
        trial.salg = env.aead_ealg;
    } else
#endif
    {
        trial.salg = sesskey.salg;
    }
    trial.key = std::move(decbuf);
    trial.decrypted = true;
    return true;
}

/* Initialize the stream cipher in `param` with the decrypted session key and record
 * it in the operation context. Runs on the calling thread. */
static bool
encrypted_commit_session_key(pgp_source_encrypted_param_t *param,
                             const pgp_pk_sesskey_t &      sesskey,
                             encrypted_key_trial_t &       trial)
{
#if defined(ENABLE_CRYPTO_REFRESH)
    if (sesskey.version == PGP_PKSK_V6) { // PGP_PKSK_V6
        /* The cipher id is not inside the v6 PKESK. It comes from the v2 SEIPD. */
        if (!encrypted_start_aead(param, param->aead_hdr.ealg, trial.key.data())) {
            return false;
        }
        param->salg = param->aead_hdr.ealg;
        record_session_key(param, param->aead_hdr.ealg, trial.key.data(), trial.key.size());
        return true;
    }
#endif
    /* v3 PKSK by default */
    bool res = false;
    if (param->use_cfb()) {
        /* Decrypt header */
        res = encrypted_decrypt_cfb_header(
          param, trial.salg, trial.key.data(), param->auth_type != rnp::AuthType::MDC);
    } else {
        /* Start AEAD decrypting, assuming we have correct key */
        res = encrypted_start_aead(param, trial.salg, trial.key.data());
    }
    if (res) {
        param->salg = trial.salg;
        record_session_key(param, trial.salg, trial.key.data(), trial.key.size());
    }
    return res;
}

static bool
encrypted_try_key(pgp_source_encrypted_param_t *  param,
                  pgp_pk_sesskey_t &              sesskey,
                  rnp::Key &                      seckey,
                  rnp::SecurityContext &          ctx,
                  const rnp_external_decryptor_t &decryptor,
                  const pgp_password_provider_t & password_provider,
                  rnp_result_t *                  keyerr)
{
    rnp_ctx_t *rctx = (param->handler && param->handler->ctx) ? param->handler->ctx : nullptr;
    auto       env = encrypted_key_env_from_param(*param,
                                            ctx,
                                            decryptor,
                                            password_provider,
                                            rctx ? &rctx->security_findings : nullptr,
                                            rctx ? &rctx->security_findings_mtx : nullptr);
    encrypted_key_trial_t trial;
    if (!encrypted_decrypt_session_key(env, sesskey, seckey, trial)) {
        if (keyerr && (trial.keyerr != RNP_SUCCESS)) {
            *keyerr = trial.keyerr;
        }
        return false;
    }
    return encrypted_commit_session_key(param, sesskey, trial);
}

/* Total number of S2K derivations which may be spent on the symmetric (password-based)
 * session keys of one decryption operation. Every tried SKESK costs one derivation whose
 * cost is attacker-chosen (the iterated count or the Argon2 parameters), and the number
 * of SKESKs is bounded only by MAX_RECIPIENTS, so the two would multiply into a work
 * factor far beyond what either bound alone suggests. The limit spans all password
 * attempts and, being kept in the operation context, all the nested encrypted layers. */
#define MAX_S2K_TRIES 64
static int
encrypted_try_password(pgp_source_encrypted_param_t *param, const char *password)
{
    bool keyavail = false; /* tried password at least once */

    for (auto &skey : param->symencs) {
        if (!cipher_decryption_allowed(param, skey.alg)) {
            RNP_LOG("Symmetric cipher is disallowed for decryption by the security profile");
            continue;
        }
        if (!s2k_hash_decryption_allowed(param, skey.s2k.hash_alg)) {
            RNP_LOG("S2K hash is disallowed for decryption by the security profile");
            continue;
        }
        {
            rnp::SecuritySubject s2k_subject;
            s2k_subject.type = rnp::FeatureType::S2k;
            s2k_subject.action = rnp::SecurityAction::Decrypt;
            s2k_subject.s2k_type = static_cast<uint8_t>(skey.s2k.specifier);
            if (skey.s2k.specifier == PGP_S2KS_ITERATED_AND_SALTED) {
                s2k_subject.s2k_iterations = pgp_s2k_decode_iterations(skey.s2k.iterations);
            }
            rnp::SecurityDecision s2k_decision =
              check_security(*param->handler->ctx, s2k_subject);
            if (s2k_decision.verdict == rnp::SecurityVerdict::Deny) {
                RNP_LOG(
                  "S2K parameters are disallowed for decryption by the security profile");
                continue;
            }
        }
        if (param->handler->ctx->s2k_tries >= MAX_S2K_TRIES) {
            RNP_LOG("Limit of %d S2K derivations for the operation is reached, "
                    "skipping the rest of the SKESK packets",
                    (int) MAX_S2K_TRIES);
            break;
        }
        rnp::secure_array<uint8_t, PGP_MAX_KEY_SIZE + 1> keybuf;
        /* deriving symmetric key from password */
        size_t keysize = pgp_key_size(skey.alg);
        if (!keysize || !pgp_s2k_derive_key(&skey.s2k, password, keybuf.data(), keysize)) {
            continue;
        }
        param->handler->ctx->s2k_tries++;
        pgp_crypt_t    crypt;
        pgp_symm_alg_t alg;

        if (skey.version == PGP_SKSK_V4) {
            /* v4 symmetrically-encrypted session key */
            if (skey.enckeylen > 0) {
                /* decrypting session key */
                if (!pgp_cipher_cfb_start(&crypt, skey.alg, keybuf.data(), NULL)) {
                    continue;
                }

                pgp_cipher_cfb_decrypt(&crypt, keybuf.data(), skey.enckey, skey.enckeylen);
                pgp_cipher_cfb_finish(&crypt);

                alg = (pgp_symm_alg_t) keybuf[0];
                keysize = pgp_key_size(alg);
                if (!keysize || (keysize + 1 != skey.enckeylen)) {
                    continue;
                }
                memmove(keybuf.data(), keybuf.data() + 1, keysize);
            } else {
                alg = (pgp_symm_alg_t) skey.alg;
            }

            if (!pgp_block_size(alg)) {
                continue;
            }
            keyavail = true;
        } else if (skey.version == PGP_SKSK_V5
#if defined(ENABLE_CRYPTO_REFRESH)
                   || skey.version == PGP_SKSK_V6
#endif
        ) {
#if !defined(ENABLE_AEAD)
            continue;
#else
            /* v5 AEAD-encrypted session key */
            size_t taglen = pgp_cipher_aead_tag_len(skey.aalg);
            size_t ceklen = pgp_key_size(param->aead_hdr.ealg);
            if (!taglen || !ceklen || (ceklen + taglen != skey.enckeylen)) {
                RNP_LOG("CEK len/alg mismatch");
                continue;
            }
            alg = skey.alg;

            /* initialize cipher */
#if defined(ENABLE_CRYPTO_REFRESH)
            if (skey.version == PGP_SKSK_V6) {
                /* For v6 SKESK, we use the S2K derived key as input to the KDF */
                auto kdf = rnp::Hkdf::create(PGP_HASH_SHA256);

                std::vector<uint8_t> kdf_info;
                kdf_info.push_back(PGP_PKT_SK_SESSION_KEY | PGP_PTAG_ALWAYS_SET |
                                   PGP_PTAG_NEW_FORMAT);
                kdf_info.push_back(skey.version);
                kdf_info.push_back(skey.alg);
                kdf_info.push_back(skey.aalg);

                std::vector<uint8_t> kdf_input(keybuf.data(),
                                               keybuf.data() + pgp_key_size(skey.alg));

                kdf->extract_expand(NULL,
                                    0, // no salt
                                    kdf_input.data(),
                                    kdf_input.size(),
                                    kdf_info.data(),
                                    kdf_info.size(),
                                    keybuf.data(),
                                    keybuf.size());
            }
#endif
            if (!pgp_cipher_aead_init(&crypt, skey.alg, skey.aalg, keybuf.data(), true)) {
                continue;
            }

            /* set additional data */
            if (!encrypted_sesk_set_ad(crypt, skey)) {
                RNP_LOG("failed to set ad");
                continue;
            }

            /* calculate nonce */
            uint8_t nonce[PGP_AEAD_MAX_NONCE_LEN];
            size_t  noncelen = pgp_cipher_aead_nonce(skey.aalg, skey.iv, nonce, 0);

            /* start cipher, decrypt key and verify tag */
            keyavail =
              pgp_cipher_aead_start(&crypt, nonce, noncelen) &&
              pgp_cipher_aead_finish(&crypt, keybuf.data(), skey.enckey, skey.enckeylen);
            pgp_cipher_aead_destroy(&crypt);

            /* we have decrypted key so let's start decryption */
            if (!keyavail) {
                continue;
            }
#endif
        } else {
            continue;
        }

        /* Policy rejection of the recovered session cipher must not be
         * reported as a wrong password or retried. */
        pgp_symm_alg_t session_alg = param->use_cfb() ? alg : param->aead_hdr.ealg;
        if (!cipher_decryption_allowed(param, session_alg)) {
            RNP_LOG("Symmetric cipher is disallowed for decryption by the security profile");
            return -2;
        }
        /* Decrypt header for CFB */
        if (param->use_cfb() &&
            !encrypted_decrypt_cfb_header(param, alg, keybuf.data(), true)) {
            continue;
        }
        if (!param->use_cfb() &&
            !encrypted_start_aead(param, param->aead_hdr.ealg, keybuf.data())) {
            continue;
        }

        param->salg = param->use_cfb() ? alg : param->aead_hdr.ealg;
        record_session_key(param, param->salg, keybuf.data(), pgp_key_size(param->salg));
        /* inform handler that we used this symenc */
        if (param->handler->on_decryption_start) {
            param->handler->on_decryption_start(NULL, &skey, NULL, param->handler->param);
        }
        return 1;
    }

    if (!param->use_cfb() && pgp_block_size(param->aead_hdr.ealg)) {
        /* we know aead symm alg even if we wasn't able to start decryption */
        param->salg = param->aead_hdr.ealg;
    }

    if (!keyavail) {
        RNP_LOG("no supported sk available");
        return -1;
    }
    return 0;
}

/** @brief Initialize common to stream packets params, including packet body data source */
static rnp_result_t
init_packet_params(pgp_source_packet_param_t &param)
{
    param.origsrc = NULL;

    /* save packet header */
    rnp_result_t ret = stream_peek_packet_hdr(param.readsrc, &param.hdr);
    if (ret) {
        return ret;
    }
    param.readsrc->skip(param.hdr.hdr_len);
    if (!param.hdr.partial && param.hdr.indeterminate) {
        return RNP_SUCCESS;
    }

    /* Bound the packet data source by its declared length, so readers never consume
     * packets following the current one (e.g. an outer signature after an encrypted
     * or compressed packet). */
    std::unique_ptr<pgp_source_t, PartialSourceDeleter> partsrc(new (std::nothrow)
                                                                  pgp_source_t{});
    if (!partsrc) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    rnp_result_t errcode =
      param.hdr.partial ?
        init_partial_pkt_src(partsrc.get(), param.readsrc, param.hdr) :
        init_bounded_pkt_src(partsrc.get(), param.readsrc, param.hdr.tag, param.hdr.pkt_len);
    if (errcode) {
        return errcode;
    }
    param.origsrc = param.readsrc;
    param.readsrc = partsrc.get();
    param.partial = std::move(partsrc);
    return RNP_SUCCESS;
}

rnp_result_t
init_literal_src(pgp_source_t *src, pgp_source_t *readsrc)
{
    rnp_result_t                ret = RNP_ERROR_GENERIC;
    pgp_source_literal_param_t *param;
    uint8_t                     format = 0;
    uint8_t                     nlen = 0;
    uint8_t                     timestamp[4];

    if (!init_src_common(src, 0)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    param = new (std::nothrow) pgp_source_literal_param_t();
    if (!param) {
        src->close();
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    src->param = param;

    param->pkt.readsrc = readsrc;
    src->raw_read = literal_src_read;
    src->raw_close = literal_src_close;
    src->type = PGP_STREAM_LITERAL;

    /* Reading packet length/checking whether it is partial */
    if ((ret = init_packet_params(param->pkt))) {
        goto finish;
    }

    /* data format */
    if (!param->pkt.readsrc->read_eq(&format, 1)) {
        RNP_LOG("failed to read data format");
        ret = RNP_ERROR_READ;
        goto finish;
    }

    switch (format) {
    case 'b':
    case 't':
    case 'u':
    case 'l':
    case '1':
    case 'm':
        break;
    default:
        RNP_LOG("Warning: unknown data format %" PRIu8 ", ignoring.", format);
        break;
    }
    param->hdr.format = format;
    /* file name */
    if (!param->pkt.readsrc->read_eq(&nlen, 1)) {
        RNP_LOG("failed to read file name length");
        ret = RNP_ERROR_READ;
        goto finish;
    }
    if (nlen && !param->pkt.readsrc->read_eq(param->hdr.fname, nlen)) {
        RNP_LOG("failed to read file name");
        ret = RNP_ERROR_READ;
        goto finish;
    }
    param->hdr.fname[nlen] = 0;
    param->hdr.fname_len = nlen;
    /* timestamp */
    if (!param->pkt.readsrc->read_eq(timestamp, 4)) {
        RNP_LOG("failed to read file timestamp");
        ret = RNP_ERROR_READ;
        goto finish;
    }
    param->hdr.timestamp = read_uint32(timestamp);

    if (!param->pkt.hdr.indeterminate && !param->pkt.hdr.partial) {
        /* format filename-length filename timestamp */
        const uint16_t nbytes = 1 + 1 + nlen + 4;
        if (param->pkt.hdr.pkt_len < nbytes) {
            ret = RNP_ERROR_BAD_FORMAT;
            goto finish;
        }
        src->size = param->pkt.hdr.pkt_len - nbytes;
        src->knownsize = 1;
    }
    ret = RNP_SUCCESS;
finish:
    if (ret) {
        src->close();
    }
    return ret;
}

const pgp_literal_hdr_t &
get_literal_src_hdr(pgp_source_t &src)
{
    return (static_cast<pgp_source_literal_param_t *>(src.param))->hdr;
}

rnp_result_t
init_compressed_src(pgp_source_t *src,
                    pgp_source_t *readsrc,
                    uint64_t *    decomp_left,
                    rnp_ctx_t *   rctx)
{
    rnp_result_t                   errcode = RNP_ERROR_GENERIC;
    pgp_source_compressed_param_t *param;
    uint8_t                        alg;
    int                            zret;

    if (!init_src_common(src, 0)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    param = new (std::nothrow) pgp_source_compressed_param_t();
    if (!param) {
        src->close();
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    src->param = param;

    param->pkt.readsrc = readsrc;
    param->decomp_left = decomp_left;
    param->rctx = rctx;
    src->raw_read = compressed_src_read;
    src->raw_close = compressed_src_close;
    src->type = PGP_STREAM_COMPRESSED;

    /* Reading packet length/checking whether it is partial */
    errcode = init_packet_params(param->pkt);
    if (errcode != RNP_SUCCESS) {
        goto finish;
    }

    /* Reading compression algorithm */
    if (!param->pkt.readsrc->read_eq(&alg, 1)) {
        RNP_LOG("failed to read compression algorithm");
        errcode = RNP_ERROR_READ;
        goto finish;
    }

    /* Initializing decompression */
    switch (alg) {
    case PGP_C_NONE:
        break;
    case PGP_C_ZIP:
    case PGP_C_ZLIB:
        (void) memset(&param->z, 0x0, sizeof(param->z));
        zret =
          alg == PGP_C_ZIP ? (int) inflateInit2(&param->z, -15) : (int) inflateInit(&param->z);
        if (zret != Z_OK) {
            RNP_LOG("failed to init zlib, error %d", zret);
            errcode = RNP_ERROR_READ;
            goto finish;
        }
        break;
#ifdef HAVE_BZLIB_H
    case PGP_C_BZIP2:
        (void) memset(&param->bz, 0x0, sizeof(param->bz));
        zret = BZ2_bzDecompressInit(&param->bz, 0, 0);
        if (zret != BZ_OK) {
            RNP_LOG("failed to init bz, error %d", zret);
            errcode = RNP_ERROR_READ;
            goto finish;
        }
        break;
#endif
    default:
        RNP_LOG("unknown compression algorithm: %d", (int) alg);
        errcode = RNP_ERROR_BAD_FORMAT;
        goto finish;
    }
    param->alg = (pgp_compression_type_t) alg;
    param->inlen = 0;
    param->inpos = 0;

    errcode = RNP_SUCCESS;
finish:
    if (errcode != RNP_SUCCESS) {
        src->close();
    }
    return errcode;
}

bool
get_compressed_src_alg(pgp_source_t *src, uint8_t *alg)
{
    pgp_source_compressed_param_t *param;

    if (src->type != PGP_STREAM_COMPRESSED) {
        RNP_LOG("wrong stream");
        return false;
    }

    param = (pgp_source_compressed_param_t *) src->param;
    *alg = param->alg;
    return true;
}

static bool
parse_aead_chunk_size(uint8_t chunk_size_octet, size_t &chunk_size)
{
    /* the chunk size must fit size_t: up to 2^62 bytes, or 2^31 with a 32-bit size_t */
    if ((chunk_size_octet > 56) || (chunk_size_octet + 6 >= sizeof(size_t) * 8)) {
        RNP_LOG("too large chunk size: %d", chunk_size_octet);
        return false;
    }
    if (chunk_size_octet > 16) {
        RNP_LOG("Warning: AEAD chunk bits > 16.");
    }
    chunk_size = (size_t) 1 << (chunk_size_octet + 6);
    return true;
}

#if defined(ENABLE_CRYPTO_REFRESH)
bool
get_seipdv2_src_hdr(pgp_source_t *src, pgp_seipdv2_hdr_t *hdr)
{
    uint8_t hdrbt[3 + PGP_SEIPDV2_SALT_LEN] = {0};

    if (!src->read_eq(hdrbt, sizeof(hdrbt))) {
        return false;
    }

    hdr->version = PGP_SE_IP_DATA_V2;
    hdr->cipher_alg = (pgp_symm_alg_t) hdrbt[0];
    hdr->aead_alg = (pgp_aead_alg_t) hdrbt[1];
    hdr->chunk_size_octet = hdrbt[2];
    std::memcpy(hdr->salt, &hdrbt[3], PGP_SEIPDV2_SALT_LEN);
    return true;
}
#endif

bool
get_aead_src_hdr(pgp_source_t *src, pgp_aead_hdr_t *hdr)
{
    uint8_t hdrbt[4] = {0};

    if (!src->read_eq(hdrbt, 4)) {
        return false;
    }

    hdr->version = hdrbt[0];
    hdr->ealg = (pgp_symm_alg_t) hdrbt[1];
    hdr->aalg = (pgp_aead_alg_t) hdrbt[2];
    hdr->csize = hdrbt[3];

    if (!(hdr->ivlen = pgp_cipher_aead_nonce_len(hdr->aalg))) {
        RNP_LOG("wrong aead nonce length: alg %d", (int) hdr->aalg);
        return false;
    }

    return src->read_eq(hdr->iv, hdr->ivlen);
}

#define MAX_RECIPIENTS 16384

static rnp_result_t
encrypted_read_packet_data(pgp_source_encrypted_param_t *param)
{
    int ptype;
    /* Reading pk/sk encrypted session key(s) */
    try {
        size_t errors = 0;
        bool   stop = false;
        /* init_packet_sequence() already accounted for the first packet of the encrypted
         * message; count every further session key, padding/unknown or data packet read
         * here against the resource profile as well. */
        bool first = true;
        while (!stop) {
            if (param->pubencs.size() + param->symencs.size() + errors > MAX_RECIPIENTS) {
                RNP_LOG("Too many recipients of the encrypted message. Aborting.");
                return RNP_ERROR_BAD_STATE;
            }
            uint8_t ptag;
            if (!param->pkt.readsrc->peek_eq(&ptag, 1)) {
                RNP_LOG("failed to read packet header");
                return RNP_ERROR_READ;
            }
            ptype = get_packet_type(ptag);
            if (!first &&
                !resource_packet_seen(param->handler ? param->handler->ctx : nullptr)) {
                return RNP_ERROR_RESOURCE_LIMIT;
            }
            first = false;
            const auto &spec = pgp::packet_spec(static_cast<pgp_pkt_type_t>(ptype));
            if (spec.has_flag(pgp::PACKET_SK_SESSION_KEY)) {
                pgp_sk_sesskey_t skey;
                rnp_result_t     ret = skey.parse(*param->pkt.readsrc);
                if (ret == RNP_ERROR_READ) {
                    RNP_LOG("SKESK: Premature end of data.");
                    return ret;
                }
                if (ret) {
                    RNP_LOG("Failed to parse SKESK, skipping.");
                    errors++;
                    continue;
                }
                param->symencs.push_back(std::move(skey));
            } else if (spec.has_flag(pgp::PACKET_PK_SESSION_KEY)) {
                pgp_pk_sesskey_t pkey;
                rnp_result_t     ret = pkey.parse(*param->pkt.readsrc);
                if (ret == RNP_ERROR_READ) {
                    RNP_LOG("PKESK: Premature end of data.");
                    return ret;
                }
                if (ret) {
                    RNP_LOG("Failed to parse PKESK, skipping.");
                    errors++;
                    continue;
                }
                param->pubencs.push_back(std::move(pkey));
            } else if (spec.has_flag(pgp::PACKET_ENCRYPTED)) {
                stop = true;
            } else {
                /* RFC 9580, 4.3: unknown non-critical packets (type IDs 40-63) and
                 * padding packets (5.14) are ignored */
                if (((ptype >= 40) && (ptype <= 63)) || (ptype == PGP_PKT_PADDING)) {
                    RNP_LOG("Skipping non-critical packet %d", ptype);
                    if (stream_skip_packet(param->pkt.readsrc)) {
                        RNP_LOG("failed to skip packet");
                        return RNP_ERROR_READ;
                    }
                    continue;
                }
                RNP_LOG("unknown packet type: %d", ptype);
                return RNP_ERROR_BAD_FORMAT;
            }
        }
    } catch (const rnp::rnp_exception &e) {
        /* LCOV_EXCL_START */
        RNP_LOG("%s: %d", e.what(), e.code());
        return e.code();
        /* LCOV_EXCL_END */
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        RNP_LOG("%s", e.what());
        return RNP_ERROR_GENERIC;
        /* LCOV_EXCL_END */
    }

    /* Reading packet length/checking whether it is partial */
    rnp_result_t errcode = init_packet_params(param->pkt);
    if (errcode) {
        return errcode;
    }

    /* Reading header of encrypted packet */
    if (ptype == PGP_PKT_AEAD_ENCRYPTED) {
        param->auth_type = rnp::AuthType::AEADv1;
        uint8_t hdr[4];
        if (!param->pkt.readsrc->peek_eq(hdr, 4)) {
            return RNP_ERROR_READ;
        }

        if (!get_aead_src_hdr(param->pkt.readsrc, &param->aead_hdr)) {
            RNP_LOG("failed to read AEAD header");
            return RNP_ERROR_READ;
        }

        /* check AEAD encrypted data packet header */
        if (!is_valid_seipd_version(param->aead_hdr.version)) {
            RNP_LOG("unknown aead ver: %d", param->aead_hdr.version);
            return RNP_ERROR_BAD_FORMAT;
        }
        if ((param->aead_hdr.aalg != PGP_AEAD_EAX) && (param->aead_hdr.aalg != PGP_AEAD_OCB)
#if defined(ENABLE_AEAD_GCM)
            && (param->aead_hdr.aalg != PGP_AEAD_GCM)
#endif
        ) {
            RNP_LOG("unknown aead alg: %d", (int) param->aead_hdr.aalg);
            return RNP_ERROR_BAD_FORMAT;
        }

        /* parse chunk size */
        if (!parse_aead_chunk_size(param->aead_hdr.csize, param->chunklen)) {
            return RNP_ERROR_BAD_FORMAT;
        }

        /* build additional data */
        param->aead_adlen = 13;
        param->aead_ad[0] = param->pkt.hdr.hdr[0];
        memcpy(param->aead_ad + 1, hdr, 4);
        memset(param->aead_ad + 5, 0, 8);
    } else if (ptype == PGP_PKT_SE_IP_DATA) {
        uint8_t SEIPD_version;
        if (!param->pkt.readsrc->read_eq(&SEIPD_version, 1)) {
            return RNP_ERROR_READ;
        }

        if (SEIPD_version == PGP_SE_IP_DATA_V1) {
            param->auth_type = rnp::AuthType::MDC;
            param->auth_validated = false;
        }
#ifdef ENABLE_CRYPTO_REFRESH
        else if (SEIPD_version == PGP_SE_IP_DATA_V2) {
            for (auto symenc : param->symencs) {
                // consistency check if SEIPDv2 is only coupled with SKESKv6
                if (symenc.version != PGP_SKSK_V6) {
                    RNP_LOG("SEIPDv2 not usable with SKESK version");
                    return RNP_ERROR_BAD_FORMAT;
                }
            }

            param->auth_type = rnp::AuthType::AEADv2;
            param->seipdv2_hdr.version = PGP_SE_IP_DATA_V2;
            uint8_t hdr[4];
            if (!param->pkt.readsrc->peek_eq(hdr, 4)) {
                return RNP_ERROR_READ;
            }

            if (!get_seipdv2_src_hdr(param->pkt.readsrc, &param->seipdv2_hdr)) {
                RNP_LOG("failed to read SEIPDv2 header");
                return RNP_ERROR_READ;
            }

            /* check SEIPDv2 packet header */
            if ((param->seipdv2_hdr.aead_alg != PGP_AEAD_EAX) &&
                (param->seipdv2_hdr.aead_alg != PGP_AEAD_OCB)
#if defined(ENABLE_AEAD_GCM)
                && (param->seipdv2_hdr.aead_alg != PGP_AEAD_GCM)
#endif
            ) {
                RNP_LOG("unknown AEAD alg: %d", (int) param->seipdv2_hdr.aead_alg);
                return RNP_ERROR_BAD_FORMAT;
            }

            /* RFC 9580: a v2 SEIPD chunk size octet must be 0..16; larger values
             * are only possible in v1 AEAD packets. */
            if (param->seipdv2_hdr.chunk_size_octet > 16) {
                RNP_LOG("invalid v2 SEIPD chunk size octet: %d",
                        (int) param->seipdv2_hdr.chunk_size_octet);
                return RNP_ERROR_BAD_FORMAT;
            }

            /* parse chunk size */
            if (!parse_aead_chunk_size(param->seipdv2_hdr.chunk_size_octet, param->chunklen)) {
                return RNP_ERROR_BAD_FORMAT;
            }

            /* build additional data */
            param->aead_adlen = 5;
            param->aead_ad[0] = param->pkt.hdr.hdr[0];
            memcpy(param->aead_ad + 1, hdr, 4);

            param->aead_hdr.aalg = param->seipdv2_hdr.aead_alg;
            param->aead_hdr.csize = param->seipdv2_hdr.chunk_size_octet; // needed?
            param->aead_hdr.ealg = param->seipdv2_hdr.cipher_alg;
        }
#endif
        else {
            RNP_LOG("unknown SEIPD version: %d", (int) SEIPD_version);
            return RNP_ERROR_BAD_FORMAT;
        }
    }
    param->auth_validated = false;

    return RNP_SUCCESS;
}

/* Number of secret keys which may be tried against the hidden recipient of a single
 * PKESK. The FFI decryption key provider additionally bounds the number of keys tried for
 * all the hidden recipients of the operation, as every try costs an S2K derivation. */
#define MAX_HIDDEN_TRIES 64
/* Below this many candidate keys the thread start-up costs more than the concurrent
 * trial saves; mirrors the threshold of the encryption path. */
#define MIN_HIDDEN_PARALLEL_KEYS 4
/* Number of password attempts before giving up on a wrong password during
 * symmetric (password-only) decryption. A password provider that returns
 * false (user cancellation) exits the retry loop immediately. */
#define RNP_PASSWORD_MAX_ATTEMPTS 3

struct hidden_key_entry_t {
    rnp::Key *   key{};
    bool         skip{false};
    bool         special{false}; /* external, smartcard, PKCS#11 or TPM key */
    bool         local{false};   /* local secret key, can be tried concurrently */
    bool         unlocked{false};
    bool         unlock_failed{false};
    bool         tried{false};
    rnp_result_t keyerr{RNP_SUCCESS};
    std::unique_ptr<rnp::KeyLocker> locker;
};

/* Process the collected candidate keys of one hidden PKESK in provider order. When
 * pre_unlocked is set the local keys were unlocked before the concurrent trial and
 * must not be unlocked (and prompted for) a second time. */
static bool
encrypted_try_hidden_entries(pgp_parse_handler_t *            handler,
                             pgp_source_encrypted_param_t *   param,
                             pgp_pk_sesskey_t &               pubenc,
                             std::vector<hidden_key_entry_t> &entries,
                             bool                             pre_unlocked,
                             bool &                           pub_decrypt_tried,
                             bool &                           token_seen,
                             rnp_result_t &                   errcode)
{
    for (auto &e : entries) {
        auto *seckey = e.key;
        if (pre_unlocked) {
            if (e.skip) {
                continue;
            }
            if (e.unlock_failed) {
                errcode = RNP_ERROR_BAD_PASSWORD;
                continue;
            }
            if (!e.unlocked) {
                continue;
            }
        } else {
            if (!seckey->can_encrypt()) {
                continue;
            }
            if (seckey->alg() != pubenc.alg) {
                continue;
            }
            if (!seckey->has_secret() && !seckey->external() && !seckey->is_on_token() &&
                !seckey->has_pkcs11() && !seckey->has_tpm()) {
                continue;
            }
            if (seckey->is_on_token() && !seckey->external() &&
                !rnp::smartcard::key_available(*seckey, PGP_OP_DECRYPT)) {
                token_seen = true;
                continue;
            }
            /* Decrypt key, unless the private-key operation is delegated externally or
             * performed by a smartcard, PKCS#11 or TPM token */
            if (!seckey->external() && !seckey->is_on_token() && !seckey->has_pkcs11() &&
                !seckey->has_tpm()) {
                e.locker.reset(new rnp::KeyLocker(*seckey));
                if (handler->ctx) {
                    if (const rnp_result_t policy = seckey->check_protection_policy(
                          handler->ctx->sec_ctx, rnp::SecurityAction::Decrypt)) {
                        RNP_LOG("Key protection parameters are disallowed by the security "
                                "profile");
                        errcode = policy;
                        continue;
                    }
                }
                if (!seckey->unlock(*handler->password_provider,
                                    PGP_OP_DECRYPT,
                                    handler->ctx ? &handler->ctx->sec_ctx : nullptr)) {
                    errcode = RNP_ERROR_BAD_PASSWORD;
                    continue;
                }
                e.unlocked = true;
            }
        }
        /* Try to initialize the decryption */
        rnp::LogStop logstop(true);
        rnp_result_t keyerr = RNP_SUCCESS;
        pub_decrypt_tried = true;
        if (encrypted_try_key(param,
                              pubenc,
                              *seckey,
                              handler->ctx->sec_ctx,
                              handler->ctx->external_decryptor,
                              *handler->password_provider,
                              &keyerr)) {
            if (handler->on_decryption_start) {
                handler->on_decryption_start(&pubenc, NULL, seckey, handler->param);
            }
            return true;
        }
        if (keyerr != RNP_SUCCESS) {
            errcode = keyerr;
        }
    }
    return false;
}

/* Try the available secret keys against a hidden-recipient PKESK. Candidate keys are
 * requested from the provider and unlocked on the calling thread, because the password
 * provider must never be invoked from a worker thread; the unlocked local keys are then
 * trial-decrypted concurrently, committing the results in provider order so the outcome
 * matches a serial sweep. Keys that are external, on a smartcard, on a PKCS#11 token or
 * TPM-backed keep the serial path. Guarantees of the caller's hidden-recipient gates (the key
 * provider's allow_hidden flag and try budgets) are preserved because the keys are
 * still requested through the provider. */
static bool
encrypted_try_hidden_concurrent(pgp_parse_handler_t *         handler,
                                pgp_source_encrypted_param_t *param,
                                pgp_pk_sesskey_t &            pubenc,
                                const rnp::KeySearch &        search,
                                size_t &                      pubidx,
                                size_t &                      hidden_tries,
                                bool &                        hidden_cutoff,
                                bool &                        pub_decrypt_tried,
                                bool &                        token_seen,
                                rnp_result_t &                errcode)
{
    std::vector<hidden_key_entry_t> entries;
    entries.reserve(MAX_HIDDEN_TRIES + 1);

    bool limit_hit = false;
    for (;;) {
        auto seckey = handler->key_provider->request_key(search, PGP_OP_DECRYPT, true);
        if (!seckey) {
            /* The provider exhausted its keys (or its total try budget) for this PKESK. */
            break;
        }
        entries.emplace_back();
        entries.back().key = seckey;
        hidden_tries++;
        if (hidden_tries >= MAX_HIDDEN_TRIES) {
            limit_hit = true;
            break;
        }
    }

    size_t local_count = 0;
    bool   has_special = false;
    for (auto &e : entries) {
        auto *key = e.key;
        if (!key->can_encrypt()) {
            e.skip = true;
            continue;
        }
        if (key->alg() != pubenc.alg) {
            e.skip = true;
            continue;
        }
        bool external = key->external();
        bool token = key->is_on_token();
        bool pkcs11 = key->has_pkcs11();
        bool tpm = key->has_tpm();
        if (!key->has_secret() && !external && !token && !pkcs11 && !tpm) {
            e.skip = true;
            continue;
        }
        if (external || token || pkcs11 || tpm) {
            e.special = true;
            has_special = true;
            continue;
        }
        e.local = true;
        local_count++;
    }

    size_t max_threads =
      handler->ctx ? rnp::normalize_max_threads(handler->ctx->max_threads) : 1;
    auto finish_without_match = [&]() -> bool {
        if (limit_hit) {
            pubidx++;
            hidden_cutoff = true;
        } else {
            pubidx++;
            hidden_tries = 0;
        }
        return false;
    };
    if ((max_threads < 2) || (local_count < MIN_HIDDEN_PARALLEL_KEYS) || has_special) {
        if (encrypted_try_hidden_entries(handler,
                                         param,
                                         pubenc,
                                         entries,
                                         false,
                                         pub_decrypt_tried,
                                         token_seen,
                                         errcode)) {
            return true;
        }
        return finish_without_match();
    }

    /* Unlock every local candidate on the calling thread, in provider order, so the
     * password provider and any user prompts stay on this thread. */
    for (auto &e : entries) {
        if (!e.local) {
            continue;
        }
        e.locker.reset(new rnp::KeyLocker(*e.key));
        if (!e.key->unlock(*handler->password_provider,
                           PGP_OP_DECRYPT,
                           handler->ctx ? &handler->ctx->sec_ctx : nullptr)) {
            e.unlock_failed = true;
            e.locker.reset();
            continue;
        }
        e.unlocked = true;
    }

    struct hidden_trial_t {
        size_t           entry{};
        pgp_pk_sesskey_t sesskey;
        rnp::Key *       key{};
    };
    std::vector<hidden_trial_t> trials;
    trials.reserve(local_count);
    for (size_t i = 0; i < entries.size(); i++) {
        if (!entries[i].unlocked) {
            continue;
        }
        hidden_trial_t trial;
        trial.entry = i;
        trial.sesskey = pubenc;
        trial.key = entries[i].key;
        trials.push_back(std::move(trial));
    }

    const size_t                       m = trials.size();
    std::vector<encrypted_key_trial_t> results(m);
    std::mutex                         mtx;
    std::condition_variable            cv;
    size_t                             next_idx = 0;
    bool                               stop = false;
    auto                               env = encrypted_key_env_from_param(*param,
                                            handler->ctx->sec_ctx,
                                            handler->ctx->external_decryptor,
                                            *handler->password_provider,
                                            &handler->ctx->security_findings,
                                            &handler->ctx->security_findings_mtx);

    auto compute = [&](size_t idx) {
        encrypted_key_trial_t res;
        try {
            rnp::LogStop logstop(true);
            encrypted_decrypt_session_key(env, trials[idx].sesskey, *trials[idx].key, res);
        } catch (...) {
            res = encrypted_key_trial_t();
            res.exception = std::current_exception();
        }
        res.done = true;
        {
            std::lock_guard<std::mutex> lock(mtx);
            results[idx] = std::move(res);
        }
        cv.notify_all();
    };
    auto worker = [&]() {
        for (;;) {
            size_t idx;
            {
                std::lock_guard<std::mutex> lock(mtx);
                if (stop || (next_idx >= m)) {
                    return;
                }
                idx = next_idx++;
            }
            compute(idx);
        }
    };

    std::vector<std::thread> threads;
    if (m > 1) {
        size_t workers = std::min(m - 1, max_threads - 1);
        threads.reserve(workers);
        for (size_t t = 0; t < workers; t++) {
            try {
                threads.emplace_back(worker);
            } catch (const std::system_error &) {
                /* Threads are unavailable (for example in a build without thread
                 * support): fall back to the serial path below. */
                break;
            } catch (const std::exception &e) {
                RNP_LOG("failed to start decryption worker: %s", e.what());
                break;
            }
        }
    }
    if (threads.empty()) {
        /* No worker could be started (or there was only one candidate): finish the
         * candidates serially in provider order on the calling thread. */
        if (encrypted_try_hidden_entries(
              handler, param, pubenc, entries, true, pub_decrypt_tried, token_seen, errcode)) {
            return true;
        }
        return finish_without_match();
    }

    bool      matched = false;
    rnp::Key *winner = nullptr;
    size_t    commit_idx = 0;
    while (!matched && (commit_idx < m)) {
        /* Commit completed trials in candidate order; starting the cipher and
         * recording the session key only happen here on the calling thread. */
        while (commit_idx < m) {
            encrypted_key_trial_t res;
            {
                std::lock_guard<std::mutex> lock(mtx);
                if (!results[commit_idx].done) {
                    break;
                }
                res = std::move(results[commit_idx]);
            }
            if (res.exception) {
                {
                    std::lock_guard<std::mutex> lock(mtx);
                    stop = true;
                }
                cv.notify_all();
                for (auto &thread : threads) {
                    thread.join();
                }
                std::rethrow_exception(res.exception);
            }
            entries[trials[commit_idx].entry].tried = true;
            entries[trials[commit_idx].entry].keyerr = res.keyerr;
            pub_decrypt_tried = true;
            if (res.decrypted) {
                bool committed = false;
                {
                    rnp::LogStop logstop(true);
                    committed =
                      encrypted_commit_session_key(param, trials[commit_idx].sesskey, res);
                }
                if (committed) {
                    matched = true;
                    winner = trials[commit_idx].key;
                    break;
                }
            }
            commit_idx++;
        }
        if (matched || (commit_idx >= m)) {
            break;
        }
        /* Help with the trials on this thread when the workers are busy, otherwise
         * wait for the next candidate in order to complete. */
        size_t idx = m;
        {
            std::unique_lock<std::mutex> lock(mtx);
            if (!stop && (next_idx < m)) {
                idx = next_idx++;
            } else {
                cv.wait(lock, [&] { return stop || results[commit_idx].done; });
                continue;
            }
        }
        if (idx < m) {
            compute(idx);
        }
    }
    {
        std::lock_guard<std::mutex> lock(mtx);
        stop = true;
    }
    cv.notify_all();
    for (auto &thread : threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    if (matched) {
        if (handler->on_decryption_start) {
            handler->on_decryption_start(&pubenc, NULL, winner, handler->param);
        }
        return true;
    }

    /* Replay the outcomes in candidate order so the reported error matches the serial
     * loop when key unlocking and session-key decryption both failed. */
    for (auto &e : entries) {
        if (e.unlock_failed) {
            errcode = RNP_ERROR_BAD_PASSWORD;
            continue;
        }
        if (e.unlocked && e.tried && (e.keyerr != RNP_SUCCESS)) {
            errcode = e.keyerr;
        }
    }
    return finish_without_match();
}

rnp_result_t
init_encrypted_src(pgp_parse_handler_t *handler, pgp_source_t *src, pgp_source_t *readsrc)
{
    bool pub_decrypt_tried = false;
    /* True if a matching recipient key was found but its secret material is stored on a
     * hardware token (GnuPG smartcard stub), so no local key could decrypt. */
    bool token_seen = false;
    if (!init_src_common(src, 0)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    pgp_source_encrypted_param_t *param = new (std::nothrow) pgp_source_encrypted_param_t();
    if (!param) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    src->param = param;
    param->pkt.readsrc = readsrc;
    param->handler = handler;
    if (handler->ctx) {
        param->auth_output_only = handler->ctx->authenticated_output;
        param->auth_output_limit = handler->ctx->max_auth_output;
    }

    src->raw_close = encrypted_src_close;
    src->raw_finish = encrypted_src_finish;
    src->type = PGP_STREAM_ENCRYPTED;

    /* Read the packet-related information */
    rnp_result_t errcode = encrypted_read_packet_data(param);
    if (errcode) {
        goto finish;
    }

    src->raw_read = (!param->use_cfb()
#ifdef ENABLE_CRYPTO_REFRESH
                     || param->is_v2_seipd()
#endif
                       ) ?
                      encrypted_src_read_aead :
                      encrypted_src_read_cfb;

    /* Obtaining the symmetric key */
    if (!handler->password_provider) {
        /* LCOV_EXCL_START */
        RNP_LOG("no password provider");
        errcode = RNP_ERROR_BAD_PARAMETERS;
        goto finish;
        /* LCOV_EXCL_END */
    }

    /* informing handler about the available pubencs/symencs */
    if (handler->on_recipients) {
        handler->on_recipients(param->pubencs, param->symencs, handler->param);
    }

    /* RFC 9580, 5.7: Symmetrically Encrypted Data packet is obsolete and malleable, so it
     * should be rejected by the default policy (an override, for example the
     * allow_unprotected flag compiled into an override rule, allows it). Do this before
     * any session key decryption so no data is output. Report the container first. The
     * cipher is not known yet, and integrity is not validated: on_decryption_done is
     * intentionally not called. Allowed SED still reports once, later, after the real
     * cipher is known. */
    {
        rnp::SecuritySubject integrity_subject;
        integrity_subject.type = rnp::FeatureType::Integrity;
        integrity_subject.action = rnp::SecurityAction::Decrypt;
        switch (param->auth_type) {
        case rnp::AuthType::None:
            integrity_subject.integrity = rnp::IntegrityMode::None;
            break;
        case rnp::AuthType::MDC:
            integrity_subject.integrity = rnp::IntegrityMode::Mdc;
            break;
        case rnp::AuthType::AEADv1:
            integrity_subject.integrity = rnp::IntegrityMode::Aead;
            integrity_subject.seipd_version = 1;
            break;
#if defined(ENABLE_CRYPTO_REFRESH)
        case rnp::AuthType::AEADv2:
            integrity_subject.integrity = rnp::IntegrityMode::Aead;
            integrity_subject.seipd_version = 2;
            break;
#endif
        }
        rnp::SecurityDecision idecision;
        if (handler->ctx) {
            idecision = check_security(
              *handler->ctx, integrity_subject, &handler->ctx->security_extra_rules);
        } else if (param->auth_type == rnp::AuthType::None) {
            /* No context to hold an override: the default policy refuses SED. */
            idecision.verdict = rnp::SecurityVerdict::Deny;
        }
        if (idecision.verdict == rnp::SecurityVerdict::Deny) {
            if (param->auth_type == rnp::AuthType::None) {
                /* RFC 9580, 5.7: keep the specific diagnostic for the obsolete
                 * Symmetrically Encrypted Data packet. */
                RNP_LOG("Refusing to decrypt Symmetrically Encrypted Data packet without "
                        "integrity protection (allow it explicitly to override).");
            } else {
                RNP_LOG("Refusing to decrypt encrypted packet with disallowed integrity "
                        "protection (allow it explicitly to override).");
            }
            if (handler->on_decryption_info) {
                handler->on_decryption_info(
                  false, PGP_AEAD_NONE, PGP_SA_UNKNOWN, handler->param);
            }
            errcode = RNP_ERROR_DECRYPT_FAILED;
            goto finish;
        }
        /* AEAD mode subject (EAX/OCB/GCM). */
        if ((param->auth_type == rnp::AuthType::AEADv1)
#if defined(ENABLE_CRYPTO_REFRESH)
            || (param->auth_type == rnp::AuthType::AEADv2)
#endif
        ) {
            rnp::SecuritySubject aead_subject;
            aead_subject.type = rnp::FeatureType::Aead;
            aead_subject.feature = static_cast<int>(param->aead_hdr.aalg);
            aead_subject.action = rnp::SecurityAction::Decrypt;
            rnp::SecurityDecision adecision;
            if (handler->ctx) {
                adecision = check_security(
                  *handler->ctx, aead_subject, &handler->ctx->security_extra_rules);
            }
            if (adecision.verdict == rnp::SecurityVerdict::Deny) {
                RNP_LOG("AEAD mode is disallowed for decryption by the security profile");
                if (handler->on_decryption_info) {
                    handler->on_decryption_info(
                      false, PGP_AEAD_NONE, PGP_SA_UNKNOWN, handler->param);
                }
                errcode = RNP_ERROR_DECRYPT_FAILED;
                goto finish;
            }
        }
    }

    /* The authenticated-output mode cannot make a guarantee for a packet without
     * integrity protection, so refuse it even when it is otherwise allowed. */
    if ((param->auth_type == rnp::AuthType::None) && param->auth_output_only) {
        RNP_LOG("Authenticated output requires an integrity-protected encrypted packet.");
        errcode = RNP_ERROR_DECRYPT_FAILED;
        goto finish;
    }

    bool have_key;
    have_key = false;
    /* Trying explicitly supplied session keys first */
    if (handler->ctx && !handler->ctx->decrypt_session_keys.empty()) {
        for (auto &sk : handler->ctx->decrypt_session_keys) {
            if (encrypted_try_session_key(param, sk.alg, sk.key)) {
                have_key = true;
                record_session_key(param, sk.alg, sk.key.data(), sk.key.size());
                break;
            }
        }
    }
    /* Trying public-key decryption */
    if (!have_key && !param->pubencs.empty()) {
        if (!handler->key_provider) {
            /* LCOV_EXCL_START */
            RNP_LOG("no key provider");
            errcode = RNP_ERROR_BAD_PARAMETERS;
            goto finish;
            /* LCOV_EXCL_END */
        }

        size_t pubidx = 0;
        size_t hidden_tries = 0;
        bool   hidden_cutoff = false;
        errcode = RNP_ERROR_NO_SUITABLE_KEY;
        while (pubidx < param->pubencs.size()) {
            auto &pubenc = param->pubencs[pubidx];
            if (hidden_cutoff) {
                /* The previous hidden sweep was ended by the per-PKESK try limit
                 * and its last key did not decrypt the message. Let the key
                 * provider know the search is over, so it releases the sweep
                 * state instead of reporting the last tried key as the one used,
                 * or continuing the next sweep in the middle of the key ring. */
                handler->key_provider->finish_current_search();
                hidden_cutoff = false;
            }
            std::unique_ptr<rnp::KeySearch> search;
#if defined(ENABLE_CRYPTO_REFRESH)
            if (pubenc.version == PGP_PKSK_V3) {
#endif
                search = (pubenc.key_id == pgp::KeyID{}) ?
                           rnp::KeySearch::create_hidden() :
                           rnp::KeySearch::create(pubenc.key_id);
#if defined(ENABLE_CRYPTO_REFRESH)
            } else if (!pubenc.fp.size()) {
                /* Anonymous v6 PKESK (RFC 9580 §5.1.8): no fingerprint was
                 * stored. Reuse the hidden-recipient wildcard search so every secret
                 * key is tried, under the same hidden-recipient gate as a v3
                 * all-zero Key ID. */
                search = rnp::KeySearch::create_hidden();
            } else { // PGP_PKSK_V6
                search = rnp::KeySearch::create(pubenc.fp);
            }
#endif

            /* Check whether the recipient is hidden */
            bool hidden;
#if defined(ENABLE_CRYPTO_REFRESH)
            if (pubenc.version == PGP_PKSK_V3) {
#endif
                hidden = (pubenc.key_id == pgp::KeyID{});
#if defined(ENABLE_CRYPTO_REFRESH)
            } else { // PGP_PKSK_V6
                hidden = !pubenc.fp.size();
            }
#endif

            /* Hidden recipients: discover and unlock candidate keys on this thread, then
             * trial-decrypt them concurrently when a thread pool is configured. */
            if (hidden && handler->ctx &&
                (rnp::normalize_max_threads(handler->ctx->max_threads) >= 2)) {
                if (encrypted_try_hidden_concurrent(handler,
                                                    param,
                                                    pubenc,
                                                    *search,
                                                    pubidx,
                                                    hidden_tries,
                                                    hidden_cutoff,
                                                    pub_decrypt_tried,
                                                    token_seen,
                                                    errcode)) {
                    have_key = true;
                    break;
                }
                continue;
            }

            /* Get the key if any */
            auto seckey = handler->key_provider->request_key(*search, PGP_OP_DECRYPT, true);
            if (!seckey && !hidden) {
                /* A key marked as external for decryption may have only its public part
                 * loaded; try the public key in that case. */
                auto pubkey =
                  handler->key_provider->request_key(*search, PGP_OP_DECRYPT, false);
                if (pubkey && (pubkey->external() || pubkey->has_pkcs11())) {
                    seckey = pubkey;
                }
            }
            if (!seckey) {
                pubidx++;
                hidden_tries = 0;
                continue;
            }
            if (!hidden || (++hidden_tries >= MAX_HIDDEN_TRIES)) {
                pubidx++;
                /* The try limit ends this hidden sweep: the provider is not
                 * asked again for this PKESK, so it would keep the sweep state.
                 * It is notified at the next PKESK instead, provided this last
                 * key did not succeed - in which case the loop breaks below. */
                if (hidden) {
                    hidden_cutoff = true;
                }
            }
            if (!seckey->can_encrypt()) {
                continue;
            }
            /* Check whether key is of required algorithm for hidden keyid */
            if (hidden && seckey->alg() != pubenc.alg) {
                continue;
            }
            if (!seckey->has_secret() && !seckey->external() && !seckey->is_on_token() &&
                !seckey->has_pkcs11() && !seckey->has_tpm()) {
                continue;
            }
            if (seckey->is_on_token() && !seckey->external() &&
                !rnp::smartcard::key_available(*seckey, PGP_OP_DECRYPT)) {
                token_seen = true;
                continue;
            }
            /* Decrypt key, unless the private-key operation is delegated externally or
             * performed by a smartcard, PKCS#11 or TPM token */
            std::unique_ptr<rnp::KeyLocker> seclock;
            if (!seckey->external() && !seckey->is_on_token() && !seckey->has_pkcs11() &&
                !seckey->has_tpm()) {
                seclock.reset(new rnp::KeyLocker(*seckey));
                if (handler->ctx) {
                    if (const rnp_result_t policy = seckey->check_protection_policy(
                          handler->ctx->sec_ctx, rnp::SecurityAction::Decrypt)) {
                        RNP_LOG("Key protection parameters are disallowed by the security "
                                "profile");
                        errcode = policy;
                        continue;
                    }
                }
                if (!seckey->unlock(*handler->password_provider,
                                    PGP_OP_DECRYPT,
                                    handler->ctx ? &handler->ctx->sec_ctx : nullptr)) {
                    errcode = RNP_ERROR_BAD_PASSWORD;
                    continue;
                }
            }

            /* Try to initialize the decryption */
            rnp::LogStop logstop(hidden);
            pub_decrypt_tried = true;
            rnp_result_t keyerr = RNP_SUCCESS;
            if (encrypted_try_key(param,
                                  pubenc,
                                  *seckey,
                                  handler->ctx->sec_ctx,
                                  handler->ctx->external_decryptor,
                                  *handler->password_provider,
                                  &keyerr)) {
                have_key = true;
                /* inform handler that we used this pubenc */
                if (handler->on_decryption_start) {
                    handler->on_decryption_start(&pubenc, NULL, seckey, handler->param);
                }
                break;
            }
            if (keyerr != RNP_SUCCESS) {
                errcode = keyerr;
            }
        }
    }

    /* Trying password-based decryption */
    if (!have_key && !param->symencs.empty()) {
        rnp::secure_array<char, MAX_PASSWORD_LENGTH> password;
        pgp_password_ctx_t                           pass_ctx(PGP_OP_DECRYPT_SYM);
        int attempts = handler->password_provider->max_tries;
        if (!attempts) {
            attempts = RNP_PASSWORD_MAX_ATTEMPTS;
        }

        while ((attempts == INFINITE_ATTEMPTS) || (attempts-- > 0)) {
            if (!pgp_request_password(
                  handler->password_provider, &pass_ctx, password.data(), password.size())) {
                errcode = RNP_ERROR_BAD_PASSWORD;
                goto finish;
            }

            int intres = encrypted_try_password(param, password.data());
            if (intres > 0) {
                have_key = true;
                break;
            } else if (intres < 0) {
                errcode = RNP_ERROR_NOT_SUPPORTED;
                break;
            } else {
                errcode = RNP_ERROR_BAD_PASSWORD;
            }
        }
    }

    /* report decryption start to the handler */
    if (handler->on_decryption_info) {
        handler->on_decryption_info(param->auth_type == rnp::AuthType::MDC,
                                    param->aead_hdr.aalg,
                                    param->salg,
                                    handler->param);
    }

    if (!have_key) {
        RNP_LOG("failed to obtain decrypting key or password");
        if (pub_decrypt_tried && (errcode == RNP_ERROR_NO_SUITABLE_KEY)) {
            /* A suitable key was found but its session-key decryption failed: report that
             * instead of the misleading "no suitable key" (issue #2465). */
            errcode = RNP_ERROR_DECRYPT_FAILED;
        } else if (token_seen && (errcode == RNP_ERROR_NO_SUITABLE_KEY)) {
            /* The recipient key exists but its secret material is stored on a hardware
             * token (GnuPG smartcard stub): report that instead of "no suitable key". */
            errcode = RNP_ERROR_KEY_ON_TOKEN;
        }
        if (!errcode) {
            errcode = RNP_ERROR_NO_SUITABLE_KEY;
        }
        goto finish;
    }
    errcode = RNP_SUCCESS;
finish:
    if (errcode != RNP_SUCCESS) {
        src->close();
    }
    return errcode;
}

static rnp_result_t
init_cleartext_signed_src(pgp_source_t *src)
{
    char                       buf[64];
    size_t                     hdrlen = strlen(ST_CLEAR_BEGIN);
    pgp_source_signed_param_t *param = (pgp_source_signed_param_t *) src->param;

    /* checking header line */
    if (!param->readsrc->read_eq(buf, hdrlen)) {
        RNP_LOG("failed to read header");
        return RNP_ERROR_READ;
    }

    if (memcmp(ST_CLEAR_BEGIN, buf, hdrlen) != 0) {
        RNP_LOG("wrong header");
        return RNP_ERROR_BAD_FORMAT;
    }

    /* eol */
    if (!param->readsrc->skip_eol_tolerant()) {
        RNP_LOG("no eol after the cleartext header");
        return RNP_ERROR_BAD_FORMAT;
    }

    /* parsing Hash headers */
    if (!cleartext_parse_headers(param)) {
        return RNP_ERROR_BAD_FORMAT;
    }

    /* now we are good to go */
    param->clr_fline = true;
    return RNP_SUCCESS;
}

#define MAX_SIG_ERRORS 65536

static rnp_result_t
init_signed_src(pgp_parse_handler_t *handler, pgp_source_t *src, pgp_source_t *readsrc)
{
    rnp_result_t               errcode = RNP_ERROR_GENERIC;
    pgp_source_signed_param_t *param;
    uint8_t                    ptag;
    int                        ptype = 0;
    pgp::pkt::Signature *      sig = nullptr;
    bool                       cleartext;
    bool                       malformed = false;
    size_t                     sigerrors = 0;

    if (!init_src_common(src, 0)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    try {
        param = new pgp_source_signed_param_t();
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        RNP_LOG("%s", e.what());
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }
    src->param = param;

    cleartext = readsrc->is_cleartext();
    param->readsrc = readsrc;
    param->handler = handler;
    param->cleartext = cleartext;
    /* The caller knows in advance whether a detached signature is expected. Seed the
     * flag, so a signature file which does not end together with its signature list
     * is still recognized as the detached one (issue #1045). */
    param->detached = handler->ctx && handler->ctx->detached;
    param->text_last_cr = false;
    src->raw_read = cleartext ? cleartext_src_read : signed_src_read;
    src->raw_close = signed_src_close;
    src->raw_finish = signed_src_finish;
    src->type = cleartext ? PGP_STREAM_CLEARTEXT : PGP_STREAM_SIGNED;

    /* we need key provider to validate signatures */
    if (!handler->key_provider) {
        /* LCOV_EXCL_START */
        RNP_LOG("no key provider");
        errcode = RNP_ERROR_BAD_PARAMETERS;
        goto finish;
        /* LCOV_EXCL_END */
    }

    if (cleartext) {
        errcode = init_cleartext_signed_src(src);
        goto finish;
    }

    /* Reading one-pass and signature packets */
    while (true) {
        /* stop early if we are in zip-bomb with erroneous packets */
        if (sigerrors >= MAX_SIG_ERRORS) {
            RNP_LOG("Too many one-pass/signature errors. Stopping.");
            errcode = RNP_ERROR_BAD_FORMAT;
            goto finish;
        }

        size_t readb = readsrc->readb;
        if (!readsrc->peek_eq(&ptag, 1)) {
            /* The end of the source is the normal end of the signature sequence: it
             * is reached here when the eof check below was skipped, e.g. after the
             * skipped packets. */
            if (readsrc->eof()) {
                param->detached = true;
                break;
            }
            RNP_LOG("failed to read packet header");
            /* A detached signature file without a single packet is a malformed-input
             * condition rather than an unreadable data (issue #1045). */
            errcode = param->detached ? RNP_ERROR_BAD_FORMAT : RNP_ERROR_READ;
            goto finish;
        }

        ptype = get_packet_type(ptag);

        if (ptype == PGP_PKT_ONE_PASS_SIG) {
            rnp_ctx_t *rctx = (param->handler) ? param->handler->ctx : nullptr;
            uint64_t   max_sigs = rctx ? rctx->max_signatures : MAX_SIGNATURES;
            if (max_sigs && (param->onepasses.size() >= max_sigs)) {
                RNP_LOG("Too many one-pass signatures.");
                if (rctx) {
                    rctx->resource_error = RNP_ERROR_RESOURCE_LIMIT;
                }
                errcode = RNP_ERROR_RESOURCE_LIMIT;
                goto finish;
            }
            if (resource_time_exceeded(rctx)) {
                errcode = RNP_ERROR_RESOURCE_LIMIT;
                goto finish;
            }
            pgp_one_pass_sig_t onepass;
            try {
                errcode = onepass.parse(*readsrc);
            } catch (const std::exception &e) {
                errcode = RNP_ERROR_GENERIC; // LCOV_EXCL_LINE
            }
            if (errcode) {
                if (errcode == RNP_ERROR_READ) {
                    if (!param->detached) {
                        goto finish;
                    }
                    /* A one-pass signature packet which is cut in the middle means a
                     * damaged detached signature file (issue #1045). */
                    malformed = true;
                    break;
                }
                if (readb == readsrc->readb) {
                    errcode = RNP_ERROR_BAD_FORMAT;
                    goto finish;
                }
                /* e.g. unsupported version: skip it, its signature is read later */
                param->skipped_onepasses++;
                sigerrors++;
                continue;
            }

            try {
                param->onepasses.push_back(onepass);
            } catch (const std::exception &e) {
                /* LCOV_EXCL_START */
                RNP_LOG("%s", e.what());
                errcode = RNP_ERROR_OUT_OF_MEMORY;
                goto finish;
                /* LCOV_EXCL_END */
            }

            /* adding hash context */
            try {
#if defined(ENABLE_CRYPTO_REFRESH)
                if (onepass.version == PGP_OPS_V6) {
                    add_hash_for_sig_v6(param, onepass.type, onepass.halg, onepass.salt);
                } else
#endif
                {
                    add_hash_for_sig(param, onepass.type, onepass.halg);
                }
            } catch (const std::exception &e) {
                RNP_LOG("Failed to create hash %d for onepass %d : %s.",
                        (int) onepass.halg,
                        (int) onepass.type,
                        e.what());
                errcode = RNP_ERROR_BAD_PARAMETERS;
                goto finish;
            }

            /* Despite the name, a non-zero nested flag marks the last one-pass
             * signature (RFC 9580, 5.4). Some producers set it on every one-pass
             * packet of a multi-signature message, and GnuPG reads those as well,
             * so reading continues here (issue #1806). */
        } else if (ptype == PGP_PKT_SIGNATURE) {
            /* no need to check the error here - we already know tag */
            if (signed_read_single_signature(param, readsrc, &sig)) {
                sigerrors++;
            }
            /* adding hash context */
            if (sig) {
                try {
#if defined(ENABLE_CRYPTO_REFRESH)
                    if (sig->version == PGP_V6) {
                        add_hash_for_sig_v6(param, sig->type(), sig->halg, sig->salt);
                    } else
#endif
                    {
                        add_hash_for_sig(param, sig->type(), sig->halg);
                    }
                } catch (const std::exception &e) {
                    RNP_LOG("Failed to create hash %d for sig %d : %s.",
                            (int) sig->halg,
                            (int) sig->type(),
                            e.what());
                    errcode = RNP_ERROR_BAD_PARAMETERS;
                    goto finish;
                }
            }
        } else {
            /* A detached signature file consists of the signature and one-pass signature
             * packets. The marker and the padding packets, as well as the unknown
             * non-critical ones, may appear anywhere (RFC 9580, 10 and 10.4), so they
             * are skipped; anything else is a malformed-input condition (issue #1045).
             * The signatures read so far are reported below, before the error. */
            if (param->detached) {
                if (ptype == PGP_PKT_MARKER) {
                    if (stream_parse_marker(*readsrc)) {
                        RNP_LOG("invalid marker packet");
                        malformed = true;
                        break;
                    }
                    continue;
                }
                if ((ptype == PGP_PKT_PADDING) || (ptype >= 40)) {
                    if (stream_skip_packet(readsrc)) {
                        RNP_LOG("failed to skip packet %d", ptype);
                        malformed = true;
                        break;
                    }
                    continue;
                }
                RNP_LOG("unexpected packet %d in the detached signature file", ptype);
                malformed = true;
                break;
            }
            break;
        }

        /* check if we are not it endless loop */
        if (readb == readsrc->readb) {
            errcode = RNP_ERROR_BAD_FORMAT;
            goto finish;
        }
        /* for detached signature we'll get eof */
        if (readsrc->eof()) {
            param->detached = true;
            break;
        }
    }

    /* A detached signature file which has no signature at all, which is cut in the middle
     * or which does not consist of the signature packets only, is a malformed-input
     * condition: report it as a format error instead of a signature-validation failure
     * (issue #1045). */
    if (param->detached && (malformed || param->sigs.empty())) {
        RNP_LOG("malformed detached signature file");
        /* still report the collected signature info(s) to the caller, so the signature
         * count and the per-signature status stay available */
        if (!param->siginfos.empty() && param->handler->on_signatures) {
            param->handler->on_signatures(param->siginfos, param->handler->param);
        }
        errcode = RNP_ERROR_BAD_FORMAT;
        goto finish;
    }

    /* checking what we have now */
    if (param->onepasses.empty() && param->siginfos.empty() && !param->skipped_onepasses) {
        RNP_LOG("no signatures");
        /* A malformed detached signature file ends up here: not a single
         * signature could be parsed, which is a malformed-input condition
         * rather than a missing-parameter one (issue #1045). */
        errcode = sigerrors ? RNP_ERROR_BAD_FORMAT : RNP_ERROR_BAD_PARAMETERS;
        goto finish;
    }
    if (!param->onepasses.empty() && !param->sigs.empty()) {
        RNP_LOG("warning: one-passes are mixed with signatures");
    }

    if (param->detached || (ptype == PGP_PKT_LITDATA)) {
        param->hash_plaintext = true;
    } else {
        param->hash_content = true;
        /* Hash exactly the bytes consumed by the enclosed message, without read-ahead
         * crossing into the trailing signature packets. */
        src->cache->readahead = false;
    }

    errcode = RNP_SUCCESS;
finish:
    if (errcode != RNP_SUCCESS) {
        src->close();
    }

    return errcode;
}

pgp_processing_ctx_t::~pgp_processing_ctx_t()
{
    for (auto &src : sources) {
        src->close();
    }
}

/** @brief build PGP source sequence down to the literal data packet
 *
 **/
static rnp_result_t
init_packet_sequence(pgp_processing_ctx_t &ctx, pgp_source_t &src)
{
    pgp_source_t *lsrc = &src;
    size_t        srcnum = ctx.sources.size();

    while (1) {
        uint8_t ptag = 0;
        if (!lsrc->peek_eq(&ptag, 1)) {
            if (lsrc->type == PGP_STREAM_ENCRYPTED) {
                /* The authenticated-output mode can fail here, when reading the
                 * decrypted data for the packet tag, before finish() runs. */
                auto *eparam = (pgp_source_encrypted_param_t *) lsrc->param;
                if (eparam && eparam->auth_output_error) {
                    return eparam->auth_output_error;
                }
            }
            RNP_LOG("cannot read packet tag");
            /* The input of a detached verification is the signature file itself, so an
             * input without a single packet is a malformed signature file (issue #1045). */
            if (ctx.handler.ctx && ctx.handler.ctx->detached) {
                return RNP_ERROR_BAD_FORMAT;
            }
            return RNP_ERROR_READ;
        }

        int type = get_packet_type(ptag);
        if (type < 0) {
            RNP_LOG("wrong pkt tag %d", (int) ptag);
            return RNP_ERROR_BAD_FORMAT;
        }

        uint64_t max_nesting =
          ctx.handler.ctx ? ctx.handler.ctx->max_nesting : MAXIMUM_NESTING_LEVEL;
        if (max_nesting && (ctx.sources.size() - srcnum >= max_nesting)) {
            RNP_LOG("Too many nested OpenPGP packets");
            if (ctx.handler.ctx) {
                ctx.handler.ctx->resource_error = RNP_ERROR_RESOURCE_LIMIT;
            }
            return RNP_ERROR_RESOURCE_LIMIT;
        }
        if (!resource_packet_seen(ctx.handler.ctx)) {
            return RNP_ERROR_RESOURCE_LIMIT;
        }

        std::unique_ptr<rnp::Source> node(new (std::nothrow) rnp::Source());
        if (!node) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
        pgp_source_t *psrc = &node->src();
        rnp_result_t  ret = RNP_ERROR_BAD_FORMAT;
        const auto &  spec = pgp::packet_spec(static_cast<pgp_pkt_type_t>(type));
        switch (spec.stream_action) {
        case pgp::PacketStreamAction::Encrypted:
            ret = init_encrypted_src(&ctx.handler, psrc, lsrc);
            break;
        case pgp::PacketStreamAction::Signed:
            ret = init_signed_src(&ctx.handler, psrc, lsrc);
            break;
        case pgp::PacketStreamAction::Compressed:
            ret = init_compressed_src(psrc, lsrc, &ctx.decomp_left, ctx.handler.ctx);
            break;
        case pgp::PacketStreamAction::Literal:
            if ((lsrc != &src) && (lsrc->type != PGP_STREAM_ENCRYPTED) &&
                (lsrc->type != PGP_STREAM_SIGNED) && (lsrc->type != PGP_STREAM_COMPRESSED)) {
                RNP_LOG("unexpected literal pkt");
                ret = RNP_ERROR_BAD_FORMAT;
                break;
            }
            ret = init_literal_src(psrc, lsrc);
            break;
        case pgp::PacketStreamAction::Marker:
            if (ctx.sources.size() != srcnum) {
                RNP_LOG("Warning: marker packet wrapped in pgp stream.");
            }
            ret = stream_parse_marker(*lsrc);
            if (ret) {
                RNP_LOG("Invalid marker packet");
                return ret;
            }
            continue;
        default:
            /* RFC 9580, 4.3: packets with type IDs 40-63 are non-critical and unknown
             * ones must be ignored. This also covers padding packets (5.14). */
            if (((type >= 40) && (type <= 63)) || (type == PGP_PKT_PADDING)) {
                if (stream_skip_packet(lsrc)) {
                    RNP_LOG("failed to skip packet");
                    ret = RNP_ERROR_READ;
                } else {
                    if (type == PGP_PKT_PADDING) {
                        /* RFC 9580, 5.14: the padding packet is the last
                         * packet of an Optionally Padded Message, so the
                         * packet sequence ends here */
                        if (!ctx.sources.empty()) {
                            return RNP_SUCCESS;
                        }
                    }
                    continue;
                }
                break;
            }
            RNP_LOG("unexpected pkt %d", type);
            ret = RNP_ERROR_BAD_FORMAT;
        }

        if (ret) {
            return ret;
        }

        try {
            ctx.sources.push_back(std::move(node));
            lsrc = &ctx.sources.back()->src();
        } catch (const std::exception &e) {
            /* LCOV_EXCL_START */
            RNP_LOG("%s", e.what());
            return RNP_ERROR_OUT_OF_MEMORY;
            /* LCOV_EXCL_END */
        }

        if (lsrc->type == PGP_STREAM_LITERAL) {
            ctx.literal_src = lsrc;
            ctx.msg_type = PGP_MESSAGE_NORMAL;
            return RNP_SUCCESS;
        }
        if (lsrc->type == PGP_STREAM_SIGNED) {
            pgp_source_signed_param_t *param = (pgp_source_signed_param_t *) lsrc->param;
            if (param->detached) {
                ctx.signed_src = lsrc;
                ctx.msg_type = PGP_MESSAGE_DETACHED;
                return RNP_SUCCESS;
            }
            if (param->hash_plaintext) {
                ctx.signed_src = lsrc;
            }
        }
        if (ctx.handler.ctx && ctx.handler.ctx->unwrap) {
            /* In unwrap mode, stop after removing the outermost stream layer,
             * unless the next packet is literal data, which is still unwrapped
             * to its contents rather than emitted as an OpenPGP packet. */
            uint8_t next_tag = 0;
            if (!lsrc->peek_eq(&next_tag, 1) ||
                (get_packet_type(next_tag) != PGP_PKT_LITDATA)) {
                ctx.msg_type = PGP_MESSAGE_NORMAL;
                return RNP_SUCCESS;
            }
        }
    }
}

static rnp_result_t
init_cleartext_sequence(pgp_processing_ctx_t &ctx, pgp_source_t &src)
{
    std::unique_ptr<rnp::Source> node(new (std::nothrow) rnp::Source());
    if (!node) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    rnp_result_t res = init_signed_src(&ctx.handler, &node->src(), &src);
    if (res) {
        return res;
    }
    try {
        ctx.sources.push_back(std::move(node));
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        RNP_LOG("%s", e.what());
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }
    return RNP_SUCCESS;
}

static rnp_result_t
init_armored_sequence(pgp_processing_ctx_t &ctx, pgp_source_t &src)
{
    std::unique_ptr<rnp::Source> node(new (std::nothrow) rnp::Source());
    if (!node) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    rnp_result_t res = init_armored_src(&node->src(), &src);
    if (res) {
        return res;
    }

    try {
        ctx.sources.push_back(std::move(node));
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        RNP_LOG("%s", e.what());
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }
    return init_packet_sequence(ctx, ctx.sources.back()->src());
}

rnp_result_t
process_pgp_source(pgp_parse_handler_t *handler, pgp_source_t &src)
{
    rnp_result_t                         res = RNP_ERROR_BAD_FORMAT;
    rnp_result_t                         fres;
    std::unique_ptr<rnp::PipelineSource> pipe_src;
    std::unique_ptr<rnp::PipelineDest>   pipe_dst;
    pgp_processing_ctx_t                 ctx = {};
    pgp_source_t *                       decsrc = NULL;
    pgp_source_t                         datasrc = {0};
    pgp_dest_t *                         outdest = NULL;
    bool                                 closeout = true;
    uint8_t *                            readbuf = NULL;

    ctx.handler = *handler;
    /* Shared decompressed-data budget across all compression layers of the message */
    ctx.decomp_left = (handler->ctx && handler->ctx->max_decompressed) ?
                        handler->ctx->max_decompressed :
                        UINT64_MAX;
    if (handler->ctx && handler->ctx->max_time_ms) {
        handler->ctx->res_deadline = std::chrono::steady_clock::now() +
                                     std::chrono::milliseconds(handler->ctx->max_time_ms);
        handler->ctx->res_has_deadline = true;
    }
    if (handler->ctx && handler->ctx->max_input && src.knownsize &&
        (src.size > handler->ctx->max_input)) {
        RNP_LOG("the input size exceeds the resource limit");
        handler->ctx->resource_error = RNP_ERROR_RESOURCE_LIMIT;
        return RNP_ERROR_RESOURCE_LIMIT;
    }

    /* Large file inputs are read on a worker thread, so the crypto stage does
     * not wait for storage I/O. Small inputs keep the single-threaded path and
     * a failed thread start falls back to the original source. */
    pgp_source_t *insrc = &src;
    if (rnp::pipeline_source_eligible(src)) {
        pipe_src = rnp::PipelineSource::create(src);
        if (pipe_src) {
            insrc = &pipe_src->src();
        }
    }

    /* Building readers sequence. Checking whether it is binary data */
    if (is_pgp_source(*insrc)) {
        res = init_packet_sequence(ctx, *insrc);
    } else {
        /* Trying armored or cleartext data */
        if (insrc->is_cleartext()) {
            /* Initializing cleartext message */
            res = init_cleartext_sequence(ctx, *insrc);
        } else if (insrc->is_armored()) {
            /* Initializing armored message */
            res = init_armored_sequence(ctx, *insrc);
        } else {
            RNP_LOG("not an OpenPGP data provided");
            res = RNP_ERROR_BAD_FORMAT;
            goto finish;
        }
    }

    if (res != RNP_SUCCESS) {
        goto finish;
    }

    if (!(readbuf = (uint8_t *) calloc(1, PGP_INPUT_CACHE_SIZE))) {
        /* LCOV_EXCL_START */
        RNP_LOG("allocation failure");
        res = RNP_ERROR_OUT_OF_MEMORY;
        goto finish;
        /* LCOV_EXCL_END */
    }

    if (ctx.msg_type == PGP_MESSAGE_DETACHED) {
        /* detached signature case */
        if (!handler->ctx->detached) {
            RNP_LOG("Unexpected detached signature input.");
            res = RNP_ERROR_BAD_STATE;
            goto finish;
        }
        if (!handler->src_provider || !handler->src_provider(handler, &datasrc)) {
            RNP_LOG("no data source for detached signature verification");
            res = RNP_ERROR_READ;
            goto finish;
        }

        while (!datasrc.eof_) {
            size_t read = 0;
            if (!datasrc.read(readbuf, PGP_INPUT_CACHE_SIZE, &read)) {
                res = (handler->ctx && handler->ctx->resource_error) ?
                        handler->ctx->resource_error :
                        RNP_ERROR_GENERIC;
                break;
            }
            if (handler->ctx) {
                if (resource_time_exceeded(handler->ctx)) {
                    res = RNP_ERROR_RESOURCE_LIMIT;
                    break;
                }
                if (handler->ctx->max_input &&
                    (datasrc.readb + insrc->readb > handler->ctx->max_input)) {
                    RNP_LOG("the input size exceeds the resource limit");
                    handler->ctx->resource_error = RNP_ERROR_RESOURCE_LIMIT;
                    res = RNP_ERROR_RESOURCE_LIMIT;
                    break;
                }
            }
            if (read > 0) {
                signed_src_update(ctx.signed_src, readbuf, read);
            }
        }
        datasrc.close();
    } else {
        if (handler->ctx->detached) {
            /* The input of a detached verification must be a detached signature file.
             * Whatever else it is, it is a malformed-input condition (issue #1045). */
            RNP_LOG("no detached signature in the input.");
            res = RNP_ERROR_BAD_FORMAT;
            goto finish;
        }
        /* file processing case */
        decsrc = &ctx.sources.back()->src();
        const pgp_literal_hdr_t *lithdr = nullptr;

        if (ctx.literal_src) {
            lithdr = &get_literal_src_hdr(*ctx.literal_src);
            if (ctx.signed_src) {
                signed_src_set_literal_hdr(*ctx.signed_src, *lithdr);
            }
        }

        if (!handler->dest_provider ||
            !handler->dest_provider(handler, &outdest, &closeout, lithdr)) {
            res = RNP_ERROR_WRITE;
            goto finish;
        }

        /* File output is written on a worker thread as well, so the crypto
         * stage keeps going while storage is busy. */
        pgp_dest_t *writedest = outdest;
        if (pipe_src && rnp::pipeline_dest_eligible(*outdest)) {
            pipe_dst = rnp::PipelineDest::create(*outdest);
            if (pipe_dst) {
                writedest = &pipe_dst->dst();
            }
        }

        /* reading the input */
        while (!decsrc->eof_) {
            size_t read = 0;
            if (!decsrc->read(readbuf, PGP_INPUT_CACHE_SIZE, &read)) {
                res = (handler->ctx && handler->ctx->resource_error) ?
                        handler->ctx->resource_error :
                        RNP_ERROR_GENERIC;
                break;
            }
            if (!read) {
                continue;
            }
            if (handler->ctx) {
                if (resource_time_exceeded(handler->ctx)) {
                    res = RNP_ERROR_RESOURCE_LIMIT;
                    break;
                }
                if (handler->ctx->max_input && (insrc->readb > handler->ctx->max_input)) {
                    RNP_LOG("the input size exceeds the resource limit");
                    handler->ctx->resource_error = RNP_ERROR_RESOURCE_LIMIT;
                    res = RNP_ERROR_RESOURCE_LIMIT;
                    break;
                }
            }
            if (ctx.signed_src) {
                signed_src_update(ctx.signed_src, readbuf, read);
            }
            dst_write(writedest, readbuf, read);
            if (writedest->werr != RNP_SUCCESS) {
                RNP_LOG("failed to output data");
                res = RNP_ERROR_WRITE;
                break;
            }
        }

        /* Complete or discard the output stage before checking the message. */
        if (res == RNP_SUCCESS) {
            if (pipe_dst) {
                rnp_result_t dres = pipe_dst->finish();
                if (dres) {
                    RNP_LOG("failed to output data");
                    res = RNP_ERROR_WRITE;
                }
            }
        } else if (pipe_dst) {
            pipe_dst->cancel();
        }
        if (res != RNP_SUCCESS && pipe_src) {
            /* Stop prefetching early, an error on one stage stops the others. */
            pipe_src->stop();
        }
    }

    /* finalizing the input. Signatures are checked on this step */
    if (!res) {
        for (auto &ctxsrc : ctx.sources) {
            fres = ctxsrc->finish();
            if (fres) {
                res = fres;
            }
        }
    }

    if (closeout && (ctx.msg_type != PGP_MESSAGE_DETACHED)) {
        dst_close(outdest, res != RNP_SUCCESS);
    }

finish:
    if (pipe_src) {
        pipe_src->stop();
    }
    free(readbuf);
    return res;
}
