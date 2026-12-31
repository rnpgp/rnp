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

#include <rnp/rnp.h>
#include <rnp/rnp_err.h>

#include "sopv.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <new>
#include <string>
#include <vector>

struct sop_buf_st {
    std::vector<uint8_t> data;
};

struct sop_ctx_st {
    sop_log_func  log_func = NULL;
    void *        log_pass = NULL;
    sop_log_level max_level = SOP_LOG_WARNING;
    std::string   version;
    std::string   version_backend;
    std::string   version_extended;
};

struct sop_certs_st {
    sop_ctx *             ctx = NULL;
    std::vector<uint8_t>  bytes;
    std::string           label;
    bool                  has_label = false;
    rnp_ffi_t             ffi = NULL;
    std::atomic<unsigned> refs{1};

    ~sop_certs_st()
    {
        if (ffi) {
            rnp_ffi_destroy(ffi);
        }
    }
};

struct sop_sigs_st {
    sop_ctx *            ctx = NULL;
    std::vector<uint8_t> bytes;
};

struct sop_inlinesigned_st {
    sop_ctx *            ctx = NULL;
    std::vector<uint8_t> bytes;
};

struct sop_verify_item {
    uint32_t                       create = 0;
    bool                           is_text = false;
    std::string                    key_fpr;
    std::string                    primary_fpr;
    std::vector<const sop_certs *> signers;
};

struct sop_verifications_st {
    std::vector<sop_verify_item> items;
};

struct sop_op_verify_st {
    sop_ctx *                      ctx = NULL;
    sop_time                       not_before = sop_time_none;
    sop_time                       not_after = sop_time_now;
    std::vector<const sop_certs *> signers;
    bool                           executed = false;
};

struct sop_op_validate_userid_st {
    sop_ctx *                      ctx = NULL;
    sop_time                       at = sop_time_now;
    bool                           addr_spec_only = false;
    std::vector<const sop_certs *> authorities;
    std::vector<const sop_certs *> targets;
    bool                           executed = false;
};

namespace {

struct RnpFfi {
    rnp_ffi_t ffi = NULL;
    RnpFfi()
    {
        if (rnp_ffi_create(&ffi, "GPG", "GPG")) {
            ffi = NULL;
        }
    }
    ~RnpFfi()
    {
        if (ffi) {
            rnp_ffi_destroy(ffi);
        }
    }
    RnpFfi(const RnpFfi &) = delete;
    RnpFfi &operator=(const RnpFfi &) = delete;
    bool
    ok() const
    {
        return ffi != NULL;
    }
    rnp_ffi_t
    get() const
    {
        return ffi;
    }
};

struct RnpInput {
    rnp_input_t in = NULL;
    ~RnpInput()
    {
        if (in) {
            rnp_input_destroy(in);
        }
    }
};

struct RnpOutput {
    rnp_output_t out = NULL;
    ~RnpOutput()
    {
        if (out) {
            rnp_output_destroy(out);
        }
    }
};

struct RnpOpVerify {
    rnp_op_verify_t op = NULL;
    ~RnpOpVerify()
    {
        if (op) {
            rnp_op_verify_destroy(op);
        }
    }
};

struct RnpKey {
    rnp_key_handle_t key = NULL;
    ~RnpKey()
    {
        if (key) {
            rnp_key_handle_destroy(key);
        }
    }
};

struct RnpUid {
    rnp_uid_handle_t uid = NULL;
    ~RnpUid()
    {
        if (uid) {
            rnp_uid_handle_destroy(uid);
        }
    }
};

struct RnpKeyList {
    std::vector<rnp_key_handle_t> keys;
    ~RnpKeyList()
    {
        for (auto key : keys) {
            rnp_key_handle_destroy(key);
        }
    }
    void
    add(rnp_key_handle_t key)
    {
        keys.push_back(key);
    }
};

struct RnpSigHandle {
    rnp_signature_handle_t sig = NULL;
    ~RnpSigHandle()
    {
        if (sig) {
            rnp_signature_handle_destroy(sig);
        }
    }
};

struct RnpBuffer {
    char *buf = nullptr;
    ~RnpBuffer()
    {
        if (buf) {
            rnp_buffer_destroy(buf);
        }
    }
    char **
    out()
    {
        return &buf;
    }
};

static void
certs_retain(const sop_certs *certs)
{
    if (certs) {
        const_cast<sop_certs *>(certs)->refs.fetch_add(1, std::memory_order_relaxed);
    }
}

static void
certs_release(const sop_certs *certs)
{
    if (certs &&
        (const_cast<sop_certs *>(certs)->refs.fetch_sub(1, std::memory_order_acq_rel) == 1)) {
        delete certs;
    }
}

static void
log_msg(sop_ctx *ctx, sop_log_level level, const std::string &msg)
{
    if (ctx && ctx->log_func && (level <= ctx->max_level)) {
        ctx->log_func(level, ctx->log_pass, msg.c_str());
    }
}

static std::string
format_iso8601(uint32_t stamp)
{
    /* Portable calendar conversion without relying on time_t width (32-bit
     * time_t cannot represent OpenPGP timestamps after 2038). */
    const uint32_t days = stamp / 86400;
    const uint32_t secs = stamp % 86400;
    int64_t        z = (int64_t) days + 719468;
    const int64_t  era = z / 146097;
    const uint32_t doe = (uint32_t)(z - era * 146097);
    const uint32_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t        year = (int64_t) yoe + era * 400;
    const uint32_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const uint32_t mp = (5 * doy + 2) / 153;
    const uint32_t day = doy - (153 * mp + 2) / 5 + 1;
    const uint32_t month = mp + (mp < 10 ? 3 : (uint32_t) -9);
    year += (month <= 2);
    char buf[32] = {0};
    snprintf(buf,
             sizeof(buf),
             "%04d-%02u-%02uT%02u:%02u:%02uZ",
             (int) year,
             month,
             day,
             secs / 3600,
             (secs / 60) % 60,
             secs % 60);
    return buf;
}

static std::string
json_escape(const std::string &s)
{
    std::string res = "\"";
    for (size_t i = 0; i < s.size();) {
        unsigned char c = (unsigned char) s[i];
        if (c < 0x80) {
            switch (c) {
            case '"':
                res += "\\\"";
                break;
            case '\\':
                res += "\\\\";
                break;
            case '\b':
                res += "\\b";
                break;
            case '\f':
                res += "\\f";
                break;
            case '\n':
                res += "\\n";
                break;
            case '\r':
                res += "\\r";
                break;
            case '\t':
                res += "\\t";
                break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    res += buf;
                } else {
                    res += (char) c;
                }
                break;
            }
            i++;
            continue;
        }
        size_t   need = 0;
        uint32_t cp = 0;
        if ((c & 0xE0) == 0xC0) {
            need = 1;
            cp = c & 0x1F;
        } else if ((c & 0xF0) == 0xE0) {
            need = 2;
            cp = c & 0x0F;
        } else if ((c & 0xF8) == 0xF0) {
            need = 3;
            cp = c & 0x07;
        }
        bool valid = need && (i + need < s.size());
        for (size_t j = 1; valid && j <= need; j++) {
            unsigned char b = (unsigned char) s[i + j];
            if ((b & 0xC0) != 0x80) {
                valid = false;
            } else {
                cp = (cp << 6) | (b & 0x3F);
            }
        }
        if (valid && (need == 1) && (cp < 0x80)) {
            valid = false;
        }
        if (valid && (need == 2) && (cp < 0x800)) {
            valid = false;
        }
        if (valid && (need == 3) && ((cp < 0x10000) || (cp > 0x10FFFF))) {
            valid = false;
        }
        if (valid && (cp >= 0xD800) && (cp <= 0xDFFF)) {
            valid = false;
        }
        if (valid) {
            res.append(s, i, need + 1);
            i += need + 1;
        } else {
            res += "\\ufffd";
            i++;
        }
    }
    res += "\"";
    return res;
}

static bool
current_sop_time(uint64_t &out)
{
    auto secs = std::chrono::duration_cast<std::chrono::seconds>(
                  std::chrono::system_clock::now().time_since_epoch())
                  .count();
    if (secs < 0) {
        return false;
    }
    out = (uint64_t) secs;
    return true;
}

static bool
ci_equal(const char *a, const char *b)
{
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (std::tolower((unsigned char) *a) != std::tolower((unsigned char) *b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static bool
armor_trailing_clean(const uint8_t *data, size_t len)
{
    const char *text = (const char *) data;
    const char *end = text + len;
    auto        find = [&](const char *needle, const char *from) -> const char * {
        const char *p = std::search(from, end, needle, needle + strlen(needle));
        return p == end ? nullptr : p;
    };
    const char *begin = find("-----BEGIN PGP ", text);
    if (begin != text) {
        return false;
    }
    const char *tail = find("-----END PGP ", begin);
    if (!tail) {
        return false;
    }
    const char *eol = find("\n", tail);
    const char *rest = eol ? eol + 1 : end;
    for (; rest < end; rest++) {
        if ((*rest != ' ') && (*rest != '\t') && (*rest != '\r') && (*rest != '\n')) {
            return false;
        }
    }
    return true;
}

static bool
decode_input(const uint8_t *data, size_t len, std::vector<uint8_t> &out)
{
    if (!data || !len) {
        return false;
    }
    if (data[0] != '-') {
        out.assign(data, data + len);
        return true;
    }
    if (!armor_trailing_clean(data, len)) {
        return false;
    }
    RnpInput  in;
    RnpOutput dst;
    if (rnp_input_from_memory(&in.in, data, len, true) || rnp_output_to_memory(&dst.out, 0) ||
        rnp_dearmor(in.in, dst.out)) {
        return false;
    }
    uint8_t *buf = NULL;
    size_t   blen = 0;
    if (rnp_output_memory_get_buf(dst.out, &buf, &blen, false)) {
        return false;
    }
    out.clear();
    if (blen && buf) {
        out.assign(buf, buf + blen);
    }
    return true;
}

static bool
next_packet(const std::vector<uint8_t> &data, size_t &pos, uint8_t &tag)
{
    const size_t size = data.size();
    if (pos >= size) {
        return false;
    }
    uint8_t b = data[pos++];
    if (!(b & 0x80)) {
        return false;
    }
    if (b & 0x40) {
        tag = b & 0x3f;
        if (!tag) {
            return false;
        }
        for (;;) {
            if (pos >= size) {
                return false;
            }
            uint8_t  l = data[pos++];
            uint64_t plen = 0;
            bool     partial = false;
            if (l < 192) {
                plen = l;
            } else if (l < 224) {
                if (pos >= size) {
                    return false;
                }
                plen = ((uint64_t)(l - 192) << 8) + data[pos++] + 192;
            } else if (l == 255) {
                if (pos + 4 > size) {
                    return false;
                }
                plen = ((uint64_t) data[pos] << 24) | ((uint64_t) data[pos + 1] << 16) |
                       ((uint64_t) data[pos + 2] << 8) | data[pos + 3];
                pos += 4;
            } else {
                plen = (uint64_t) 1 << (l & 0x1f);
                partial = true;
            }
            if (plen > size - pos) {
                return false;
            }
            pos += (size_t) plen;
            if (!partial) {
                break;
            }
        }
        return true;
    }
    tag = (b >> 2) & 0x0f;
    if (!tag) {
        return false;
    }
    uint8_t  lt = b & 0x03;
    uint64_t plen = 0;
    if (lt == 0) {
        if (pos >= size) {
            return false;
        }
        plen = data[pos++];
    } else if (lt == 1) {
        if (pos + 2 > size) {
            return false;
        }
        plen = ((uint64_t) data[pos] << 8) | data[pos + 1];
        pos += 2;
    } else if (lt == 2) {
        if (pos + 4 > size) {
            return false;
        }
        plen = ((uint64_t) data[pos] << 24) | ((uint64_t) data[pos + 1] << 16) |
               ((uint64_t) data[pos + 2] << 8) | data[pos + 3];
        pos += 4;
    } else {
        plen = size - pos;
    }
    if (plen > size - pos) {
        return false;
    }
    pos += (size_t) plen;
    return true;
}

static bool
is_cleartext_signed(const uint8_t *data, size_t len)
{
    static const char hdr[] = "-----BEGIN PGP SIGNED MESSAGE-----";
    return data && (len >= sizeof(hdr) - 1) && !memcmp(data, hdr, sizeof(hdr) - 1);
}

static bool
validate_signatures_stream(const uint8_t *data, size_t len)
{
    std::vector<uint8_t> raw;
    if (!decode_input(data, len, raw) || raw.empty()) {
        return false;
    }
    size_t  pos = 0;
    size_t  count = 0;
    uint8_t tag = 0;
    while (pos < raw.size()) {
        if (!next_packet(raw, pos, tag) || (tag != 2)) {
            return false;
        }
        count++;
    }
    return count > 0;
}

static bool
validate_cleartext_signed(const uint8_t *data, size_t len)
{
    static const char begin_hdr[] = "-----BEGIN PGP SIGNED MESSAGE-----";
    static const char begin_sig[] = "-----BEGIN PGP SIGNATURE-----";
    static const char end_sig[] = "-----END PGP SIGNATURE-----";
    const size_t      hdr_len = sizeof(begin_hdr) - 1;
    if (!data || (len < hdr_len) || (memcmp(data, begin_hdr, hdr_len) != 0)) {
        return false;
    }
    size_t pos = hdr_len;
    /* End the begin-marker line. */
    while ((pos < len) && ((data[pos] == ' ') || (data[pos] == '\t'))) {
        pos++;
    }
    if ((pos >= len) || ((data[pos] != '\n') && (data[pos] != '\r'))) {
        return false;
    }
    while ((pos < len) && (data[pos] != '\n')) {
        pos++;
    }
    if (pos >= len) {
        return false;
    }
    pos++;
    /* Header lines end at the first empty line. */
    bool have_blank = false;
    while (pos < len) {
        size_t line_end = pos;
        while ((line_end < len) && (data[line_end] != '\n')) {
            line_end++;
        }
        size_t content_end = line_end;
        if (content_end > pos && data[content_end - 1] == '\r') {
            content_end--;
        }
        if (content_end == pos) {
            have_blank = true;
            pos = (line_end < len) ? line_end + 1 : len;
            break;
        }
        if ((line_end < len) && (data[pos] == '-')) {
            return false;
        }
        pos = (line_end < len) ? line_end + 1 : len;
    }
    if (!have_blank) {
        return false;
    }
    /* Locate the detached signature armor block and require nothing after it. */
    size_t sig_begin = 0;
    while (pos < len) {
        size_t line_start = pos;
        size_t line_end = pos;
        while ((line_end < len) && (data[line_end] != '\n')) {
            line_end++;
        }
        size_t content_end = line_end;
        if (content_end > line_start && data[content_end - 1] == '\r') {
            content_end--;
        }
        size_t line_len = content_end - line_start;
        if ((line_len == sizeof(begin_sig) - 1) &&
            !memcmp(data + line_start, begin_sig, sizeof(begin_sig) - 1)) {
            sig_begin = line_start;
            break;
        }
        pos = (line_end < len) ? line_end + 1 : len;
    }
    if (!sig_begin) {
        return false;
    }
    pos = sig_begin;
    bool   have_end = false;
    size_t sig_end_offset = 0;
    while (pos < len) {
        size_t line_start = pos;
        size_t line_end = pos;
        while ((line_end < len) && (data[line_end] != '\n')) {
            line_end++;
        }
        size_t content_end = line_end;
        if (content_end > line_start && data[content_end - 1] == '\r') {
            content_end--;
        }
        size_t line_len = content_end - line_start;
        if ((line_len == sizeof(end_sig) - 1) &&
            !memcmp(data + line_start, end_sig, sizeof(end_sig) - 1)) {
            have_end = true;
            sig_end_offset = content_end;
            pos = (line_end < len) ? line_end + 1 : len;
            break;
        }
        if ((line_len >= 5) && !memcmp(data + line_start, "-----", 5) &&
            !((line_len == sizeof(begin_sig) - 1) &&
              !memcmp(data + line_start, begin_sig, sizeof(begin_sig) - 1))) {
            return false;
        }
        pos = (line_end < len) ? line_end + 1 : len;
    }
    if (!have_end) {
        return false;
    }
    for (size_t i = pos; i < len; i++) {
        if ((data[i] != ' ') && (data[i] != '\t') && (data[i] != '\r') && (data[i] != '\n')) {
            return false;
        }
    }
    /* Validate that the signature armor contains valid signature packets. */
    std::vector<uint8_t> sig_raw;
    if (!decode_input(data + sig_begin, sig_end_offset - sig_begin, sig_raw) ||
        sig_raw.empty()) {
        return false;
    }
    size_t  p = 0;
    uint8_t tag = 0;
    size_t  count = 0;
    while (p < sig_raw.size()) {
        if (!next_packet(sig_raw, p, tag) || (tag != 2)) {
            return false;
        }
        count++;
    }
    return count > 0;
}

static bool
validate_inlinesigned_stream(const uint8_t *data, size_t len, bool &is_csf)
{
    is_csf = is_cleartext_signed(data, len);
    if (is_csf) {
        return validate_cleartext_signed(data, len);
    }
    std::vector<uint8_t> raw;
    if (!decode_input(data, len, raw) || raw.empty()) {
        return false;
    }
    size_t  pos = 0;
    uint8_t tag = 0;
    if (!next_packet(raw, pos, tag)) {
        return false;
    }
    if (tag == 2) {
        size_t sigcount = 1;
        while (pos < raw.size()) {
            if (!next_packet(raw, pos, tag)) {
                return false;
            }
            if (tag == 2) {
                sigcount++;
                continue;
            }
            if (tag == 11) {
                break;
            }
            return false;
        }
        return (tag == 11) && (sigcount > 0) && (pos == raw.size());
    }
    if (tag == 4) {
        size_t ops = 1;
        while (pos < raw.size()) {
            if (!next_packet(raw, pos, tag)) {
                return false;
            }
            if (tag == 4) {
                ops++;
                continue;
            }
            if (tag == 11) {
                break;
            }
            return false;
        }
        if (tag != 11) {
            return false;
        }
        for (size_t i = 0; i < ops; i++) {
            if ((pos >= raw.size()) || !next_packet(raw, pos, tag) || (tag != 2)) {
                return false;
            }
        }
        return pos == raw.size();
    }
    if (tag == 8) {
        /* Compressed inline-signed messages are accepted as a single packet;
         * RNP validates the contents after decompression. */
        return pos == raw.size();
    }
    return false;
}

static bool
configure_verification_policy(rnp_ffi_t ffi)
{
    static const char *const weak_hashes[] = {"MD5", "SHA1", "RIPEMD160"};
    for (auto hash : weak_hashes) {
        if (rnp_add_security_rule(ffi,
                                  RNP_FEATURE_HASH_ALG,
                                  hash,
                                  RNP_SECURITY_OVERRIDE | RNP_SECURITY_VERIFY_KEY |
                                    RNP_SECURITY_VERIFY_DATA,
                                  0,
                                  RNP_SECURITY_PROHIBITED)) {
            return false;
        }
    }
    return true;
}

static bool
key_algorithm_strong(rnp_key_handle_t key)
{
    RnpBuffer alg;
    if (rnp_key_get_alg(key, alg.out()) || !alg.buf) {
        return false;
    }
    if (!ci_equal(alg.buf, "RSA") && !ci_equal(alg.buf, "DSA") &&
        !ci_equal(alg.buf, "ELGAMAL")) {
        return true;
    }
    uint32_t bits = 0;
    if (rnp_key_get_bits(key, &bits)) {
        return false;
    }
    return bits == 0 || bits >= 2048;
}

static bool
check_key_revocation(rnp_key_handle_t key, uint32_t create)
{
    bool revoked = false;
    if (rnp_key_is_revoked(key, &revoked) || !revoked) {
        return true;
    }
    bool superseded = false;
    bool retired = false;
    if (rnp_key_is_superseded(key, &superseded) || rnp_key_is_retired(key, &retired)) {
        return false;
    }
    if (!superseded && !retired) {
        return false; /* hard revocation (including "no reason specified") */
    }
    rnp_signature_handle_t rsig = NULL;
    if (rnp_key_get_revocation_signature(key, &rsig) || !rsig) {
        return false;
    }
    uint32_t rtime = 0;
    bool     ok = !rnp_signature_get_creation(rsig, &rtime);
    rnp_signature_handle_destroy(rsig);
    return ok && (create < rtime);
}

static bool
key_chain_allowed(rnp_ffi_t ffi, rnp_key_handle_t key, uint32_t create)
{
    if (!check_key_revocation(key, create) || !key_algorithm_strong(key)) {
        return false;
    }
    bool is_sub = false;
    if (rnp_key_is_sub(key, &is_sub) || !is_sub) {
        return true;
    }
    RnpBuffer pfpr;
    if (rnp_key_get_primary_fprint(key, pfpr.out()) || !pfpr.buf) {
        return false;
    }
    RnpKey primary;
    if (rnp_locate_key(ffi, "fingerprint", pfpr.buf, &primary.key) || !primary.key) {
        return false;
    }
    return check_key_revocation(primary.key, create) && key_algorithm_strong(primary.key);
}

static sop_err
import_certs_blob(rnp_ffi_t ffi, const uint8_t *data, size_t len, bool &new_public)
{
    new_public = false;
    if (!ffi || !data || !len) {
        return SOP_BAD_DATA;
    }
    RnpInput in;
    if (rnp_input_from_memory(&in.in, data, len, true)) {
        return SOP_INTERNAL_ERROR;
    }
    size_t pub_before = 0, pub_after = 0, sec_before = 0, sec_after = 0;
    if (rnp_get_public_key_count(ffi, &pub_before) ||
        rnp_get_secret_key_count(ffi, &sec_before)) {
        return SOP_INTERNAL_ERROR;
    }
    rnp_result_t ret =
      rnp_import_keys(ffi, in.in, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL);
    if (ret) {
        return SOP_BAD_DATA;
    }
    if (rnp_get_public_key_count(ffi, &pub_after) ||
        rnp_get_secret_key_count(ffi, &sec_after)) {
        return SOP_INTERNAL_ERROR;
    }
    if (sec_after > sec_before) {
        return SOP_BAD_DATA;
    }
    new_public = pub_after > pub_before;
    return SOP_OK;
}

static bool
certs_could_sign(const sop_certs *certs, const std::string &key_fpr)
{
    if (!certs || !certs->ffi) {
        return false;
    }
    rnp_key_handle_t key = NULL;
    if (rnp_locate_key(certs->ffi, "fingerprint", key_fpr.c_str(), &key) && !key) {
        return false;
    }
    if (key) {
        rnp_key_handle_destroy(key);
        return true;
    }
    return false;
}

static void
collect_verifications(rnp_op_verify_t               op,
                      rnp_ffi_t                     ffi,
                      uint64_t                      not_before,
                      bool                          has_not_before,
                      uint64_t                      not_after,
                      bool                          has_not_after,
                      bool                          require_text,
                      std::vector<sop_verify_item> &out)
{
    size_t count = 0;
    if (rnp_op_verify_get_signature_count(op, &count)) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        rnp_op_verify_signature_t sig = NULL;
        if (rnp_op_verify_get_signature_at(op, i, &sig)) {
            continue;
        }
        if (rnp_op_verify_signature_get_status(sig) != RNP_SUCCESS) {
            continue;
        }
        uint32_t create = 0, expires = 0;
        if (rnp_op_verify_signature_get_times(sig, &create, &expires)) {
            continue;
        }
        if (has_not_before && (create < not_before)) {
            continue;
        }
        if (has_not_after && (create > not_after)) {
            continue;
        }
        RnpSigHandle handle;
        if (rnp_op_verify_signature_get_handle(sig, &handle.sig)) {
            continue;
        }
        RnpBuffer type;
        if (rnp_signature_get_type(handle.sig, type.out()) || !type.buf) {
            continue;
        }
        bool is_text = false;
        bool known = true;
        if (strcmp(type.buf, "binary") == 0) {
            is_text = false;
        } else if (strcmp(type.buf, "text") == 0) {
            is_text = true;
        } else {
            known = false;
        }
        if (!known || (require_text && !is_text)) {
            continue;
        }
        RnpBuffer halg;
        if (rnp_signature_get_hash_alg(handle.sig, halg.out()) || !halg.buf) {
            continue;
        }
        if (ci_equal(halg.buf, "MD5") || ci_equal(halg.buf, "SHA1") ||
            ci_equal(halg.buf, "RIPEMD160")) {
            continue;
        }
        RnpKey key;
        if (rnp_op_verify_signature_get_key(sig, &key.key) || !key.key) {
            continue;
        }
        if (!key_chain_allowed(ffi, key.key, create)) {
            continue;
        }
        RnpBuffer fpr;
        if (rnp_key_get_fprint(key.key, fpr.out()) || !fpr.buf) {
            continue;
        }
        std::string key_fpr = fpr.buf;
        bool        is_sub = false;
        if (rnp_key_is_sub(key.key, &is_sub)) {
            continue;
        }
        std::string primary_fpr = key_fpr;
        if (is_sub) {
            RnpBuffer pfpr;
            if (rnp_key_get_primary_fprint(key.key, pfpr.out()) || !pfpr.buf) {
                continue;
            }
            primary_fpr = pfpr.buf;
        }
        sop_verify_item item;
        item.create = create;
        item.is_text = is_text;
        item.key_fpr = key_fpr;
        item.primary_fpr = primary_fpr;
        out.push_back(std::move(item));
    }
}

static bool
resolve_sop_time(sop_time t, uint64_t &out, bool &has)
{
    if (t == sop_time_none) {
        has = false;
        return true;
    }
    if (t == sop_time_now) {
        has = current_sop_time(out);
        return has;
    }
    if (t < 0) {
        return false;
    }
    out = (uint64_t) t;
    has = true;
    return true;
}

static bool
resolve_verification_window(sop_op_verify_st *verify,
                            uint64_t &        not_before,
                            bool &            has_not_before,
                            uint64_t &        not_after,
                            bool &            has_not_after)
{
    return resolve_sop_time(verify->not_before, not_before, has_not_before) &&
           resolve_sop_time(verify->not_after, not_after, has_not_after);
}

static uint64_t
verification_reference_time(bool has_not_after, uint64_t not_after)
{
    if (!has_not_after) {
        return UINT32_MAX;
    }
    return not_after > UINT32_MAX ? UINT32_MAX : not_after;
}

static bool
valid_sop_time(sop_time t)
{
    return (t == sop_time_none) || (t == sop_time_now) || (t >= 0);
}

static bool
uid_addr_spec(const std::string &uid, std::string &addr)
{
    size_t end = uid.size();
    while (end && isspace((unsigned char) uid[end - 1])) {
        end--;
    }
    if (!end || (uid[end - 1] != '>')) {
        return false;
    }
    size_t lt = uid.rfind('<', end - 1);
    if ((lt == std::string::npos) || (lt + 1 >= end - 1)) {
        return false;
    }
    std::string candidate = uid.substr(lt + 1, end - 1 - (lt + 1));
    size_t      at = candidate.find('@');
    if ((at == std::string::npos) || !at || (at + 1 >= candidate.size()) ||
        (candidate.find('@', at + 1) != std::string::npos)) {
        return false;
    }
    for (unsigned char c : candidate) {
        if (isspace(c) || (c == '<') || (c == '>') || (c < 0x20) || (c == 0x7f)) {
            return false;
        }
    }
    addr = candidate;
    return true;
}

static bool
is_certification_type(const char *type)
{
    return type && (!strcmp(type, "certification (generic)") ||
                    !strcmp(type, "certification (persona)") ||
                    !strcmp(type, "certification (casual)") ||
                    !strcmp(type, "certification (positive)"));
}

static void
append_unique_fpr(std::vector<std::string> &fprs, const char *fpr)
{
    for (const auto &existing : fprs) {
        if (ci_equal(existing.c_str(), fpr)) {
            return;
        }
    }
    fprs.emplace_back(fpr);
}

static bool
collect_key_fprs(rnp_ffi_t ffi, bool include_subkeys, std::vector<std::string> &fprs)
{
    rnp_identifier_iterator_t it = NULL;
    if (rnp_identifier_iterator_create(ffi, &it, "fingerprint")) {
        return false;
    }
    bool ok = true;
    while (true) {
        const char *id = NULL;
        if (rnp_identifier_iterator_next(it, &id)) {
            ok = false;
            break;
        }
        if (!id) {
            break;
        }
        RnpKey key;
        if (rnp_locate_key(ffi, "fingerprint", id, &key.key) || !key.key) {
            ok = false;
            break;
        }
        bool is_sub = false;
        if (rnp_key_is_sub(key.key, &is_sub)) {
            ok = false;
            break;
        }
        if (!include_subkeys && is_sub) {
            continue;
        }
        append_unique_fpr(fprs, id);
    }
    rnp_identifier_iterator_destroy(it);
    return ok;
}

static sop_err
import_validate_inputs(sop_op_validate_userid *validate, rnp_ffi_t ffi)
{
    for (const sop_certs *certs : validate->authorities) {
        if (!certs || (certs->ctx != validate->ctx)) {
            return SOP_INVALID_ARG;
        }
        bool    new_public = false;
        sop_err err =
          import_certs_blob(ffi, certs->bytes.data(), certs->bytes.size(), new_public);
        if (err != SOP_OK) {
            return err;
        }
    }
    for (const sop_certs *certs : validate->targets) {
        if (!certs || (certs->ctx != validate->ctx)) {
            return SOP_INVALID_ARG;
        }
        bool    new_public = false;
        sop_err err =
          import_certs_blob(ffi, certs->bytes.data(), certs->bytes.size(), new_public);
        if (err != SOP_OK) {
            return err;
        }
    }
    return SOP_OK;
}

static bool
signer_in_authorities(rnp_signature_handle_t          sig,
                      const std::vector<std::string> &authority_fprs)
{
    RnpKey signer;
    if (rnp_signature_get_signer(sig, &signer.key) || !signer.key) {
        return false;
    }
    /* The authority key must itself be valid at the evaluation time. */
    bool valid = false;
    if (rnp_key_is_valid(signer.key, &valid) || !valid) {
        return false;
    }
    RnpBuffer fpr;
    if (rnp_key_get_fprint(signer.key, fpr.out()) || !fpr.buf) {
        return false;
    }
    for (const auto &authority : authority_fprs) {
        if (ci_equal(authority.c_str(), fpr.buf)) {
            return true;
        }
    }
    return false;
}

static bool
target_key_matches_userid(rnp_key_handle_t                key,
                          const std::string &             userid,
                          bool                            addr_spec_only,
                          const std::vector<std::string> &authority_fprs)
{
    bool key_valid = false;
    if (rnp_key_is_valid(key, &key_valid) || !key_valid) {
        return false;
    }
    size_t uid_count = 0;
    if (rnp_key_get_uid_count(key, &uid_count)) {
        return false;
    }
    for (size_t ui = 0; ui < uid_count; ui++) {
        RnpUid uid;
        if (rnp_key_get_uid_handle_at(key, ui, &uid.uid) || !uid.uid) {
            continue;
        }
        uint32_t type = 0;
        if (rnp_uid_get_type(uid.uid, &type) || (type != RNP_USER_ID)) {
            continue;
        }
        bool revoked = false;
        if (rnp_uid_is_revoked(uid.uid, &revoked) && revoked) {
            continue;
        }
        bool uid_valid = false;
        if (rnp_uid_is_valid(uid.uid, &uid_valid) || !uid_valid) {
            continue;
        }
        void * data = NULL;
        size_t size = 0;
        if (rnp_uid_get_data(uid.uid, &data, &size)) {
            continue;
        }
        std::string uid_str;
        if (size && data) {
            uid_str.assign((const char *) data, size);
        }
        rnp_buffer_destroy(data);
        bool uid_match = false;
        if (!addr_spec_only) {
            uid_match = (uid_str == userid);
        } else {
            std::string addr;
            if (uid_addr_spec(uid_str, addr)) {
                uid_match = (addr == userid);
            }
        }
        if (!uid_match) {
            continue;
        }
        size_t sig_count = 0;
        if (rnp_uid_get_signature_count(uid.uid, &sig_count)) {
            continue;
        }
        for (size_t si = 0; si < sig_count; si++) {
            RnpSigHandle sig;
            if (rnp_uid_get_signature_at(uid.uid, si, &sig.sig) || !sig.sig) {
                continue;
            }
            RnpBuffer type_buf;
            if (rnp_signature_get_type(sig.sig, type_buf.out()) || !type_buf.buf) {
                continue;
            }
            if (!is_certification_type(type_buf.buf)) {
                continue;
            }
            if (rnp_signature_is_valid(sig.sig, RNP_SIGNATURE_REVALIDATE) != RNP_SUCCESS) {
                continue;
            }
            if (signer_in_authorities(sig.sig, authority_fprs)) {
                return true;
            }
        }
    }
    return false;
}

static sop_err
make_verifications(sop_op_verify_st *  verify,
                   rnp_ffi_t           ffi,
                   rnp_op_verify_t     op,
                   rnp_result_t        ret,
                   uint64_t            not_before,
                   bool                has_not_before,
                   uint64_t            not_after,
                   bool                has_not_after,
                   bool                require_text,
                   sop_verifications **out)
{
    *out = NULL;
    if ((ret == RNP_ERROR_OUT_OF_MEMORY) || (ret == RNP_ERROR_BAD_STATE)) {
        return SOP_INTERNAL_ERROR;
    }
    std::vector<sop_verify_item> items;
    collect_verifications(
      op, ffi, not_before, has_not_before, not_after, has_not_after, require_text, items);
    if (items.empty()) {
        log_msg(verify->ctx, SOP_LOG_WARNING, "No valid signatures found");
        if ((ret != RNP_SUCCESS) && (ret != RNP_ERROR_SIGNATURE_INVALID)) {
            return SOP_BAD_DATA;
        }
        return SOP_NO_SIGNATURE;
    }
    std::unique_ptr<sop_verifications> verifs(new (std::nothrow) sop_verifications());
    if (!verifs) {
        return SOP_INTERNAL_ERROR;
    }
    for (auto &item : items) {
        for (const sop_certs *certs : verify->signers) {
            if (std::find(item.signers.begin(), item.signers.end(), certs) !=
                item.signers.end()) {
                continue;
            }
            if (certs_could_sign(certs, item.key_fpr)) {
                item.signers.push_back(certs);
            }
        }
        verifs->items.push_back(std::move(item));
    }
    for (auto &item : verifs->items) {
        for (const sop_certs *certs : item.signers) {
            certs_retain(certs);
        }
    }
    *out = verifs.release();
    return SOP_OK;
}

static sop_err
import_verify_signers(sop_op_verify_st *verify, rnp_ffi_t ffi)
{
    for (const sop_certs *certs : verify->signers) {
        if (!certs || (certs->ctx != verify->ctx)) {
            return SOP_INVALID_ARG;
        }
        bool    new_public = false;
        sop_err err =
          import_certs_blob(ffi, certs->bytes.data(), certs->bytes.size(), new_public);
        if (err != SOP_OK) {
            return err;
        }
    }
    return SOP_OK;
}

} // namespace

extern "C" {

sop_ctx *
sop_ctx_new()
{
    try {
        std::unique_ptr<sop_ctx> ctx(new (std::nothrow) sop_ctx());
        if (!ctx) {
            return NULL;
        }
        ctx->version = std::string("RNP ") + rnp_version_string();
        ctx->version_backend = std::string(rnp_backend_string()) + " " + rnp_backend_version();
        ctx->version_extended =
          std::string("librnp ") + rnp_version_string_full() + "\nsopv interface version: 1.2";
        return ctx.release();
    } catch (...) {
        return NULL;
    }
}

void
sop_ctx_free(sop_ctx *sop)
{
    delete sop;
}

sop_err
sop_set_log_function(sop_ctx *sop, sop_log_func func, void *passthrough)
{
    if (!sop) {
        return SOP_INVALID_ARG;
    }
    sop->log_func = func;
    sop->log_pass = passthrough;
    return SOP_OK;
}

sop_err
sop_set_log_level(sop_ctx *sop, sop_log_level max_level)
{
    if (!sop) {
        return SOP_INVALID_ARG;
    }
    if ((max_level < SOP_LOG_NEVER) || (max_level > SOP_LOG_DEBUG)) {
        return SOP_INVALID_ARG;
    }
    sop->max_level = max_level;
    return SOP_OK;
}

const char *
sop_version(sop_ctx *sop)
{
    if (!sop) {
        return NULL;
    }
    return sop->version.c_str();
}

const char *
sop_version_backend(sop_ctx *sop)
{
    if (!sop) {
        return NULL;
    }
    return sop->version_backend.c_str();
}

const char *
sop_version_extended(sop_ctx *sop)
{
    if (!sop) {
        return NULL;
    }
    return sop->version_extended.c_str();
}

void
sop_buf_free(sop_buf *buf)
{
    delete buf;
}

size_t
sop_buf_size(const sop_buf *buf)
{
    return buf ? buf->data.size() : 0;
}

const uint8_t *
sop_buf_data(const sop_buf *buf)
{
    if (!buf || buf->data.empty()) {
        return NULL;
    }
    return buf->data.data();
}

sop_err
sop_certs_from_bytes(
  sop_ctx *sop, const uint8_t *data, size_t len, const char *label, sop_certs **out)
{
    try {
        if (!sop || !out) {
            return SOP_INVALID_ARG;
        }
        *out = NULL;
        if (!data && len) {
            return SOP_INVALID_ARG;
        }
        if (!data || !len) {
            return SOP_BAD_DATA;
        }
        std::unique_ptr<sop_certs> certs(new (std::nothrow) sop_certs());
        if (!certs) {
            return SOP_INTERNAL_ERROR;
        }
        certs->ctx = sop;
        if (label) {
            certs->label = label;
            certs->has_label = true;
        }
        certs->bytes.assign(data, data + len);
        rnp_ffi_t ffi = NULL;
        if (rnp_ffi_create(&ffi, "GPG", "GPG")) {
            return SOP_INTERNAL_ERROR;
        }
        certs->ffi = ffi;
        bool    new_public = false;
        sop_err err = import_certs_blob(ffi, data, len, new_public);
        if (err != SOP_OK) {
            return err;
        }
        if (!new_public) {
            return SOP_BAD_DATA;
        }
        *out = certs.release();
        return SOP_OK;
    } catch (...) {
        return SOP_INTERNAL_ERROR;
    }
}

void
sop_certs_free(sop_certs *certs)
{
    certs_release(certs);
}

sop_err
sop_certs_get_label(const sop_certs *certs, const char **out)
{
    if (!certs || !out) {
        return SOP_INVALID_ARG;
    }
    *out = certs->has_label ? certs->label.c_str() : NULL;
    return SOP_OK;
}

sop_err
sop_sigs_from_bytes(sop_ctx *sop, const uint8_t *data, size_t len, sop_sigs **out)
{
    try {
        if (!sop || !out) {
            return SOP_INVALID_ARG;
        }
        *out = NULL;
        if (!data && len) {
            return SOP_INVALID_ARG;
        }
        if (!data || !len) {
            return SOP_BAD_DATA;
        }
        if (!validate_signatures_stream(data, len)) {
            return SOP_BAD_DATA;
        }
        std::unique_ptr<sop_sigs> sigs(new (std::nothrow) sop_sigs());
        if (!sigs) {
            return SOP_INTERNAL_ERROR;
        }
        sigs->ctx = sop;
        sigs->bytes.assign(data, data + len);
        *out = sigs.release();
        return SOP_OK;
    } catch (...) {
        return SOP_INTERNAL_ERROR;
    }
}

void
sop_sigs_free(sop_sigs *sigs)
{
    delete sigs;
}

void
sop_verifications_free(sop_verifications *verifs)
{
    if (verifs) {
        for (const auto &item : verifs->items) {
            for (const sop_certs *certs : item.signers) {
                certs_release(certs);
            }
        }
        delete verifs;
    }
}

sop_err
sop_verifications_count(const sop_verifications *verifs, size_t *out)
{
    if (!verifs || !out) {
        return SOP_INVALID_ARG;
    }
    *out = verifs->items.size();
    return SOP_OK;
}

sop_err
sop_verifications_to_text(const sop_verifications *verifs, sop_buf **out)
{
    try {
        if (!verifs || !out) {
            return SOP_INVALID_ARG;
        }
        *out = NULL;
        std::string text;
        for (const auto &item : verifs->items) {
            text += format_iso8601(item.create);
            text += " " + item.key_fpr;
            text += " " + item.primary_fpr;
            text += item.is_text ? " mode:text " : " mode:binary ";
            text += "{\"signers\": [";
            bool first = true;
            for (const sop_certs *certs : item.signers) {
                if (!first) {
                    text += ", ";
                }
                const char *label = (certs && certs->has_label) ? certs->label.c_str() : "";
                text += json_escape(label);
                first = false;
            }
            text += "]}\n";
        }
        std::unique_ptr<sop_buf> buf(new (std::nothrow) sop_buf());
        if (!buf) {
            return SOP_INTERNAL_ERROR;
        }
        buf->data.assign(text.begin(), text.end());
        *out = buf.release();
        return SOP_OK;
    } catch (...) {
        return SOP_INTERNAL_ERROR;
    }
}

sop_err
sop_verifications_get_time(const sop_verifications *verifs, size_t index, sop_time *out)
{
    if (!verifs || !out) {
        return SOP_INVALID_ARG;
    }
    if (index >= verifs->items.size()) {
        return SOP_INTERNAL_ERROR;
    }
    *out = (sop_time) verifs->items[index].create;
    return SOP_OK;
}

sop_err
sop_verifications_get_mode(const sop_verifications *verifs, size_t index, sop_sign_as *out)
{
    if (!verifs || !out) {
        return SOP_INVALID_ARG;
    }
    if (index >= verifs->items.size()) {
        return SOP_INTERNAL_ERROR;
    }
    *out = verifs->items[index].is_text ? SOP_SIGN_AS_TEXT : SOP_SIGN_AS_BINARY;
    return SOP_OK;
}

sop_err
sop_verifications_get_signer_count(const sop_verifications *verifs, size_t index, size_t *out)
{
    if (!verifs || !out) {
        return SOP_INVALID_ARG;
    }
    if (index >= verifs->items.size()) {
        return SOP_INTERNAL_ERROR;
    }
    *out = verifs->items[index].signers.size();
    return SOP_OK;
}

sop_err
sop_verifications_get_signer(const sop_verifications *verifs,
                             size_t                   verif_index,
                             size_t                   signer_index,
                             const sop_certs **       out)
{
    if (!verifs || !out) {
        return SOP_INVALID_ARG;
    }
    if ((verif_index >= verifs->items.size()) ||
        (signer_index >= verifs->items[verif_index].signers.size())) {
        return SOP_INTERNAL_ERROR;
    }
    *out = verifs->items[verif_index].signers[signer_index];
    return SOP_OK;
}

sop_err
sop_op_verify_new(sop_ctx *sop, sop_op_verify **out)
{
    if (!sop || !out) {
        return SOP_INVALID_ARG;
    }
    *out = NULL;
    sop_op_verify *verify = new (std::nothrow) sop_op_verify();
    if (!verify) {
        return SOP_INTERNAL_ERROR;
    }
    verify->ctx = sop;
    verify->not_before = sop_time_none;
    verify->not_after = sop_time_now;
    *out = verify;
    return SOP_OK;
}

void
sop_op_verify_free(sop_op_verify *verify)
{
    if (verify) {
        for (const sop_certs *certs : verify->signers) {
            certs_release(certs);
        }
        delete verify;
    }
}

sop_err
sop_op_verify_not_before(sop_op_verify *verify, sop_time when)
{
    if (!verify) {
        return SOP_INVALID_ARG;
    }
    if (verify->executed) {
        return SOP_OPERATION_ALREADY_EXECUTED;
    }
    if (!valid_sop_time(when)) {
        return SOP_INVALID_ARG;
    }
    verify->not_before = when;
    return SOP_OK;
}

sop_err
sop_op_verify_not_after(sop_op_verify *verify, sop_time when)
{
    if (!verify) {
        return SOP_INVALID_ARG;
    }
    if (verify->executed) {
        return SOP_OPERATION_ALREADY_EXECUTED;
    }
    if (!valid_sop_time(when)) {
        return SOP_INVALID_ARG;
    }
    verify->not_after = when;
    return SOP_OK;
}

sop_err
sop_op_verify_add_signers(sop_op_verify *verify, const sop_certs *signers)
{
    try {
        if (!verify || !signers) {
            return SOP_INVALID_ARG;
        }
        if (verify->executed) {
            return SOP_OPERATION_ALREADY_EXECUTED;
        }
        if (signers->ctx != verify->ctx) {
            return SOP_INVALID_ARG;
        }
        verify->signers.push_back(signers);
        certs_retain(signers);
        return SOP_OK;
    } catch (...) {
        return SOP_INTERNAL_ERROR;
    }
}

sop_err
sop_op_verify_detached_execute(sop_op_verify *     verify,
                               const sop_sigs *    sigs,
                               const uint8_t *     msg,
                               size_t              sz,
                               sop_verifications **out)
{
    try {
        if (!verify || !sigs || !out) {
            return SOP_INVALID_ARG;
        }
        if (verify->executed) {
            return SOP_OPERATION_ALREADY_EXECUTED;
        }
        *out = NULL;
        if (!msg && sz) {
            return SOP_INVALID_ARG;
        }
        if (!verify->ctx || !sigs->ctx || (verify->ctx != sigs->ctx)) {
            return SOP_INVALID_ARG;
        }
        if (sigs->bytes.empty()) {
            return SOP_BAD_DATA;
        }
        if (verify->signers.empty()) {
            log_msg(verify->ctx, SOP_LOG_WARNING, "No signers supplied for verification");
            return SOP_MISSING_ARG;
        }
        if (!validate_signatures_stream(sigs->bytes.data(), sigs->bytes.size())) {
            log_msg(verify->ctx, SOP_LOG_ERROR, "invalid detached signature input");
            return SOP_BAD_DATA;
        }
        uint64_t not_before = 0, not_after = 0;
        bool     has_not_before = false, has_not_after = false;
        if (!resolve_verification_window(
              verify, not_before, has_not_before, not_after, has_not_after)) {
            log_msg(verify->ctx, SOP_LOG_ERROR, "invalid verification time window");
            return SOP_INVALID_ARG;
        }
        RnpFfi ffi;
        if (!ffi.ok()) {
            return SOP_INTERNAL_ERROR;
        }
        if (!configure_verification_policy(ffi.get())) {
            return SOP_INTERNAL_ERROR;
        }
        if (rnp_set_timestamp(ffi.get(),
                              verification_reference_time(has_not_after, not_after))) {
            return SOP_INTERNAL_ERROR;
        }
        sop_err err = import_verify_signers(verify, ffi.get());
        if (err != SOP_OK) {
            return err;
        }
        verify->executed = true;
        static const uint8_t empty_msg[1] = {0};
        const uint8_t *      msgdata = msg ? msg : empty_msg;
        RnpInput             data_in;
        RnpInput             sig_in;
        if (rnp_input_from_memory(&data_in.in, msgdata, sz, true) ||
            rnp_input_from_memory(&sig_in.in, sigs->bytes.data(), sigs->bytes.size(), true)) {
            return SOP_INTERNAL_ERROR;
        }
        RnpOpVerify op;
        if (rnp_op_verify_detached_create(&op.op, ffi.get(), data_in.in, sig_in.in)) {
            log_msg(verify->ctx, SOP_LOG_ERROR, "failed to initialize verification");
            return SOP_BAD_DATA;
        }
        rnp_result_t ret = rnp_op_verify_execute(op.op);
        err = make_verifications(verify,
                                 ffi.get(),
                                 op.op,
                                 ret,
                                 not_before,
                                 has_not_before,
                                 not_after,
                                 has_not_after,
                                 false,
                                 out);
        return err;
    } catch (...) {
        return SOP_INTERNAL_ERROR;
    }
}

sop_err
sop_inlinesigned_from_bytes(sop_ctx *          sop,
                            const uint8_t *    data,
                            size_t             len,
                            sop_inlinesigned **out)
{
    try {
        if (!sop || !out) {
            return SOP_INVALID_ARG;
        }
        *out = NULL;
        if (!data && len) {
            return SOP_INVALID_ARG;
        }
        if (!data || !len) {
            return SOP_BAD_DATA;
        }
        bool is_csf = false;
        if (!validate_inlinesigned_stream(data, len, is_csf)) {
            return SOP_BAD_DATA;
        }
        std::unique_ptr<sop_inlinesigned> msg(new (std::nothrow) sop_inlinesigned());
        if (!msg) {
            return SOP_INTERNAL_ERROR;
        }
        msg->ctx = sop;
        msg->bytes.assign(data, data + len);
        *out = msg.release();
        return SOP_OK;
    } catch (...) {
        return SOP_INTERNAL_ERROR;
    }
}

void
sop_inlinesigned_free(sop_inlinesigned *inlinesigned)
{
    delete inlinesigned;
}

sop_err
sop_op_verify_inline_execute(sop_op_verify *         verify,
                             const sop_inlinesigned *msg,
                             sop_verifications **    verifications_out,
                             sop_buf **              msg_out)
{
    /* Verify the inline-signed message and expose both the extracted body
     * and the signature verification record. State is validated before the
     * operation is marked executed, so a second call is rejected. */
    try {
        if (!verify || !msg || !verifications_out || !msg_out) {
            return SOP_INVALID_ARG;
        }
        if (verify->executed) {
            return SOP_OPERATION_ALREADY_EXECUTED;
        }
        *verifications_out = NULL;
        *msg_out = NULL;
        if (!verify->ctx || !msg->ctx || (verify->ctx != msg->ctx)) {
            return SOP_INVALID_ARG;
        }
        if (msg->bytes.empty()) {
            return SOP_BAD_DATA;
        }
        if (verify->signers.empty()) {
            log_msg(verify->ctx, SOP_LOG_WARNING, "No signers supplied for verification");
            return SOP_MISSING_ARG;
        }
        bool is_csf = false;
        if (!validate_inlinesigned_stream(msg->bytes.data(), msg->bytes.size(), is_csf)) {
            log_msg(verify->ctx, SOP_LOG_ERROR, "invalid inline-signed message input");
            return SOP_BAD_DATA;
        }
        uint64_t not_before = 0, not_after = 0;
        bool     has_not_before = false, has_not_after = false;
        if (!resolve_verification_window(
              verify, not_before, has_not_before, not_after, has_not_after)) {
            log_msg(verify->ctx, SOP_LOG_ERROR, "invalid verification time window");
            return SOP_INVALID_ARG;
        }
        RnpFfi ffi;
        if (!ffi.ok()) {
            return SOP_INTERNAL_ERROR;
        }
        if (!configure_verification_policy(ffi.get())) {
            return SOP_INTERNAL_ERROR;
        }
        if (rnp_set_timestamp(ffi.get(),
                              verification_reference_time(has_not_after, not_after))) {
            return SOP_INTERNAL_ERROR;
        }
        sop_err err = import_verify_signers(verify, ffi.get());
        if (err != SOP_OK) {
            return err;
        }
        verify->executed = true;
        RnpInput in;
        if (rnp_input_from_memory(&in.in, msg->bytes.data(), msg->bytes.size(), true)) {
            return SOP_INTERNAL_ERROR;
        }
        RnpOutput out;
        if (rnp_output_to_memory(&out.out, 0)) {
            return SOP_INTERNAL_ERROR;
        }
        RnpOpVerify op;
        if (rnp_op_verify_create(&op.op, ffi.get(), in.in, out.out)) {
            log_msg(verify->ctx, SOP_LOG_ERROR, "failed to initialize verification");
            return SOP_BAD_DATA;
        }
        rnp_result_t       ret = rnp_op_verify_execute(op.op);
        sop_verifications *verifs = NULL;
        err = make_verifications(verify,
                                 ffi.get(),
                                 op.op,
                                 ret,
                                 not_before,
                                 has_not_before,
                                 not_after,
                                 has_not_after,
                                 is_csf,
                                 &verifs);
        if (err != SOP_OK) {
            return err;
        }
        std::unique_ptr<sop_verifications, void (*)(sop_verifications *)> verif_guard(
          verifs, sop_verifications_free);
        uint8_t *body = NULL;
        size_t   body_len = 0;
        if (rnp_output_memory_get_buf(out.out, &body, &body_len, false)) {
            return SOP_INTERNAL_ERROR;
        }
        std::unique_ptr<sop_buf> body_out(new (std::nothrow) sop_buf());
        if (!body_out) {
            return SOP_INTERNAL_ERROR;
        }
        if (body_len && body) {
            body_out->data.assign(body, body + body_len);
        }
        *verifications_out = verif_guard.release();
        *msg_out = body_out.release();
        return SOP_OK;
    } catch (...) {
        return SOP_INTERNAL_ERROR;
    }
}

sop_err
sop_op_validate_userid_new(sop_ctx *sop, sop_op_validate_userid **out)
{
    if (!sop || !out) {
        return SOP_INVALID_ARG;
    }
    *out = NULL;
    sop_op_validate_userid *validate = new (std::nothrow) sop_op_validate_userid();
    if (!validate) {
        return SOP_INTERNAL_ERROR;
    }
    validate->ctx = sop;
    validate->at = sop_time_now;
    *out = validate;
    return SOP_OK;
}

void
sop_op_validate_userid_free(sop_op_validate_userid *validate)
{
    if (validate) {
        for (const sop_certs *certs : validate->authorities) {
            certs_release(certs);
        }
        for (const sop_certs *certs : validate->targets) {
            certs_release(certs);
        }
        delete validate;
    }
}

static sop_err
validate_userid_add_certs(sop_op_validate_userid *        validate,
                          const sop_certs *               certs,
                          std::vector<const sop_certs *> &list)
{
    if (!validate || !certs) {
        return SOP_INVALID_ARG;
    }
    if (validate->executed) {
        return SOP_OPERATION_ALREADY_EXECUTED;
    }
    if (certs->ctx != validate->ctx) {
        return SOP_INVALID_ARG;
    }
    try {
        list.push_back(certs);
        certs_retain(certs);
        return SOP_OK;
    } catch (...) {
        return SOP_INTERNAL_ERROR;
    }
}

sop_err
sop_op_validate_userid_add_authority(sop_op_validate_userid *validate,
                                     const sop_certs *       authority)
{
    if (!validate) {
        return SOP_INVALID_ARG;
    }
    return validate_userid_add_certs(validate, authority, validate->authorities);
}

sop_err
sop_op_validate_userid_add_certs(sop_op_validate_userid *validate, const sop_certs *certs)
{
    if (!validate) {
        return SOP_INVALID_ARG;
    }
    return validate_userid_add_certs(validate, certs, validate->targets);
}

sop_err
sop_op_validate_userid_at(sop_op_validate_userid *validate, sop_time when)
{
    if (!validate) {
        return SOP_INVALID_ARG;
    }
    if (validate->executed) {
        return SOP_OPERATION_ALREADY_EXECUTED;
    }
    if ((when != sop_time_now) && (when < 0)) {
        return SOP_INVALID_ARG;
    }
    validate->at = when;
    return SOP_OK;
}

sop_err
sop_op_validate_userid_addr_spec_only(sop_op_validate_userid *validate, bool addr_spec_only)
{
    if (!validate) {
        return SOP_INVALID_ARG;
    }
    if (validate->executed) {
        return SOP_OPERATION_ALREADY_EXECUTED;
    }
    validate->addr_spec_only = addr_spec_only;
    return SOP_OK;
}

sop_err
sop_op_validate_userid_execute(sop_op_validate_userid *validate, const char *userid, bool *out)
{
    try {
        if (!validate || !userid || !out) {
            return SOP_INVALID_ARG;
        }
        if (validate->executed) {
            return SOP_OPERATION_ALREADY_EXECUTED;
        }
        *out = false;
        if (validate->authorities.empty()) {
            log_msg(validate->ctx, SOP_LOG_WARNING, "No authorities supplied for validation");
            return SOP_MISSING_ARG;
        }
        if (validate->targets.empty()) {
            log_msg(validate->ctx, SOP_LOG_WARNING, "No certificates supplied for validation");
            return SOP_MISSING_ARG;
        }
        uint64_t at = 0;
        bool     has_at = false;
        if (!resolve_sop_time(validate->at, at, has_at) || !has_at) {
            log_msg(validate->ctx, SOP_LOG_ERROR, "invalid validation time");
            return SOP_INVALID_ARG;
        }
        RnpFfi ffi;
        if (!ffi.ok()) {
            return SOP_INTERNAL_ERROR;
        }
        if (!configure_verification_policy(ffi.get())) {
            return SOP_INTERNAL_ERROR;
        }
        if (rnp_set_timestamp(ffi.get(), at)) {
            return SOP_INTERNAL_ERROR;
        }
        sop_err err = import_validate_inputs(validate, ffi.get());
        if (err != SOP_OK) {
            return err;
        }
        std::vector<std::string> authority_fprs;
        for (const sop_certs *certs : validate->authorities) {
            if (!collect_key_fprs(certs->ffi, true, authority_fprs)) {
                return SOP_INTERNAL_ERROR;
            }
        }
        std::vector<std::string> target_fprs;
        for (const sop_certs *certs : validate->targets) {
            if (!collect_key_fprs(certs->ffi, false, target_fprs)) {
                return SOP_INTERNAL_ERROR;
            }
        }
        if (authority_fprs.empty() || target_fprs.empty()) {
            return SOP_BAD_DATA;
        }
        validate->executed = true;
        RnpKeyList target_keys;
        for (const auto &fpr : target_fprs) {
            rnp_key_handle_t key = NULL;
            if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &key) || !key) {
                return SOP_INTERNAL_ERROR;
            }
            target_keys.add(key);
        }
        const std::string userid_str(userid);
        const size_t      target_count = target_keys.keys.size();
        std::vector<bool> matched(target_count, false);
        for (size_t i = 0; i < target_count; i++) {
            matched[i] = target_key_matches_userid(
              target_keys.keys[i], userid_str, validate->addr_spec_only, authority_fprs);
        }
        std::vector<size_t> parent(target_count);
        for (size_t i = 0; i < target_count; i++) {
            parent[i] = i;
        }
        auto find_root = [&](size_t i) {
            size_t root = i;
            while (parent[root] != root) {
                root = parent[root];
            }
            while (parent[i] != i) {
                size_t next = parent[i];
                parent[i] = root;
                i = next;
            }
            return root;
        };
        for (size_t i = 0; i < target_count; i++) {
            for (size_t j = i + 1; j < target_count; j++) {
                bool equivalent = false;
                if (!rnp_key_is_identity_equivalent(
                      target_keys.keys[i], target_keys.keys[j], &equivalent) &&
                    equivalent) {
                    size_t ri = find_root(i);
                    size_t rj = find_root(j);
                    if (ri != rj) {
                        parent[ri] = rj;
                    }
                }
            }
        }
        std::vector<bool> satisfied(target_count, false);
        for (size_t i = 0; i < target_count; i++) {
            if (!matched[i]) {
                continue;
            }
            size_t root = find_root(i);
            for (size_t j = 0; j < target_count; j++) {
                if (find_root(j) == root) {
                    satisfied[j] = true;
                }
            }
        }
        bool all_matched = true;
        for (bool ok : satisfied) {
            if (!ok) {
                all_matched = false;
                break;
            }
        }
        *out = all_matched;
        if (!all_matched) {
            log_msg(validate->ctx,
                    SOP_LOG_WARNING,
                    "Not all certificates have a matching valid user id");
        }
        return SOP_OK;
    } catch (...) {
        return SOP_INTERNAL_ERROR;
    }
}

} // extern "C"
