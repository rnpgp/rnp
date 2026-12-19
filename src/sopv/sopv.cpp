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

struct RnpSigHandle {
    rnp_signature_handle_t sig = NULL;
    ~RnpSigHandle()
    {
        if (sig) {
            rnp_signature_handle_destroy(sig);
        }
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
    const int64_t  era = (z >= 0 ? z : z - 146096) / 146097;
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
    for (char c : s) {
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
            if ((unsigned char) c < 0x20) {
                char buf[8];
                snprintf(buf, sizeof(buf), "\\u%04x", (unsigned char) c);
                res += buf;
            } else {
                res += c;
            }
            break;
        }
    }
    res += "\"";
    return res;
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
                      uint64_t                      not_before,
                      bool                          has_not_before,
                      uint64_t                      not_after,
                      bool                          has_not_after,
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
        char *type = NULL;
        if (rnp_signature_get_type(handle.sig, &type) || !type) {
            continue;
        }
        bool is_text = false;
        bool known = true;
        if (strcmp(type, "binary") == 0) {
            is_text = false;
        } else if (strcmp(type, "text") == 0) {
            is_text = true;
        } else {
            known = false;
        }
        rnp_buffer_destroy(type);
        if (!known) {
            continue;
        }
        RnpKey key;
        if (rnp_op_verify_signature_get_key(sig, &key.key)) {
            continue;
        }
        char *fpr = NULL;
        if (!key.key || rnp_key_get_fprint(key.key, &fpr) || !fpr) {
            continue;
        }
        std::string key_fpr(fpr);
        rnp_buffer_destroy(fpr);
        bool        is_sub = false;
        std::string primary_fpr = key_fpr;
        if (!rnp_key_is_sub(key.key, &is_sub) && is_sub) {
            char *pfpr = NULL;
            if (!rnp_key_get_primary_fprint(key.key, &pfpr) && pfpr) {
                primary_fpr = pfpr;
                rnp_buffer_destroy(pfpr);
            }
        }
        sop_verify_item item;
        item.create = create;
        item.is_text = is_text;
        item.key_fpr = key_fpr;
        item.primary_fpr = primary_fpr;
        out.push_back(item);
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
        out = (uint64_t)::time(NULL);
        has = true;
        return true;
    }
    if (t < 0) {
        return false;
    }
    out = (uint64_t) t;
    has = true;
    return true;
}

static bool
valid_sop_time(sop_time t)
{
    return (t == sop_time_none) || (t == sop_time_now) || (t >= 0);
}

static sop_err
make_verifications(sop_op_verify_st *  verify,
                   rnp_op_verify_t     op,
                   rnp_result_t        ret,
                   sop_verifications **out)
{
    *out = NULL;
    uint64_t not_before = 0, not_after = 0;
    bool     has_not_before = false, has_not_after = false;
    if (!resolve_sop_time(verify->not_before, not_before, has_not_before) ||
        !resolve_sop_time(verify->not_after, not_after, has_not_after)) {
        log_msg(verify->ctx, SOP_LOG_ERROR, "invalid verification time window");
        return SOP_INVALID_ARG;
    }
    std::vector<sop_verify_item> items;
    collect_verifications(op, not_before, has_not_before, not_after, has_not_after, items);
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
          std::string("librnp ") + rnp_version_string_full() + "\nsopv interface version: 1.1";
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
        RnpFfi ffi;
        if (!ffi.ok()) {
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
        err = make_verifications(verify, op.op, ret, out);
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
        RnpFfi ffi;
        if (!ffi.ok()) {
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
        err = make_verifications(verify, op.op, ret, &verifs);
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

} // extern "C"
