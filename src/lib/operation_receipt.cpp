/*
 * Copyright (c) 2026 Ribose Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "operation_receipt.hpp"

#include <cstdlib>
#include <cstring>
#include <nlohmann/json.hpp>
#include <rnp/rnp.h>
#include "crypto/mem.h"
#include "version.h"

namespace rnp {

Digest::Digest() = default;

void
Digest::reset()
{
    hash_.reset();
    bytes_ = 0;
    finished_ = false;
    sha256_.clear();
}

void
Digest::add(const void *buf, size_t len)
{
    if (finished_ || !len || !buf) {
        return;
    }
    if (!hash_) {
        hash_ = Hash::create(PGP_HASH_SHA256);
    }
    hash_->add(buf, len);
    bytes_ += len;
}

void
Digest::finish()
{
    if (finished_) {
        return;
    }
    if (!hash_) {
        hash_ = Hash::create(PGP_HASH_SHA256);
    }
    uint8_t digest[PGP_MAX_HASH_SIZE] = {};
    size_t  size = hash_->size();
    hash_->finish(digest);
    sha256_ = bin_to_hex(digest, size, HexFormat::Lowercase);
    finished_ = true;
}

std::string
OperationReceipt::canonical_json() const
{
    nlohmann::json j{
      {"schema", "rnp-operation-receipt"},
      {"schema_version", 1},
      {"rnp_version", rnp_version_string()},
      {"operation", operation},
      {"mode", mode},
      {"status", status},
      {"algorithm", algorithm},
      {"hash", hash},
      {"key_fingerprints", key_fingerprints},
      {"policy_profile", policy_profile},
      {"input_sha256", input_sha256},
      {"input_size", input_size},
      {"output_sha256", output_sha256},
      {"output_size", output_size},
      {"timestamps", {{"started", started}, {"finished", finished}}},
    };
    if (has_source) {
        j["source_sha256"] = source_sha256;
        j["source_size"] = source_size;
    }
    if (!aead.empty()) {
        j["aead"] = aead;
    }
    if (status == "failure" && !failure_reason.empty()) {
        j["failure_reason"] = failure_reason;
    }
    return j.dump();
}

namespace {

struct DigestSourceParam {
    pgp_source_t *inner{};
    Digest *      digest{};
};

bool
digest_source_read(pgp_source_t *src, void *buf, size_t len, size_t *read)
{
    auto *param = static_cast<DigestSourceParam *>(src->param);
    if (!param || !param->inner) {
        return false;
    }
    if (!param->inner->read(buf, len, read)) {
        return false;
    }
    if (*read) {
        param->digest->add(buf, *read);
    }
    return true;
}

rnp_result_t
digest_source_finish(pgp_source_t *src)
{
    auto *param = static_cast<DigestSourceParam *>(src->param);
    if (!param || !param->inner) {
        return RNP_SUCCESS;
    }
    return param->inner->finish();
}

void
digest_source_close(pgp_source_t *src)
{
    auto *param = static_cast<DigestSourceParam *>(src->param);
    if (param) {
        free(param);
        src->param = nullptr;
    }
}

struct DigestDestParam {
    pgp_dest_t *inner{};
    Digest *    digest{};
};

rnp_result_t
digest_dest_write(pgp_dest_t *dst, const void *buf, size_t len)
{
    auto *param = static_cast<DigestDestParam *>(dst->param);
    if (!param || !param->inner) {
        return RNP_ERROR_BAD_STATE;
    }
    param->digest->add(buf, len);
    dst_write(param->inner, buf, len);
    return param->inner->werr;
}

} // namespace

DigestSource::~DigestSource()
{
    close();
}

bool
DigestSource::wrap(pgp_source_t &inner, Digest &digest)
{
    close();
    if (!init_src_common(&src_, sizeof(DigestSourceParam))) {
        return false;
    }
    /* Do not read ahead: every byte read from the inner source is handed to
     * the digest exactly once, in stream order. */
    src_.cache->readahead = false;
    auto *param = static_cast<DigestSourceParam *>(src_.param);
    param->inner = &inner;
    param->digest = &digest;
    src_.raw_read = digest_source_read;
    src_.raw_finish = digest_source_finish;
    src_.raw_close = digest_source_close;
    src_.type = inner.type;
    src_.size = inner.size;
    src_.knownsize = inner.knownsize;
    active_ = true;
    return true;
}

pgp_source_t
DigestSource::take()
{
    pgp_source_t res = src_;
    memset(&src_, 0, sizeof(src_));
    active_ = false;
    return res;
}

void
DigestSource::close()
{
    if (!active_) {
        return;
    }
    src_.close();
    memset(&src_, 0, sizeof(src_));
    active_ = false;
}

DigestDest::~DigestDest()
{
    close();
}

bool
DigestDest::wrap(pgp_dest_t &inner, Digest &digest)
{
    close();
    if (!init_dst_common(&dst_, sizeof(DigestDestParam))) {
        return false;
    }
    auto *param = static_cast<DigestDestParam *>(dst_.param);
    param->inner = &inner;
    param->digest = &digest;
    dst_.write = digest_dest_write;
    dst_.type = inner.type;
    active_ = true;
    return true;
}

rnp_result_t
DigestDest::flush()
{
    if (!active_) {
        return RNP_SUCCESS;
    }
    dst_flush(&dst_);
    return dst_.werr;
}

void
DigestDest::close()
{
    if (!active_) {
        return;
    }
    dst_flush(&dst_);
    if (dst_.param) {
        free(dst_.param);
        dst_.param = nullptr;
    }
    dst_.write = nullptr;
    active_ = false;
}

} // namespace rnp
