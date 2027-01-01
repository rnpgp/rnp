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

#include <sys/stat.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "key_store_cache.h"
#include "kbx_blob.hpp"
#include "key.hpp"
#include "rekey/rnp_key_store.h"
#include "userid.hpp"
#include "signature.hpp"
#include "rawpacket.hpp"
#include "key_material.hpp"
#include "packet_metadata.hpp"
#include "crypto/hash.hpp"
#include "crypto/mem.h"
#include "crypto/backend_version.h"
#include "utils.h"
#include "file-utils.h"
#include "env-utils.h"
#include "version.h"
#include "logging.h"

#include <librepgp/stream-common.h>
#include <librepgp/stream-key.h>
#include <librepgp/stream-packet.h>
#include <librepgp/stream-sig.h>
#include "sig_subpacket.hpp"

namespace rnp {

/* Access to the private structural members of Key and UserID for the cache
 * serializer. Only public key packets, user IDs, signature packets and their
 * index relationships are read or written; validity and trust projections are
 * never serialized. */
struct KeyStoreCacheAccess {
    static const pgp_key_pkt_t &
    pkt(const Key &key)
    {
        return key.pkt_;
    }

    static void
    set_pkt(Key &key, pgp_key_pkt_t &&pkt)
    {
        key.pkt_ = std::move(pkt);
    }

    static void
    build_projections(Key &key)
    {
        key.rawpkt_ = RawPacket(key.pkt_);
        key.refresh_packet_projections();
    }

    static const SignatureMap &
    sigs_map(const Key &key)
    {
        return key.sigs_map_;
    }

    static const pgp::SigIDs &
    sigs(const Key &key)
    {
        return key.sigs_;
    }

    static const pgp::SigIDs &
    keysigs(const Key &key)
    {
        return key.keysigs_;
    }

    static const std::vector<UserID> &
    uids(const Key &key)
    {
        return key.uids_;
    }

    static bool
    has_primary_fp(const Key &key)
    {
        return key.primary_fp_set_;
    }

    static const pgp::Fingerprint &
    primary_fp(const Key &key)
    {
        return key.primary_fp_;
    }

    static const pgp::Fingerprints &
    subkey_fps(const Key &key)
    {
        return key.subkey_fps_;
    }

    static const pgp::SigIDs &
    uid_sigs(const UserID &uid)
    {
        return uid.sigs_;
    }

    static SignatureMap &
    sigs_map(Key &key)
    {
        return key.sigs_map_;
    }

    static pgp::SigIDs &
    sigs(Key &key)
    {
        return key.sigs_;
    }

    static pgp::SigIDs &
    keysigs(Key &key)
    {
        return key.keysigs_;
    }

    static std::vector<UserID> &
    uids(Key &key)
    {
        return key.uids_;
    }

    static pgp::Fingerprint &
    primary_fp(Key &key)
    {
        return key.primary_fp_;
    }

    static bool &
    primary_fp_set(Key &key)
    {
        return key.primary_fp_set_;
    }

    static pgp::Fingerprints &
    subkey_fps(Key &key)
    {
        return key.subkey_fps_;
    }

    static pgp::SigIDs &
    uid_sigs(UserID &uid)
    {
        return uid.sigs_;
    }
};

namespace {

const char     CACHE_MAGIC[8] = {'R', 'N', 'P', 'K', 'C', 'A', 'C', 'H'};
const uint32_t CACHE_FORMAT_VERSION = 2;
const uint8_t  CACHE_FLAG_PUBLIC_ONLY = 1;
const size_t   CACHE_MAX_FILE_SIZE = (size_t) 1024 * 1024 * 1024;
const size_t   CACHE_HASH_SIZE = 32;

/* Version of the validation section inside the cache payload. Bump whenever the
 * serialized validation data or its in-memory semantics change; the librnp
 * version in the cache header already invalidates caches across builds. */
const uint32_t VALIDATION_FORMAT_VERSION = 1;
const size_t   SIG_ID_SIZE = 20; /* pgp::SigID is a 20-byte array */

std::atomic<uint64_t> g_hits(0);
std::atomic<uint64_t> g_misses(0);
std::atomic<uint64_t> g_writes(0);
std::atomic<uint64_t> g_rejected(0);
std::atomic<uint64_t> g_validation_hits(0);
std::atomic<uint64_t> g_validation_misses(0);
std::atomic<uint64_t> g_validation_writes(0);
std::atomic<uint64_t> g_validation_rejected(0);
std::atomic<uint64_t> g_validation_signatures(0);

uint32_t
cache_features()
{
    uint32_t features = 0;
#if defined(ENABLE_CRYPTO_REFRESH)
    features |= 1u << 0;
#endif
#if defined(ENABLE_PQC)
    features |= 1u << 1;
#endif
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    features |= 1u << 2;
#endif
#if defined(ENABLE_SM2)
    features |= 1u << 3;
#endif
#if defined(RNP_FIPS_MODE)
    features |= 1u << 4;
#endif
    return features;
}

const char *
cache_version()
{
    return RNP_VERSION_STRING_FULL;
}

std::string
cache_backend()
{
    auto        fips = fips_provider_status();
    std::string res = std::string(RNP_BACKEND) + "/" + RNP_BACKEND_VERSION;
    /* Runtime FIPS provider state changes which algorithms and operations are
     * allowed, so caches written under a different provider state must not be
     * reused. */
    res += "/fips=" + std::string(fips.available ? "1" : "0") +
           std::string(fips.active ? "1" : "0");
    return res;
}

class Writer {
    std::vector<uint8_t> buf_;
    bool                 ok_ = true;

  public:
    bool
    ok() const
    {
        return ok_;
    }

    const std::vector<uint8_t> &
    data() const
    {
        return buf_;
    }

    void
    u8(uint8_t val)
    {
        buf_.push_back(val);
    }

    void
    u32(uint32_t val)
    {
        buf_.push_back((uint8_t)(val >> 24));
        buf_.push_back((uint8_t)(val >> 16));
        buf_.push_back((uint8_t)(val >> 8));
        buf_.push_back((uint8_t) val);
    }

    void
    u64(uint64_t val)
    {
        u32((uint32_t)(val >> 32));
        u32((uint32_t) val);
    }

    void
    bytes(const void *data, size_t size)
    {
        if (!size) {
            return;
        }
        const uint8_t *ptr = static_cast<const uint8_t *>(data);
        buf_.insert(buf_.end(), ptr, ptr + size);
    }

    void
    vec(const uint8_t *data, size_t size)
    {
        if (size > (std::numeric_limits<uint32_t>::max)()) {
            ok_ = false;
            return;
        }
        u32((uint32_t) size);
        bytes(data, size);
    }

    void
    vec(const std::vector<uint8_t> &val)
    {
        vec(val.data(), val.size());
    }

    void
    str(const std::string &val)
    {
        vec(reinterpret_cast<const uint8_t *>(val.data()), val.size());
    }
};

class Reader {
    const uint8_t *data_;
    size_t         size_;
    size_t         pos_ = 0;
    bool           ok_ = true;

    bool
    need(size_t len)
    {
        if (!ok_ || (len > size_ - pos_)) {
            ok_ = false;
            return false;
        }
        return true;
    }

  public:
    Reader(const uint8_t *data, size_t size) : data_(data), size_(size)
    {
    }

    bool
    ok() const
    {
        return ok_;
    }

    size_t
    left() const
    {
        return ok_ ? (size_ - pos_) : 0;
    }

    const uint8_t *
    cur() const
    {
        return data_ + pos_;
    }

    bool
    u8(uint8_t &val)
    {
        if (!need(1)) {
            return false;
        }
        val = data_[pos_++];
        return true;
    }

    bool
    u32(uint32_t &val)
    {
        if (!need(4)) {
            return false;
        }
        val = ((uint32_t) data_[pos_] << 24) | ((uint32_t) data_[pos_ + 1] << 16) |
              ((uint32_t) data_[pos_ + 2] << 8) | (uint32_t) data_[pos_ + 3];
        pos_ += 4;
        return true;
    }

    bool
    u64(uint64_t &val)
    {
        uint32_t hi = 0;
        uint32_t lo = 0;
        if (!u32(hi) || !u32(lo)) {
            return false;
        }
        val = ((uint64_t) hi << 32) | lo;
        return true;
    }

    bool
    bytes(void *out, size_t len)
    {
        if (!need(len)) {
            return false;
        }
        if (len) {
            memcpy(out, data_ + pos_, len);
        }
        pos_ += len;
        return true;
    }

    bool
    vec(std::vector<uint8_t> &out)
    {
        uint32_t len = 0;
        if (!u32(len) || !need(len)) {
            return false;
        }
        out.assign(data_ + pos_, data_ + pos_ + len);
        pos_ += len;
        return true;
    }

    bool
    str(std::string &out)
    {
        uint32_t len = 0;
        if (!u32(len) || !need(len)) {
            return false;
        }
        out.assign(reinterpret_cast<const char *>(data_ + pos_), len);
        pos_ += len;
        return true;
    }
};

bool
sha256(const void *data, size_t size, uint8_t out[CACHE_HASH_SIZE])
{
    try {
        auto hash = Hash::create(PGP_HASH_SHA256);
        hash->add(data, size);
        if (hash->size() != CACHE_HASH_SIZE) {
            return false;
        }
        hash->finish(out);
        return true;
    } catch (const std::exception &) {
        return false;
    }
}

bool
lstat_regular_file(const std::string &path, struct stat *out = nullptr)
{
#ifndef _WIN32
    struct stat st = {};
    if (lstat(path.c_str(), &st) != 0) {
        return false;
    }
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        return false;
    }
#else
    struct stat st = {};
    if (rnp_stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
#endif
    if (out) {
        *out = st;
    }
    return true;
}

bool
cache_permissions_ok(const struct stat &cache_st, const struct stat &keyring_st)
{
#ifdef _WIN32
    (void) cache_st;
    (void) keyring_st;
    return true;
#else
    if (cache_st.st_mode & (S_IWGRP | S_IWOTH)) {
        return false;
    }
    return cache_st.st_uid == keyring_st.st_uid;
#endif
}

bool
read_cache_file(const std::string &   path,
                const struct stat &   keyring_st,
                std::vector<uint8_t> &out,
                bool &                rejected)
{
    rejected = false;
    out.clear();
#ifndef _WIN32
    struct stat st = {};
    if (lstat(path.c_str(), &st) != 0) {
        return false;
    }
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode) || !cache_permissions_ok(st, keyring_st)) {
        rejected = true;
        return false;
    }
    int flags = O_RDONLY;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = rnp_open(path.c_str(), flags, 0);
    if (fd < 0) {
        rejected = true;
        return false;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || !cache_permissions_ok(st, keyring_st)) {
        close(fd);
        rejected = true;
        return false;
    }
    uint8_t buf[65536];
    bool    ok = true;
    while (true) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        if (n == 0) {
            break;
        }
        if (out.size() + (size_t) n > CACHE_MAX_FILE_SIZE) {
            ok = false;
            break;
        }
        out.insert(out.end(), buf, buf + n);
    }
    close(fd);
    return ok;
#else
    struct stat st = {};
    if (rnp_stat(path.c_str(), &st) != 0) {
        return false;
    }
    if (!S_ISREG(st.st_mode) || !cache_permissions_ok(st, keyring_st)) {
        rejected = true;
        return false;
    }
    FILE *fp = rnp_fopen(path.c_str(), "rb");
    if (!fp) {
        rejected = true;
        return false;
    }
    uint8_t buf[65536];
    size_t  n = 0;
    bool    ok = true;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        if (out.size() + n > CACHE_MAX_FILE_SIZE) {
            ok = false;
            break;
        }
        out.insert(out.end(), buf, buf + n);
    }
    if (ferror(fp)) {
        ok = false;
    }
    fclose(fp);
    return ok;
#endif
}

bool
hash_file(const std::string &path, uint8_t out[CACHE_HASH_SIZE], uint64_t &size)
{
    FILE *fp = rnp_fopen(path.c_str(), "rb");
    if (!fp) {
        return false;
    }
    try {
        auto hash = Hash::create(PGP_HASH_SHA256);
        if (!hash || hash->size() != CACHE_HASH_SIZE) {
            fclose(fp);
            return false;
        }
        uint8_t buf[65536];
        size_t  n = 0;
        size = 0;
        bool ok = true;
        while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
            hash->add(buf, n);
            size += n;
        }
        if (ferror(fp)) {
            ok = false;
        }
        fclose(fp);
        fp = nullptr;
        if (!ok) {
            return false;
        }
        hash->finish(out);
        return true;
    } catch (const std::exception &) {
        if (fp) {
            fclose(fp);
        }
        return false;
    }
}

void
write_fp(Writer &w, const pgp::Fingerprint &fp)
{
    w.vec(fp.vec());
}

bool
read_fp(Reader &r, pgp::Fingerprint &fp)
{
    std::vector<uint8_t> buf;
    if (!r.vec(buf) || !pgp::Fingerprint::size_valid(buf.size())) {
        return false;
    }
    fp = pgp::Fingerprint(buf.data(), buf.size());
    return true;
}

void
update_horizon(uint64_t &horizon, uint64_t eval_time, uint64_t transition)
{
    if ((transition > eval_time) && (transition < horizon)) {
        horizon = transition;
    }
}

bool
profile_digest(const SecurityProfile &profile, uint8_t out[CACHE_HASH_SIZE])
{
    Writer            w;
    static const char domain[] = "RNP-SECURITY-PROFILE";
    w.bytes(domain, sizeof(domain) - 1);
    w.u32(1);
    w.u8((uint8_t) profile.default_verdict());
    w.u8((uint8_t) profile.evaluation_time_mode());
    const bool has_preset = profile.has_preset();
    w.u8(has_preset ? 1 : 0);
    if (has_preset) {
        const char *preset = profile.preset_name();
        w.str(preset ? preset : "");
    }
    const auto &rules = profile.rules();
    if (rules.size() > (std::numeric_limits<uint32_t>::max)()) {
        return false;
    }
    w.u32((uint32_t) rules.size());
    for (const auto &rule : rules) {
        w.u8((uint8_t) rule.type);
        w.u32((uint32_t) rule.feature);
        w.u8((uint8_t) rule.level);
        w.u8((uint8_t) rule.verdict);
        w.u64(rule.from);
        w.u64(rule.until);
        w.u8(rule.override ? 1 : 0);
        w.u8((uint8_t) rule.action);
        w.u32(rule.min_bits);
        w.u32(rule.max_bits);
        w.u32(rule.bits_lt);
        w.u32(rule.bits_gt);
        w.u32(rule.min_strength);
        w.u32(rule.max_strength);
        w.u32((uint32_t) rule.curve);
        w.u8(rule.key_version);
        w.u8(rule.pqc_category);
        w.u8((uint8_t) rule.pqc_class);
        w.u8((uint8_t) rule.usage);
        w.u8((uint8_t) rule.key_usage);
        w.u8((uint8_t) rule.integrity);
        w.u8(rule.seipd_version);
        w.u8(rule.s2k_type);
        w.u64(rule.min_s2k_iterations);
        w.u64(rule.max_s2k_iterations);
        w.u64(rule.created_before);
        w.u64(rule.created_after);
        w.u8((uint8_t) rule.origin);
        w.str(rule.source);
    }
    return w.ok() && sha256(w.data().data(), w.data().size(), out);
}

/* Earliest time after `eval_time` at which a validation result computed for the
 * public keyring could change. Covers signature creation/expiration checks,
 * key expiration, user ID expiration and policy rule time windows. Results are
 * only restored while the current time is inside [eval_time, horizon). */
uint64_t
validation_horizon(const KeyStore &store, const SecurityProfile &profile, uint64_t eval_time)
{
    uint64_t horizon = (std::numeric_limits<uint64_t>::max)();
    for (const auto &rule : profile.rules()) {
        if (rule.from) {
            update_horizon(horizon, eval_time, rule.from);
        }
        if (rule.until) {
            update_horizon(horizon, eval_time, rule.until);
        }
    }
    auto update_create_expiry = [&](uint64_t create, uint64_t expiry) {
        update_horizon(horizon, eval_time, create);
        if (create && expiry) {
            /* Signature::expired() and expired_with() use a 64-bit time. */
            update_horizon(horizon, eval_time, create + expiry + 1);
            /* validate_sig() truncates the current time and the sum to 32 bits;
             * mirror the transition of that comparison as well. */
            const uint32_t sum32 = (uint32_t)((uint32_t) create + (uint32_t) expiry);
            if ((uint32_t) eval_time <= sum32) {
                update_horizon(horizon, eval_time, (uint64_t) sum32 + 1);
            }
        }
    };
    for (const auto &key : store.keys) {
        const uint64_t creation = key.creation();
        for (const auto &sigid : KeyStoreCacheAccess::sigs(key)) {
            auto &         sig = key.get_sig(sigid);
            const uint64_t keyexpiry = sig.sig.key_expiration();
            if (!sig.is_revocation()) {
                update_create_expiry(sig.sig.creation(), sig.sig.expiration());
            }
            /* A signing subkey binding may carry an embedded Primary Key Binding
             * signature (type PGP_SIG_PRIMARY) whose creation and expiration take
             * part in validating the binding; it is an ordinary signature for the
             * time checks in validate_sig(). */
            for (const auto &subpkt : sig.sig.subpkts) {
                if (!subpkt || (subpkt->raw_type() !=
                                (uint8_t) pgp::pkt::sigsub::Type::EmbeddedSignature)) {
                    continue;
                }
                auto *emb =
                  dynamic_cast<const pgp::pkt::sigsub::EmbeddedSignature *>(subpkt.get());
                if (!emb || !emb->signature() ||
                    (emb->signature()->type() != PGP_SIG_PRIMARY)) {
                    continue;
                }
                update_create_expiry(emb->signature()->creation(),
                                     emb->signature()->expiration());
            }
            if (keyexpiry) {
                update_horizon(horizon, eval_time, creation + keyexpiry + 1);
            }
        }
    }
    return horizon;
}

bool
known_sig_error(uint32_t err)
{
    switch (err) {
    case RNP_ERROR_SIG_ERROR:
    case RNP_ERROR_SIG_PARSE_ERROR:
    case RNP_ERROR_SIG_SIGNER_UNTRUSTED:
    case RNP_ERROR_SIG_PUB_ALG_MISMATCH:
    case RNP_ERROR_SIG_WEAK_HASH:
    case RNP_ERROR_SIG_HASH_ALG_MISMATCH:
    case RNP_ERROR_SIG_LBITS_MISMATCH:
    case RNP_ERROR_SIG_FROM_FUTURE:
    case RNP_ERROR_SIG_EXPIRED:
    case RNP_ERROR_SIG_OLDER_KEY:
    case RNP_ERROR_SIG_EXPIRED_KEY:
    case RNP_ERROR_SIG_FP_MISMATCH:
    case RNP_ERROR_SIG_UNKNOWN_NOTATION:
    case RNP_ERROR_SIG_NOT_DOCUMENT:
    case RNP_ERROR_SIG_NO_SIGNER_ID:
    case RNP_ERROR_SIG_NO_SIGNER_KEY:
    case RNP_ERROR_SIG_NO_HASH_CTX:
    case RNP_ERROR_SIG_WRONG_KEY_SIG:
    case RNP_ERROR_SIG_UID_MISSING:
    case RNP_ERROR_SIG_WRONG_BINDING:
    case RNP_ERROR_SIG_WRONG_DIRECT:
    case RNP_ERROR_SIG_WRONG_REV:
    case RNP_ERROR_SIG_UNSUPPORTED:
    case RNP_ERROR_SIG_NO_PRIMARY_BINDING:
    case RNP_ERROR_SIG_BINDING_PARSE:
    case RNP_ERROR_SIG_WRONG_BIND_TYPE:
    case RNP_ERROR_SIG_INVALID_BINDING:
    case RNP_ERROR_SIG_UNUSABLE_KEY:
    case RNP_ERROR_SIG_UNHANDLED_CRITICAL:
    case RNP_ERROR_SIG_WRONG_SIGNER:
    case RNP_ERROR_DEPRECATED_ALGORITHM:
    case RNP_ERROR_BAD_FORMAT:
    case RNP_ERROR_SIGNATURE_INVALID:
        return true;
    default:
        return false;
    }
}

struct SigValidation {
    pgp::SigID                   sigid{};
    std::vector<int>             errors;
    std::vector<SecurityFinding> findings;
};

struct KeyValidation {
    pgp::Fingerprint           fp;
    std::vector<SigValidation> sigs;
};

bool
has_validity_error(const SigValidity &validity, int err)
{
    for (int item : validity.errors()) {
        if (item == err) {
            return true;
        }
    }
    return false;
}

void
write_finding(Writer &w, const SecurityFinding &f)
{
    w.u8((uint8_t) f.type);
    w.u32((uint32_t) f.feature);
    w.str(f.algorithm);
    w.u8((uint8_t) f.action);
    w.u8((uint8_t) f.usage);
    w.u64(f.created);
    w.u8((uint8_t) f.verdict);
    w.u8(f.matched ? 1 : 0);
    w.u8(f.override_rule ? 1 : 0);
    w.u8((uint8_t) f.rule_action);
    w.u64(f.rule_from);
    w.u64(f.rule_until);
    w.u8((uint8_t) f.origin);
    w.str(f.source);
    w.str(f.rule);
    w.str(f.subject);
}

bool
read_finding(Reader &r, SecurityFinding &f)
{
    uint8_t  type = 0;
    uint32_t feature = 0;
    uint8_t  action = 0;
    uint8_t  usage = 0;
    uint8_t  verdict = 0;
    uint8_t  matched = 0;
    uint8_t  override_rule = 0;
    uint8_t  rule_action = 0;
    uint8_t  origin = 0;
    if (!r.u8(type) || !r.u32(feature) || !r.str(f.algorithm) || !r.u8(action) ||
        !r.u8(usage) || !r.u64(f.created) || !r.u8(verdict) || !r.u8(matched) ||
        !r.u8(override_rule) || !r.u8(rule_action) || !r.u64(f.rule_from) ||
        !r.u64(f.rule_until) || !r.u8(origin) || !r.str(f.source) || !r.str(f.rule) ||
        !r.str(f.subject)) {
        return false;
    }
    if ((type > (uint8_t) FeatureType::Any) ||
        (action > (uint8_t) SecurityAction::GenerateKey) ||
        (usage > (uint8_t) SecurityUsage::RandomBitGeneration) ||
        (verdict > (uint8_t) SecurityVerdict::Deny) || (matched > 1) || (override_rule > 1) ||
        (rule_action > (uint8_t) SecurityAction::GenerateKey) ||
        (origin > (uint8_t) RuleOrigin::System)) {
        return false;
    }
    f.type = (FeatureType) type;
    f.feature = (int) feature;
    f.action = (SecurityAction) action;
    f.usage = (SecurityUsage) usage;
    f.verdict = (SecurityVerdict) verdict;
    f.matched = matched != 0;
    f.override_rule = override_rule != 0;
    f.rule_action = (SecurityAction) rule_action;
    f.origin = (RuleOrigin) origin;
    return true;
}

std::string
bytes_key(const uint8_t *data, size_t size)
{
    return std::string(reinterpret_cast<const char *>(data), size);
}

bool
signer_available(const pgp::pkt::Signature &            sig,
                 const std::unordered_set<std::string> &fps,
                 const std::unordered_set<std::string> &kids)
{
    if (sig.has_keyfp()) {
        if (!sig.issuer_fp_version_matches()) {
            return false;
        }
        const auto fp = sig.keyfp();
        return fps.count(bytes_key(fp.data(), fp.size())) != 0;
    }
    if (sig.has_keyid()) {
        const auto kid = sig.keyid();
        return kids.count(bytes_key(kid.data(), kid.size())) != 0;
    }
    return false;
}

/* Build the validation section for the store. Returns false when there is
 * nothing to cache or the section could not be serialized; the parse cache is
 * still written in that case. */
bool
write_validation_section(Writer &w, const KeyStore &store, uint64_t eval_time)
{
    uint8_t digest[CACHE_HASH_SIZE] = {};
    if (!profile_digest(store.secctx.profile, digest)) {
        return false;
    }
    std::unordered_set<std::string> fps;
    std::unordered_set<std::string> kids;
    for (const auto &key : store.keys) {
        const auto &fp = key.fp().vec();
        fps.emplace(bytes_key(fp.data(), fp.size()));
        const auto &kid = key.keyid();
        kids.emplace(bytes_key(kid.data(), kid.size()));
    }
    std::vector<KeyValidation> entries;
    for (const auto &key : store.keys) {
        KeyValidation kv;
        kv.fp = key.fp();
        const auto &sigs_map = KeyStoreCacheAccess::sigs_map(key);
        for (const auto &sigid : KeyStoreCacheAccess::sigs(key)) {
            auto it = sigs_map.find(sigid);
            if (it == sigs_map.end()) {
                continue;
            }
            const Signature &sig = it->second;
            if (!sig.validity.validated()) {
                continue;
            }
            /* Results that depend on an external signer key (or on a missing
             * signer) are never cached: they must be recomputed when the signer
             * becomes available. */
            if (has_validity_error(sig.validity, RNP_ERROR_SIG_NO_SIGNER_KEY) ||
                !signer_available(sig.sig, fps, kids)) {
                continue;
            }
            bool known_errors = true;
            for (int err : sig.validity.errors()) {
                if (!known_sig_error((uint32_t) err)) {
                    known_errors = false;
                    break;
                }
            }
            if (!known_errors) {
                continue;
            }
            SigValidation sv;
            sv.sigid = sigid;
            sv.errors = sig.validity.errors();
            sv.findings = sig.validity.findings();
            kv.sigs.push_back(std::move(sv));
        }
        if (!kv.sigs.empty()) {
            entries.push_back(std::move(kv));
        }
    }
    if (entries.empty()) {
        return false;
    }
    const uint64_t horizon = validation_horizon(store, store.secctx.profile, eval_time);
    if (horizon <= eval_time) {
        return false;
    }
    Writer vw;
    vw.u32(VALIDATION_FORMAT_VERSION);
    vw.bytes(digest, sizeof(digest));
    vw.u64(eval_time);
    vw.u64(horizon);
    if (entries.size() > (std::numeric_limits<uint32_t>::max)()) {
        return false;
    }
    vw.u32((uint32_t) entries.size());
    for (const auto &kv : entries) {
        write_fp(vw, kv.fp);
        if (kv.sigs.size() > (std::numeric_limits<uint32_t>::max)()) {
            return false;
        }
        vw.u32((uint32_t) kv.sigs.size());
        for (const auto &sv : kv.sigs) {
            static_assert(sizeof(sv.sigid) == SIG_ID_SIZE, "unexpected SigID size");
            vw.bytes(sv.sigid.data(), SIG_ID_SIZE);
            vw.u32((uint32_t) sv.errors.size());
            for (int err : sv.errors) {
                vw.u32((uint32_t) err);
            }
            vw.u32((uint32_t) sv.findings.size());
            for (const auto &finding : sv.findings) {
                write_finding(vw, finding);
            }
        }
    }
    if (!vw.ok()) {
        return false;
    }
    w.bytes(vw.data().data(), vw.data().size());
    return w.ok();
}

/* Parse and apply a validation section. Structural or compatibility failures
 * are counted and leave every signature unvalidated so the normal validation
 * path runs; they never make a partial cache result visible. */
void
read_validation_section(Reader &r, KeyStore &store, bool &restored)
{
    restored = false;
    uint32_t val_version = 0;
    uint8_t  profile_hash[CACHE_HASH_SIZE] = {};
    uint64_t eval_time = 0;
    uint64_t valid_until = 0;
    if (!r.u32(val_version) || (val_version != VALIDATION_FORMAT_VERSION) ||
        !r.bytes(profile_hash, sizeof(profile_hash)) || !r.u64(eval_time) ||
        !r.u64(valid_until) || (valid_until <= eval_time)) {
        g_validation_rejected.fetch_add(1);
        g_validation_misses.fetch_add(1);
        return;
    }
    uint8_t expected[CACHE_HASH_SIZE] = {};
    if (!profile_digest(store.secctx.profile, expected)) {
        g_validation_rejected.fetch_add(1);
        g_validation_misses.fetch_add(1);
        return;
    }
    if (memcmp(profile_hash, expected, sizeof(expected)) != 0) {
        g_validation_misses.fetch_add(1);
        return;
    }
    const uint64_t now = store.secctx.time();
    if ((now < eval_time) || (now >= valid_until)) {
        g_validation_misses.fetch_add(1);
        return;
    }
    const uint64_t horizon = validation_horizon(store, store.secctx.profile, eval_time);
    if (now >= horizon) {
        g_validation_misses.fetch_add(1);
        return;
    }

    bool                       rejected = false;
    std::vector<KeyValidation> entries;
    uint32_t                   key_count = 0;
    if (!r.u32(key_count) || (key_count > r.left())) {
        rejected = true;
    }
    std::unordered_set<pgp::Fingerprint> seen_keys;
    for (uint32_t idx = 0; !rejected && (idx < key_count); idx++) {
        KeyValidation kv;
        if (!read_fp(r, kv.fp) || (store.keybyfp.find(kv.fp) == store.keybyfp.end()) ||
            !seen_keys.insert(kv.fp).second) {
            rejected = true;
            break;
        }
        uint32_t sig_count = 0;
        if (!r.u32(sig_count) || (sig_count > r.left())) {
            rejected = true;
            break;
        }
        std::vector<pgp::SigID> seen_sigs;
        for (uint32_t sidx = 0; !rejected && (sidx < sig_count); sidx++) {
            uint8_t idbytes[SIG_ID_SIZE] = {};
            if (!r.bytes(idbytes, sizeof(idbytes))) {
                rejected = true;
                break;
            }
            SigValidation sv;
            memcpy(sv.sigid.data(), idbytes, SIG_ID_SIZE);
            const Key *key = store.get_key(kv.fp);
            if (!key || !key->has_sig(sv.sigid) ||
                (std::find(seen_sigs.begin(), seen_sigs.end(), sv.sigid) != seen_sigs.end())) {
                rejected = true;
                break;
            }
            seen_sigs.push_back(sv.sigid);
            uint32_t err_count = 0;
            if (!r.u32(err_count) || (err_count > 1024) || (err_count > r.left() / 4)) {
                rejected = true;
                break;
            }
            for (uint32_t eidx = 0; eidx < err_count; eidx++) {
                uint32_t err = 0;
                if (!r.u32(err) || !known_sig_error(err)) {
                    rejected = true;
                    break;
                }
                sv.errors.push_back((int) err);
            }
            uint32_t finding_count = 0;
            if (rejected || !r.u32(finding_count) || (finding_count > 1024) ||
                (finding_count > r.left())) {
                rejected = true;
                break;
            }
            for (uint32_t fidx = 0; fidx < finding_count; fidx++) {
                SecurityFinding finding;
                if (!read_finding(r, finding)) {
                    rejected = true;
                    break;
                }
                sv.findings.push_back(std::move(finding));
            }
            if (!rejected) {
                kv.sigs.push_back(std::move(sv));
            }
        }
        if (!rejected) {
            entries.push_back(std::move(kv));
        }
    }
    if (!rejected && (r.left() != 0)) {
        rejected = true;
    }
    if (rejected) {
        g_validation_rejected.fetch_add(1);
        g_validation_misses.fetch_add(1);
        return;
    }
    uint64_t applied = 0;
    for (auto &kv : entries) {
        Key *key = store.get_key(kv.fp);
        if (!key) {
            g_validation_rejected.fetch_add(1);
            g_validation_misses.fetch_add(1);
            return;
        }
        for (auto &sv : kv.sigs) {
            auto &sig = key->get_sig(sv.sigid);
            sig.validity.restore(std::move(sv.errors), std::move(sv.findings));
            applied++;
        }
    }
    g_validation_hits.fetch_add(1);
    g_validation_signatures.fetch_add(applied);
    restored = true;
}

bool
is_public_key_tag(pgp_pkt_type_t tag)
{
    return (tag == PGP_PKT_PUBLIC_KEY) || (tag == PGP_PKT_PUBLIC_SUBKEY);
}

bool
can_cache_key(const Key &key)
{
    if (key.format != KeyFormat::GPG) {
        return false;
    }
    if (!key.raw_extras().empty()) {
        return false;
    }
    if (key.is_secret() || key.has_secret()) {
        return false;
    }
    const pgp_key_pkt_t &pkt = key.pkt();
    if (!is_public_key_tag(pkt.tag) || is_secret_key_pkt(pkt.tag)) {
        return false;
    }
    if (!pkt.sec_data.empty() || pkt.sec_protection.s2k.usage != PGP_S2KU_NONE ||
        pkt.v5_s2k_len || pkt.v5_sec_len) {
        return false;
    }
    if (!pkt.material || pkt.material->secret()) {
        return false;
    }
    if (pkt.pub_data.empty()) {
        return false;
    }
    if (pkt.alg == PGP_PKA_NOTHING) {
        return false;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if ((pkt.alg == PGP_PKA_PERSISTENT_SYMMETRIC) ||
        (pkt.tag == PGP_PKT_PERSISTENT_SYMMETRIC_KEY)) {
        return false;
    }
#endif
    if (key.external() || key.has_pkcs11()) {
        return false;
    }
    const auto &sigs_map = KeyStoreCacheAccess::sigs_map(key);
    const auto &uids = KeyStoreCacheAccess::uids(key);
    for (const auto &uid : uids) {
        if ((uid.pkt.tag != PGP_PKT_USER_ID) && (uid.pkt.tag != PGP_PKT_USER_ATTR)) {
            return false;
        }
    }
    for (const auto &sigid : KeyStoreCacheAccess::sigs(key)) {
        auto it = sigs_map.find(sigid);
        if (it == sigs_map.end()) {
            return false;
        }
        const auto &sig = it->second;
        if ((sig.uid != UserID::None) && (sig.uid >= uids.size())) {
            return false;
        }
        if (sig.raw.tag() != PGP_PKT_SIGNATURE) {
            return false;
        }
        if (sig.sig.unparsed()) {
            return false;
        }
    }
    for (const auto &sigid : KeyStoreCacheAccess::keysigs(key)) {
        auto it = sigs_map.find(sigid);
        if ((it == sigs_map.end()) || (it->second.uid != UserID::None)) {
            return false;
        }
    }
    for (const auto &uid : uids) {
        for (const auto &sigid : KeyStoreCacheAccess::uid_sigs(uid)) {
            auto it = sigs_map.find(sigid);
            if ((it == sigs_map.end()) || (it->second.uid == UserID::None)) {
                return false;
            }
        }
    }
    if (KeyStoreCacheAccess::has_primary_fp(key) &&
        !pgp::Fingerprint::size_valid(KeyStoreCacheAccess::primary_fp(key).size())) {
        return false;
    }
    for (const auto &fp : KeyStoreCacheAccess::subkey_fps(key)) {
        if (!pgp::Fingerprint::size_valid(fp.size())) {
            return false;
        }
    }
    return true;
}

size_t packet_header_size(const uint8_t *data, size_t len);

bool
write_key_pkt(Writer &w, const pgp_key_pkt_t &pkt)
{
    if (!is_public_key_tag(pkt.tag)) {
        return false;
    }
    w.u32((uint32_t) pkt.tag);
    w.u32((uint32_t) pkt.version);
    w.u32((uint32_t) pkt.creation_time);
    w.u32((uint32_t) pkt.alg);
    w.u32((uint32_t) pkt.v3_days);
    w.u32((uint32_t) pkt.v5_pub_len);
    w.vec(pkt.pub_data);
    w.vec(pkt.raw_packet.data(), pkt.raw_packet.size());
    return w.ok();
}

bool
read_key_pkt(Reader &r, pgp_key_pkt_t &pkt)
{
    uint32_t tag = 0;
    uint32_t version = 0;
    uint32_t creation = 0;
    uint32_t alg = 0;
    uint32_t v3_days = 0;
    uint32_t v5_pub_len = 0;
    if (!r.u32(tag) || !r.u32(version) || !r.u32(creation) || !r.u32(alg) || !r.u32(v3_days) ||
        !r.u32(v5_pub_len)) {
        return false;
    }
    if ((tag != PGP_PKT_PUBLIC_KEY) && (tag != PGP_PKT_PUBLIC_SUBKEY)) {
        RNP_LOG("keyring cache: unsupported key packet tag %u", tag);
        return false;
    }
    if ((version > 0xff) || (v3_days > 0xffff)) {
        return false;
    }
    if (!pgp::packet_spec((pgp_pkt_type_t) tag).supports_version((uint8_t) version)) {
        RNP_LOG("keyring cache: unsupported key packet version %u", version);
        return false;
    }
    std::vector<uint8_t> pub_data;
    if (!r.vec(pub_data) || pub_data.empty()) {
        return false;
    }
    std::vector<uint8_t> raw_packet;
    if (!r.vec(raw_packet)) {
        return false;
    }
    if (alg == (uint32_t) PGP_PKA_NOTHING) {
        return false;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if (alg == (uint32_t) PGP_PKA_PERSISTENT_SYMMETRIC) {
        return false;
    }
#endif
    pkt = pgp_key_pkt_t();
    pkt.tag = (pgp_pkt_type_t) tag;
    pkt.version = (pgp_version_t) version;
    pkt.creation_time = creation;
    pkt.alg = (pgp_pubkey_alg_t) alg;
    pkt.v3_days = (uint16_t) v3_days;
    pkt.v5_pub_len = v5_pub_len;
    pkt.pub_data = std::move(pub_data);
    if (!raw_packet.empty()) {
        pkt.set_raw_packet(raw_packet.data(), raw_packet.size());
    }
    pkt.material = pgp::KeyMaterial::create(pkt.alg);
    if (!pkt.material) {
        RNP_LOG("keyring cache: unsupported key algorithm %u", alg);
        return false;
    }
    size_t offset = 1 + 4 + ((pkt.version < PGP_V4) ? 2 : 0) + 1;
    if (pkt.version == PGP_V5) {
        offset += 4;
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    else if (pkt.version == PGP_V6) {
        offset += 4;
    }
#endif
    if (pkt.pub_data.size() < offset) {
        return false;
    }
    /* Reject the key packets the normal parser rejects, so a crafted cache cannot
     * smuggle in a key that a fresh parse would never produce. */
    if ((pkt.version < PGP_V4) && !is_rsa_key_alg(pkt.alg)) {
        RNP_LOG("keyring cache: v2/v3 key packet with non-RSA algorithm");
        return false;
    }
    if ((pkt.version == PGP_V4) && (pkt.pub_data.size() > 0xffffu)) {
        RNP_LOG("keyring cache: v4 key packet too large for a fingerprint");
        return false;
    }
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    if (rnp::Key::is_pqc_v6_only_alg(pkt.alg) && (pkt.version < PGP_V6)) {
        RNP_LOG("keyring cache: invalid algorithm for key version");
        return false;
    }
#endif
    /* The serialized header fields must agree with the fingerprint input bytes. */
    if ((pkt.pub_data[0] != (uint8_t) pkt.version) ||
        (read_uint32(&pkt.pub_data[1]) != pkt.creation_time)) {
        RNP_LOG("keyring cache: key packet header mismatch");
        return false;
    }
    if (pkt.version < PGP_V4) {
        if ((read_uint16(&pkt.pub_data[5]) != pkt.v3_days) ||
            (pkt.pub_data[7] != (uint8_t) pkt.alg)) {
            RNP_LOG("keyring cache: v2/v3 key packet header mismatch");
            return false;
        }
    } else {
        if (pkt.pub_data[5] != (uint8_t) pkt.alg) {
            RNP_LOG("keyring cache: key packet algorithm mismatch");
            return false;
        }
        if ((pkt.version >= PGP_V5) && (read_uint32(&pkt.pub_data[6]) != pkt.v5_pub_len)) {
            RNP_LOG("keyring cache: v5/v6 key packet length mismatch");
            return false;
        }
    }
    if ((pkt.version >= PGP_V5) && (pkt.v5_pub_len != pkt.pub_data.size() - offset)) {
        RNP_LOG("keyring cache: key packet material length mismatch");
        return false;
    }
    pgp_packet_body_t body(pkt.pub_data);
    body.skip(offset);
    if (!pkt.material->parse(body) || body.left()) {
        RNP_LOG("keyring cache: failed to parse key material");
        return false;
    }
    if (pkt.material->secret()) {
        return false;
    }
    if (!raw_packet.empty()) {
        size_t hdr = packet_header_size(raw_packet.data(), raw_packet.size());
        if (!hdr || (get_packet_type(raw_packet[0]) != (int) tag) ||
            (raw_packet.size() != hdr + pkt.pub_data.size())) {
            RNP_LOG("keyring cache: invalid raw key packet");
            return false;
        }
    }
    return true;
}

size_t
packet_header_size(const uint8_t *data, size_t len)
{
    if ((len < 2) || !(data[0] & 0x80)) {
        return 0;
    }
    if (data[0] & 0x40) {
        if (data[1] < 192) {
            return 2;
        }
        if (data[1] < 224) {
            return 3;
        }
        if (data[1] < 255) {
            return 0; /* partial length packet */
        }
        return 6;
    }
    switch (data[0] & 0x03) {
    case 0:
        return 2;
    case 1:
        return 3;
    case 2:
        return 5;
    default:
        return 0;
    }
}

bool
write_signature(Writer &w, const Signature &sig)
{
    const auto &spkt = sig.sig;
    w.u32(sig.uid);
    w.u32((uint32_t) spkt.version);
    w.u32((uint32_t) spkt.type());
    w.u32((uint32_t) spkt.palg);
    w.u32((uint32_t) spkt.halg);
    w.u32((uint32_t) spkt.creation_time);
    w.bytes(spkt.signer.data(), spkt.signer.size());
    w.bytes(spkt.lbits.data(), spkt.lbits.size());
    w.vec(spkt.hashed_data);
    w.vec(spkt.material_buf);
#if defined(ENABLE_CRYPTO_REFRESH)
    w.vec(spkt.salt);
#else
    w.vec(nullptr, 0);
#endif
    if (spkt.subpkts.items.size() > (std::numeric_limits<uint32_t>::max)()) {
        return false;
    }
    w.u32((uint32_t) spkt.subpkts.items.size());
    for (const auto &subp : spkt.subpkts.items) {
        if (!subp) {
            return false;
        }
        uint8_t raw_type = subp->raw_type();
        if (raw_type > 0x7f) {
            return false;
        }
        w.u8(raw_type);
        w.u8(subp->hashed() ? 1 : 0);
        w.u8(subp->critical() ? 1 : 0);
        const std::vector<uint8_t> &data = subp->write();
        w.vec(data);
    }
    w.u8((uint8_t) sig.raw.tag());
    size_t hdr_len = spkt.raw_header_len();
    if (!hdr_len && !sig.raw.data().empty()) {
        hdr_len = packet_header_size(sig.raw.data().data(), sig.raw.data().size());
    }
    w.u32((uint32_t) hdr_len);
    w.vec(sig.raw.data().data(), sig.raw.data().size());
    return w.ok();
}

std::unique_ptr<Signature>
read_signature(Reader &r)
{
    uint32_t uid = 0;
    uint32_t version = 0;
    uint32_t type = 0;
    uint32_t palg = 0;
    uint32_t halg = 0;
    uint32_t creation = 0;
    if (!r.u32(uid) || !r.u32(version) || !r.u32(type) || !r.u32(palg) || !r.u32(halg) ||
        !r.u32(creation)) {
        return nullptr;
    }
    pgp::pkt::Signature spkt;
    spkt.version = (pgp_version_t) version;
    spkt.set_type((pgp_sig_type_t) type);
    spkt.palg = (pgp_pubkey_alg_t) palg;
    spkt.halg = (pgp_hash_alg_t) halg;
    spkt.creation_time = creation;
    if (!r.bytes(spkt.signer.data(), spkt.signer.size()) ||
        !r.bytes(spkt.lbits.data(), spkt.lbits.size()) || !r.vec(spkt.hashed_data) ||
        !r.vec(spkt.material_buf)) {
        return nullptr;
    }
    std::vector<uint8_t> salt;
    if (!r.vec(salt)) {
        return nullptr;
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    spkt.salt = std::move(salt);
#else
    if (!salt.empty()) {
        return nullptr;
    }
#endif
    uint32_t subpkt_count = 0;
    if (!r.u32(subpkt_count) || (subpkt_count > r.left())) {
        return nullptr;
    }
    for (uint32_t idx = 0; idx < subpkt_count; idx++) {
        uint8_t              raw_type = 0;
        uint8_t              hashed = 0;
        uint8_t              critical = 0;
        std::vector<uint8_t> data;
        if (!r.u8(raw_type) || !r.u8(hashed) || !r.u8(critical) || !r.vec(data)) {
            return nullptr;
        }
        if ((raw_type > 0x7f) || (hashed > 1) || (critical > 1)) {
            return nullptr;
        }
        std::vector<uint8_t> raw;
        raw.reserve(data.size() + 1);
        raw.push_back((uint8_t)((critical ? 0x80 : 0) | raw_type));
        raw.insert(raw.end(), data.begin(), data.end());
        auto sub = pgp::pkt::sigsub::Raw::create(raw.data(), raw.size(), hashed != 0, 0);
        if (!sub) {
            RNP_LOG("keyring cache: failed to parse signature subpacket %u", raw_type);
            return nullptr;
        }
        spkt.subpkts.items.push_back(std::move(sub));
    }
    uint8_t              raw_tag = 0;
    uint32_t             raw_hdr_len = 0;
    std::vector<uint8_t> raw_data;
    if (!r.u8(raw_tag) || !r.u32(raw_hdr_len) || !r.vec(raw_data)) {
        return nullptr;
    }
    if ((raw_tag != PGP_PKT_SIGNATURE) || (raw_hdr_len > raw_data.size())) {
        return nullptr;
    }
    if (!raw_data.empty()) {
        if (!raw_hdr_len ||
            (packet_header_size(raw_data.data(), raw_data.size()) != raw_hdr_len) ||
            (get_packet_type(raw_data[0]) != PGP_PKT_SIGNATURE)) {
            return nullptr;
        }
    }
    spkt.set_raw_packet(raw_data.data(), raw_data.size(), raw_hdr_len);
    RawPacket  raw(raw_data.data(), raw_data.size(), (pgp_pkt_type_t) raw_tag);
    pgp::SigID sigid = spkt.get_id();
    auto       sig =
      std::unique_ptr<Signature>(new Signature(std::move(spkt), sigid, std::move(raw)));
    sig->uid = uid;
    return sig;
}

bool
write_key(Writer &w, const Key &key)
{
    if (!can_cache_key(key)) {
        return false;
    }
    if (!write_key_pkt(w, KeyStoreCacheAccess::pkt(key))) {
        return false;
    }
    const auto &uids = KeyStoreCacheAccess::uids(key);
    if (uids.size() > (std::numeric_limits<uint32_t>::max)()) {
        return false;
    }
    w.u32((uint32_t) uids.size());
    for (const auto &uid : uids) {
        w.u32((uint32_t) uid.pkt.tag);
        w.vec(uid.pkt.uid);
        w.vec(uid.pkt.raw_packet);
    }
    const auto &                             sigs_map = KeyStoreCacheAccess::sigs_map(key);
    const auto &                             sigs = KeyStoreCacheAccess::sigs(key);
    std::unordered_map<pgp::SigID, uint32_t> index;
    if (sigs.size() > (std::numeric_limits<uint32_t>::max)()) {
        return false;
    }
    for (uint32_t idx = 0; idx < sigs.size(); idx++) {
        auto res = index.emplace(sigs[idx], idx);
        if (!res.second) {
            return false;
        }
    }
    w.u32((uint32_t) sigs.size());
    for (const auto &sigid : sigs) {
        auto it = sigs_map.find(sigid);
        if (it == sigs_map.end() || !write_signature(w, it->second)) {
            return false;
        }
    }
    auto write_indices = [&](const pgp::SigIDs &ids) -> bool {
        if (ids.size() > (std::numeric_limits<uint32_t>::max)()) {
            return false;
        }
        w.u32((uint32_t) ids.size());
        for (const auto &id : ids) {
            auto it = index.find(id);
            if (it == index.end()) {
                return false;
            }
            w.u32(it->second);
        }
        return w.ok();
    };
    if (!write_indices(KeyStoreCacheAccess::keysigs(key))) {
        return false;
    }
    for (const auto &uid : uids) {
        if (!write_indices(KeyStoreCacheAccess::uid_sigs(uid))) {
            return false;
        }
    }
    w.u8(KeyStoreCacheAccess::has_primary_fp(key) ? 1 : 0);
    if (KeyStoreCacheAccess::has_primary_fp(key)) {
        write_fp(w, KeyStoreCacheAccess::primary_fp(key));
    }
    const auto &subkeys = KeyStoreCacheAccess::subkey_fps(key);
    if (subkeys.size() > (std::numeric_limits<uint32_t>::max)()) {
        return false;
    }
    w.u32((uint32_t) subkeys.size());
    for (const auto &fp : subkeys) {
        write_fp(w, fp);
    }
    return w.ok();
}

bool
read_key(Reader &r, Key &key)
{
    pgp_key_pkt_t pkt;
    if (!read_key_pkt(r, pkt)) {
        RNP_LOG("keyring cache: invalid key packet");
        return false;
    }
    KeyStoreCacheAccess::set_pkt(key, std::move(pkt));
    key.format = KeyFormat::GPG;
    KeyStoreCacheAccess::build_projections(key);
    if (!pgp::Fingerprint::size_valid(key.fp().size())) {
        RNP_LOG("keyring cache: key without a valid fingerprint");
        return false;
    }

    uint32_t uid_count = 0;
    /* Every serialized user ID entry consumes at least 12 bytes (tag, uid length,
     * raw length); bound the count by the remaining bytes before reserving. */
    if (!r.u32(uid_count) || (uid_count > r.left() / 12)) {
        return false;
    }
    std::vector<pgp_userid_pkt_t> uid_pkts;
    uid_pkts.reserve(std::min<uint32_t>(uid_count, 1024));
    for (uint32_t idx = 0; idx < uid_count; idx++) {
        uint32_t             tag = 0;
        std::vector<uint8_t> uid;
        std::vector<uint8_t> raw;
        if (!r.u32(tag) || !r.vec(uid) || !r.vec(raw)) {
            return false;
        }
        if ((tag != PGP_PKT_USER_ID) && (tag != PGP_PKT_USER_ATTR)) {
            return false;
        }
        if (!raw.empty()) {
            size_t hdr = packet_header_size(raw.data(), raw.size());
            if (!hdr || (get_packet_type(raw[0]) != (int) tag) ||
                (raw.size() != hdr + uid.size())) {
                return false;
            }
        }
        pgp_userid_pkt_t upkt;
        upkt.tag = (pgp_pkt_type_t) tag;
        upkt.uid = std::move(uid);
        upkt.raw_packet = std::move(raw);
        uid_pkts.push_back(std::move(upkt));
    }

    uint32_t sig_count = 0;
    /* Every serialized signature consumes at least 59 bytes; do not reserve from
     * an attacker-controlled count before verifying it fits in the payload. */
    if (!r.u32(sig_count) || (sig_count > r.left() / 59)) {
        return false;
    }
    std::vector<pgp::SigID> ids;
    std::vector<uint32_t>   sig_uids;
    ids.reserve(std::min<uint32_t>(sig_count, 1024));
    sig_uids.reserve(std::min<uint32_t>(sig_count, 1024));
    auto &sigs_map = KeyStoreCacheAccess::sigs_map(key);
    auto &key_sigs = KeyStoreCacheAccess::sigs(key);
    for (uint32_t idx = 0; idx < sig_count; idx++) {
        auto sig = read_signature(r);
        if (!sig) {
            RNP_LOG("keyring cache: invalid signature %u", idx);
            return false;
        }
        if ((sig->uid != UserID::None) && (sig->uid >= uid_count)) {
            RNP_LOG("keyring cache: invalid signature user ID index");
            return false;
        }
        if (sigs_map.find(sig->sigid) != sigs_map.end()) {
            RNP_LOG("keyring cache: duplicate signature identifier");
            return false;
        }
        ids.push_back(sig->sigid);
        sig_uids.push_back(sig->uid);
        sigs_map.emplace(sig->sigid, std::move(*sig));
        key_sigs.push_back(ids.back());
    }

    uint32_t keysig_count = 0;
    if (!r.u32(keysig_count) || (keysig_count > sig_count)) {
        return false;
    }
    std::vector<bool> in_keysigs(sig_count, false);
    for (uint32_t idx = 0; idx < keysig_count; idx++) {
        uint32_t sigidx = 0;
        if (!r.u32(sigidx) || (sigidx >= sig_count)) {
            return false;
        }
        if ((sig_uids[sigidx] != UserID::None) || in_keysigs[sigidx]) {
            RNP_LOG("keyring cache: invalid direct-key signature index");
            return false;
        }
        in_keysigs[sigidx] = true;
        KeyStoreCacheAccess::keysigs(key).push_back(ids[sigidx]);
    }

    auto &uids = KeyStoreCacheAccess::uids(key);
    for (uint32_t uididx = 0; uididx < uid_count; uididx++) {
        uids.emplace_back(uid_pkts[uididx]);
    }
    /* A signature has exactly one owner (its uid field), so a single seen vector
     * is sufficient; the per-uid/sig matrix is not needed. */
    std::vector<uint8_t> seen(sig_count, 0);
    for (uint32_t uididx = 0; uididx < uid_count; uididx++) {
        uint32_t count = 0;
        if (!r.u32(count) || (count > sig_count)) {
            return false;
        }
        for (uint32_t idx = 0; idx < count; idx++) {
            uint32_t sigidx = 0;
            if (!r.u32(sigidx) || (sigidx >= sig_count)) {
                return false;
            }
            if ((sig_uids[sigidx] != uididx) || seen[sigidx]) {
                RNP_LOG("keyring cache: invalid user ID signature index");
                return false;
            }
            seen[sigidx] = 1;
            KeyStoreCacheAccess::uid_sigs(uids[uididx]).push_back(ids[sigidx]);
        }
    }
    /* Every signature must be reachable either as a direct-key signature or from
     * some user ID, mirroring the invariants of the in-memory key. */
    for (uint32_t idx = 0; idx < sig_count; idx++) {
        if (sig_uids[idx] == UserID::None) {
            if (!in_keysigs[idx]) {
                return false;
            }
        } else if (!seen[idx]) {
            RNP_LOG("keyring cache: unindexed signature %u", idx);
            return false;
        }
    }

    uint8_t has_primary_fp = 0;
    if (!r.u8(has_primary_fp) || (has_primary_fp > 1)) {
        return false;
    }
    if (has_primary_fp) {
        if (!read_fp(r, KeyStoreCacheAccess::primary_fp(key))) {
            return false;
        }
        KeyStoreCacheAccess::primary_fp_set(key) = true;
    }
    uint32_t subkey_count = 0;
    /* Each subkey fingerprint entry consumes at least 20 bytes (length plus the
     * smallest valid fingerprint). */
    if (!r.u32(subkey_count) || (subkey_count > r.left() / 20)) {
        return false;
    }
    auto &subkey_fps = KeyStoreCacheAccess::subkey_fps(key);
    subkey_fps.reserve(std::min<uint32_t>(subkey_count, 1024));
    for (uint32_t idx = 0; idx < subkey_count; idx++) {
        pgp::Fingerprint fp;
        if (!read_fp(r, fp)) {
            return false;
        }
        subkey_fps.push_back(std::move(fp));
    }
    return true;
}

bool
write_payload(Writer &w, const KeyStore &store, uint64_t eval_time, bool &validation_written)
{
    validation_written = false;
    if ((store.format != KeyFormat::GPG) && (store.format != KeyFormat::KBX)) {
        return false;
    }
    if (store.format == KeyFormat::GPG && !store.blobs.empty()) {
        return false;
    }
    if (!store.raw_packets.empty()) {
        return false;
    }
    if ((store.format == KeyFormat::KBX) && store.blobs.empty()) {
        /* A KBX keyring without its header blob is not a valid cache source. */
        return false;
    }
    w.u8((uint8_t) store.format);
    if (store.blobs.size() > (std::numeric_limits<uint32_t>::max)()) {
        return false;
    }
    w.u32((uint32_t) store.blobs.size());
    for (const auto &blob : store.blobs) {
        if (!blob) {
            return false;
        }
        w.vec(blob->image());
    }
    if (store.keys.size() > (std::numeric_limits<uint32_t>::max)()) {
        return false;
    }
    w.u32((uint32_t) store.keys.size());
    for (const auto &key : store.keys) {
        if (!write_key(w, key)) {
            return false;
        }
    }
    if (!w.ok()) {
        return false;
    }
    Writer validation;
    if (write_validation_section(validation, store, eval_time)) {
        w.u8(1);
        w.bytes(validation.data().data(), validation.data().size());
        validation_written = true;
    } else {
        w.u8(0);
    }
    return w.ok();
}

bool
read_payload(Reader &r, KeyStore &store, bool &validation_restored)
{
    validation_restored = false;
    uint8_t store_format = 0;
    if (!r.u8(store_format)) {
        return false;
    }
    if (store_format != (uint8_t) store.format) {
        return false;
    }
    if ((store.format != KeyFormat::GPG) && (store.format != KeyFormat::KBX)) {
        return false;
    }
    uint32_t blob_count = 0;
    if (!r.u32(blob_count) || (blob_count > r.left())) {
        return false;
    }
    if ((store.format == KeyFormat::GPG) && blob_count) {
        return false;
    }
    for (uint32_t idx = 0; idx < blob_count; idx++) {
        std::vector<uint8_t> image;
        if (!r.vec(image)) {
            return false;
        }
        auto blob = kbx_parse_blob(image.data(), image.size());
        if (!blob) {
            RNP_LOG("keyring cache: invalid KBX blob %u", idx);
            return false;
        }
        store.blobs.push_back(std::move(blob));
    }
    uint32_t key_count = 0;
    if (!r.u32(key_count) || (key_count > r.left())) {
        return false;
    }
    for (uint32_t idx = 0; idx < key_count; idx++) {
        store.keys.emplace_back();
        auto &key = store.keys.back();
        if (!read_key(r, key)) {
            RNP_LOG("keyring cache: invalid key %u", idx);
            return false;
        }
        if (store.keybyfp.find(key.fp()) != store.keybyfp.end()) {
            RNP_LOG("keyring cache: duplicate key %u", idx);
            return false;
        }
        store.keybyfp[key.fp()] = std::prev(store.keys.end());
    }
    if (r.left() == 0) {
        g_validation_misses.fetch_add(1);
        return true;
    }
    uint8_t has_validation = 0;
    if (!r.u8(has_validation) || (has_validation > 1)) {
        return false;
    }
    if (!has_validation) {
        if (r.left() != 0) {
            return false;
        }
        g_validation_misses.fetch_add(1);
        return true;
    }
    read_validation_section(r, store, validation_restored);
    return true;
}

bool
write_cache_file(const std::string &         keyring_path,
                 const std::string &         cache_path,
                 const std::vector<uint8_t> &data)
{
    struct stat st = {};
    if (!lstat_regular_file(keyring_path, &st)) {
        return false;
    }
#ifndef _WIN32
    /* Never replace a symlink or other non-regular file at the cache path. */
    struct stat cst = {};
    if (lstat(cache_path.c_str(), &cst) == 0) {
        if (S_ISLNK(cst.st_mode) || !S_ISREG(cst.st_mode)) {
            return false;
        }
    }
#endif
    unsigned mode = (unsigned) (st.st_mode & 07777);
#ifndef _WIN32
    /* Follow the keyring's permissions, but never create a cache that the load
     * path would reject as insecure (group/world writable). */
    mode &= ~(unsigned) (S_IWGRP | S_IWOTH);
#endif
    pgp_dest_t dst = {};
    if (init_tmpfile_dest_mode(&dst, cache_path.c_str(), true, mode)) {
        return false;
    }
    dst_write(&dst, data.data(), data.size());
    if (dst.werr) {
        dst_close(&dst, true);
        return false;
    }
    if (dst_finish(&dst)) {
        dst_close(&dst, true);
        return false;
    }
    dst_close(&dst, false);
    return true;
}

} // namespace

std::string
KeyStoreCache::cache_path(const std::string &keyring_path)
{
    return keyring_path + ".cache";
}

bool
KeyStoreCache::disabled_by_env()
{
    std::string val;
    if (!rnp::getenv_utf8("RNP_NO_KEYRING_CACHE", val)) {
        return false;
    }
    return !val.empty() && (val != "0");
}

KeyStoreCache::Stats
KeyStoreCache::stats()
{
    Stats res;
    res.hits = g_hits.load();
    res.misses = g_misses.load();
    res.writes = g_writes.load();
    res.rejected = g_rejected.load();
    res.validation_hits = g_validation_hits.load();
    res.validation_misses = g_validation_misses.load();
    res.validation_writes = g_validation_writes.load();
    res.validation_rejected = g_validation_rejected.load();
    res.validation_signatures = g_validation_signatures.load();
    return res;
}

void
KeyStoreCache::reset_stats()
{
    g_hits = 0;
    g_misses = 0;
    g_writes = 0;
    g_rejected = 0;
    g_validation_hits = 0;
    g_validation_misses = 0;
    g_validation_writes = 0;
    g_validation_rejected = 0;
    g_validation_signatures = 0;
}

bool
KeyStoreCache::load(const std::string &  keyring_path,
                    KeyStore &           store,
                    bool *               validation_restored,
                    const KeyringDigest *digest)
{
    if (validation_restored) {
        *validation_restored = false;
    }
    if (disabled_by_env() || keyring_path.empty()) {
        return false;
    }
    try {
        struct stat keyring_st = {};
        if (!lstat_regular_file(keyring_path, &keyring_st)) {
            g_misses.fetch_add(1);
            g_validation_misses.fetch_add(1);
            return false;
        }
        std::vector<uint8_t> data;
        bool                 rejected = false;
        if (!read_cache_file(cache_path(keyring_path), keyring_st, data, rejected)) {
            if (rejected) {
                g_rejected.fetch_add(1);
            }
            g_misses.fetch_add(1);
            g_validation_misses.fetch_add(1);
            return false;
        }
        Reader  r(data.data(), data.size());
        uint8_t magic[8] = {};
        if (!r.bytes(magic, sizeof(magic)) ||
            (memcmp(magic, CACHE_MAGIC, sizeof(magic)) != 0)) {
            g_rejected.fetch_add(1);
            g_misses.fetch_add(1);
            g_validation_misses.fetch_add(1);
            return false;
        }
        uint32_t    format_version = 0;
        uint32_t    features = 0;
        std::string version;
        std::string backend;
        uint8_t     store_format = 0;
        uint8_t     flags = 0;
        uint8_t     keyring_hash[CACHE_HASH_SIZE] = {};
        uint64_t    keyring_size = 0;
        uint64_t    payload_size = 0;
        uint8_t     payload_hash[CACHE_HASH_SIZE] = {};
        if (!r.u32(format_version) || (format_version != CACHE_FORMAT_VERSION) ||
            !r.u32(features) || (features != cache_features()) || !r.str(version) ||
            (version != cache_version()) || !r.str(backend) || (backend != cache_backend()) ||
            !r.u8(store_format) || (store_format != (uint8_t) store.format) || !r.u8(flags) ||
            (flags != CACHE_FLAG_PUBLIC_ONLY) ||
            !r.bytes(keyring_hash, sizeof(keyring_hash)) || !r.u64(keyring_size) ||
            !r.u64(payload_size) || !r.bytes(payload_hash, sizeof(payload_hash))) {
            g_rejected.fetch_add(1);
            g_misses.fetch_add(1);
            g_validation_misses.fetch_add(1);
            return false;
        }
        if (r.left() != payload_size) {
            g_rejected.fetch_add(1);
            g_misses.fetch_add(1);
            g_validation_misses.fetch_add(1);
            return false;
        }
        const uint8_t *payload = r.cur();
        uint8_t        calc_payload_hash[CACHE_HASH_SIZE] = {};
        if (!sha256(payload, (size_t) payload_size, calc_payload_hash) ||
            (memcmp(calc_payload_hash, payload_hash, sizeof(payload_hash)) != 0)) {
            g_rejected.fetch_add(1);
            g_misses.fetch_add(1);
            g_validation_misses.fetch_add(1);
            return false;
        }
        if (digest && digest->valid) {
            if ((digest->size != keyring_size) ||
                (memcmp(digest->hash, keyring_hash, sizeof(keyring_hash)) != 0)) {
                g_misses.fetch_add(1);
                g_validation_misses.fetch_add(1);
                return false;
            }
        } else {
            uint8_t  calc_keyring_hash[CACHE_HASH_SIZE] = {};
            uint64_t calc_keyring_size = 0;
            if (!hash_file(keyring_path, calc_keyring_hash, calc_keyring_size) ||
                (calc_keyring_size != keyring_size) ||
                (memcmp(calc_keyring_hash, keyring_hash, sizeof(keyring_hash)) != 0)) {
                g_misses.fetch_add(1);
                g_validation_misses.fetch_add(1);
                return false;
            }
        }
        Reader payload_reader(payload, (size_t) payload_size);
        bool   restored = false;
        bool   ok = read_payload(payload_reader, store, restored);
        if (!ok) {
            store.clear();
            g_rejected.fetch_add(1);
            g_misses.fetch_add(1);
            g_validation_misses.fetch_add(1);
            return false;
        }
        store.defer_validation = true;
        if (validation_restored) {
            *validation_restored = restored;
        }
        g_hits.fetch_add(1);
        return true;
    } catch (const std::exception &) {
        store.clear();
        g_rejected.fetch_add(1);
        g_misses.fetch_add(1);
        g_validation_misses.fetch_add(1);
        return false;
    }
}

bool
KeyStoreCache::save(const std::string &  keyring_path,
                    const KeyStore &     store,
                    uint64_t             evaluation_time,
                    const KeyringDigest *digest)
{
    if (disabled_by_env() || keyring_path.empty()) {
        return false;
    }
    try {
        if (!evaluation_time) {
            evaluation_time = store.secctx.time();
        }
        struct stat keyring_st = {};
        if (!lstat_regular_file(keyring_path, &keyring_st)) {
            return false;
        }
        bool   validation_written = false;
        Writer payload;
        if (!write_payload(payload, store, evaluation_time, validation_written)) {
            return false;
        }
        uint8_t  keyring_hash[CACHE_HASH_SIZE] = {};
        uint64_t keyring_size = 0;
        if (digest && digest->valid) {
            memcpy(keyring_hash, digest->hash, sizeof(keyring_hash));
            keyring_size = digest->size;
        } else if (!hash_file(keyring_path, keyring_hash, keyring_size)) {
            return false;
        }
        uint8_t payload_hash[CACHE_HASH_SIZE] = {};
        if (!sha256(payload.data().data(), payload.data().size(), payload_hash)) {
            return false;
        }
        Writer w;
        w.bytes(CACHE_MAGIC, sizeof(CACHE_MAGIC));
        w.u32(CACHE_FORMAT_VERSION);
        w.u32(cache_features());
        w.str(cache_version());
        w.str(cache_backend());
        w.u8((uint8_t) store.format);
        w.u8(CACHE_FLAG_PUBLIC_ONLY);
        w.bytes(keyring_hash, sizeof(keyring_hash));
        w.u64(keyring_size);
        w.u64(payload.data().size());
        w.bytes(payload_hash, sizeof(payload_hash));
        w.bytes(payload.data().data(), payload.data().size());
        if (!w.ok()) {
            return false;
        }
        if (!write_cache_file(keyring_path, cache_path(keyring_path), w.data())) {
            return false;
        }
        g_writes.fetch_add(1);
        if (validation_written) {
            g_validation_writes.fetch_add(1);
        }
        return true;
    } catch (const std::exception &) {
        return false;
    }
}

} // namespace rnp
