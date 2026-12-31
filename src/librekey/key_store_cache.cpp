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

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <unordered_map>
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

std::atomic<uint64_t> g_hits(0);
std::atomic<uint64_t> g_misses(0);
std::atomic<uint64_t> g_writes(0);
std::atomic<uint64_t> g_rejected(0);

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
    return std::string(RNP_BACKEND) + "/" + RNP_BACKEND_VERSION;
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
read_file(const std::string &path, std::vector<uint8_t> &out)
{
    FILE *fp = rnp_fopen(path.c_str(), "rb");
    if (!fp) {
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

    uint32_t uid_count = 0;
    if (!r.u32(uid_count) || (uid_count > r.left())) {
        return false;
    }
    std::vector<pgp_userid_pkt_t> uid_pkts;
    uid_pkts.reserve(uid_count);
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
    if (!r.u32(sig_count) || (sig_count > r.left())) {
        return false;
    }
    std::vector<pgp::SigID> ids;
    std::vector<uint32_t>   sig_uids;
    ids.reserve(sig_count);
    sig_uids.reserve(sig_count);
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
    std::vector<std::vector<bool>> seen(uid_count, std::vector<bool>(sig_count, false));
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
            if ((sig_uids[sigidx] != uididx) || seen[uididx][sigidx]) {
                RNP_LOG("keyring cache: invalid user ID signature index");
                return false;
            }
            seen[uididx][sigidx] = true;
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
        } else if (!seen[sig_uids[idx]][idx]) {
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
    if (!r.u32(subkey_count) || (subkey_count > r.left())) {
        return false;
    }
    auto &subkey_fps = KeyStoreCacheAccess::subkey_fps(key);
    subkey_fps.reserve(subkey_count);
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
write_payload(Writer &w, const KeyStore &store)
{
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
    return w.ok();
}

bool
read_payload(Reader &r, KeyStore &store)
{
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
    return r.left() == 0;
}

bool
write_cache_file(const std::string &         keyring_path,
                 const std::string &         cache_path,
                 const std::vector<uint8_t> &data)
{
    struct stat st = {};
    if (rnp_stat(keyring_path.c_str(), &st) || !S_ISREG(st.st_mode)) {
        return false;
    }
    pgp_dest_t dst = {};
    if (init_tmpfile_dest(&dst, cache_path.c_str(), true)) {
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
#ifndef _WIN32
    /* Follow the keyring's permissions: the cache contains the same public data and
     * must not become more accessible than the keyring itself. */
    (void) chmod(cache_path.c_str(), st.st_mode & 07777);
#endif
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
    return res;
}

void
KeyStoreCache::reset_stats()
{
    g_hits = 0;
    g_misses = 0;
    g_writes = 0;
    g_rejected = 0;
}

bool
KeyStoreCache::load(const std::string &keyring_path, KeyStore &store)
{
    if (disabled_by_env() || keyring_path.empty()) {
        return false;
    }
    try {
        std::vector<uint8_t> data;
        if (!read_file(cache_path(keyring_path), data)) {
            g_misses.fetch_add(1);
            return false;
        }
        Reader  r(data.data(), data.size());
        uint8_t magic[8] = {};
        if (!r.bytes(magic, sizeof(magic)) || memcmp(magic, CACHE_MAGIC, sizeof(magic))) {
            g_rejected.fetch_add(1);
            g_misses.fetch_add(1);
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
            return false;
        }
        if (r.left() != payload_size) {
            g_rejected.fetch_add(1);
            g_misses.fetch_add(1);
            return false;
        }
        const uint8_t *payload = r.cur();
        uint8_t        calc_payload_hash[CACHE_HASH_SIZE] = {};
        if (!sha256(payload, (size_t) payload_size, calc_payload_hash) ||
            memcmp(calc_payload_hash, payload_hash, sizeof(payload_hash))) {
            g_rejected.fetch_add(1);
            g_misses.fetch_add(1);
            return false;
        }
        uint8_t  calc_keyring_hash[CACHE_HASH_SIZE] = {};
        uint64_t calc_keyring_size = 0;
        if (!hash_file(keyring_path, calc_keyring_hash, calc_keyring_size) ||
            (calc_keyring_size != keyring_size) ||
            memcmp(calc_keyring_hash, keyring_hash, sizeof(keyring_hash))) {
            g_misses.fetch_add(1);
            return false;
        }
        Reader payload_reader(payload, (size_t) payload_size);
        bool   ok = read_payload(payload_reader, store);
        if (!ok) {
            store.clear();
            g_rejected.fetch_add(1);
            g_misses.fetch_add(1);
            return false;
        }
        store.defer_validation = true;
        g_hits.fetch_add(1);
        return true;
    } catch (const std::exception &) {
        store.clear();
        g_rejected.fetch_add(1);
        g_misses.fetch_add(1);
        return false;
    }
}

bool
KeyStoreCache::save(const std::string &keyring_path, const KeyStore &store)
{
    if (disabled_by_env() || keyring_path.empty()) {
        return false;
    }
    try {
        Writer payload;
        if (!write_payload(payload, store)) {
            return false;
        }
        uint8_t  keyring_hash[CACHE_HASH_SIZE] = {};
        uint64_t keyring_size = 0;
        if (!hash_file(keyring_path, keyring_hash, keyring_size)) {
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
        return true;
    } catch (const std::exception &) {
        return false;
    }
}

} // namespace rnp
