/*
 * Copyright (c) 2024 [Ribose Inc](https://www.ribose.com).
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
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "sig_subpacket.hpp"
#include "packet_metadata.hpp"
#include "utils.h"
#include "logging.h"
#include "librepgp/stream-sig.h"
#include "key.hpp"
#include <cinttypes>
#include <cassert>
#include <stdexcept>

namespace pgp {

namespace pkt {

namespace sigsub {

/* Read the next len bytes as a string */
static bool
get_string(pgp_packet_body_t &pkt, std::string &val, size_t len)
{
    std::vector<uint8_t> data;
    if (!pkt.get(data, len)) {
        return false;
    }
    val.assign(data.begin(), data.end());
    return true;
}

/* Read a fingerprint, which takes the rest of the subpacket */
static bool
get_fingerprint(pgp_packet_body_t &pkt, pgp::Fingerprint &val)
{
    std::vector<uint8_t> data;
    if (!pkt.get(data, pkt.left())) {
        return false;
    }
    val = pgp::Fingerprint(data.data(), data.size());
    return true;
}

/* Raw unparsed subpacket */
Raw::Raw(uint8_t rawtype, bool hashed, bool critical)
    : hashed_(hashed), raw_type_(rawtype), critical_(critical), type_(Type::Unknown)
{
}

Raw::Raw(Type type, bool hashed, bool critical)
    : hashed_(hashed), raw_type_(static_cast<uint8_t>(type)), critical_(critical), type_(type)
{
}

Raw::~Raw()
{
}

bool
Raw::check_size(size_t size) const noexcept
{
    return true;
};

bool
Raw::parse_data(pgp_packet_body_t &pkt)
{
    return true;
};

bool
Raw::parse(const std::vector<uint8_t> &data, size_t depth)
{
    parse_depth_ = depth;
    if (!check_size(data.size())) {
        RNP_LOG("wrong len %zu of subpacket type %" PRIu8, data.size(), raw_type_);
        return false;
    }
    pgp_packet_body_t pkt(data);
    if (!parse_data(pkt)) {
        if (!subpacket_spec(raw_type_).lenient_parse) {
            return false;
        }
    }
    data_ = data;
    return true;
}

const std::vector<uint8_t> &
Raw::write()
{
    if (subpacket_spec(raw_type_).strict_write && data_.empty()) {
        write_data();
    }
    return data_;
}

static void
report_unknown(uint8_t type, bool critical)
{
    switch (subpacket_spec(type).status) {
    case SubpacketStatus::Private:
        if (critical) {
            RNP_LOG("unknown critical private subpacket %" PRIu8, type);
        }
        return;
    case SubpacketStatus::Reserved:
    case SubpacketStatus::Placeholder:
        /* do not report reserved/placeholder subpacket */
        return;
    default:
        RNP_LOG("unknown subpacket : %" PRIu8, type);
    }
}

RawPtr
Raw::create(uint8_t type, bool hashed, bool critical)
{
    const auto &spec = subpacket_spec(type);
    if (spec.create) {
        return spec.create(hashed, critical);
    }
    report_unknown(type, critical);
    return RawPtr(new Raw(type, hashed, critical));
}

RawPtr
Raw::create(Type type, bool hashed, bool critical)
{
    return create(static_cast<uint8_t>(type), hashed, critical);
}

RawPtr
Raw::create(const std::vector<uint8_t> &data, bool hashed, size_t depth)
{
    if (data.empty()) {
        RNP_LOG("got subpacket with 0 length");
        return nullptr;
    }
    bool    critical = data[0] & 0x80;
    uint8_t type = data[0] & 0x7f;
    auto    sub = create(type, hashed, critical);
    /* Unknown subpacket (including the critical one) is kept as unparsed Raw subpacket,
     * so the signature can still be loaded. Signature with the unknown critical subpacket
     * is marked as invalid during the validation, see RFC 9580: 5.2.3.16. */
    if (!sub || !sub->parse({data.begin() + 1, data.end()}, depth)) {
        return nullptr;
    }
    return sub;
}

RawPtr
Raw::clone() const
{
    return RawPtr(new Raw(*this));
}

/* Timestamp-based subpackets abstract parent */
void
Time::write_data()
{
    data_.resize(4);
    write_uint32(data_.data(), time_);
}

bool
Time::check_size(size_t size) const noexcept
{
    return size == 4;
}

bool
Time::parse_data(pgp_packet_body_t &pkt)
{
    return pkt.get(time_);
}

/* Creation time signature subpacket */
RawPtr
CreationTime::clone() const
{
    return RawPtr(new CreationTime(*this));
}

/* Signature expiration time signature subpacket */
RawPtr
ExpirationTime::clone() const
{
    return RawPtr(new ExpirationTime(*this));
}

/* Key expiration time signature subpacket */
RawPtr
KeyExpirationTime::clone() const
{
    return RawPtr(new KeyExpirationTime(*this));
}

/* Base class for subpackets with single bool value */
void
Bool::write_data()
{
    data_.resize(1);
    data_[0] = value_;
}

bool
Bool::check_size(size_t size) const noexcept
{
    return size == 1;
}

bool
Bool::parse_data(pgp_packet_body_t &pkt)
{
    uint8_t val = 0;
    if (!pkt.get(val)) {
        return false;
    }
    value_ = val;
    return true;
}

/* Exportable certification signature subpacket */
RawPtr
ExportableCert::clone() const
{
    return RawPtr(new ExportableCert(*this));
}

/* Trust signature subpacket */
void
Trust::write_data()
{
    data_.resize(2);
    data_[0] = level_;
    data_[1] = amount_;
}

bool
Trust::check_size(size_t size) const noexcept
{
    return size == 2;
}

bool
Trust::parse_data(pgp_packet_body_t &pkt)
{
    return pkt.get(level_) && pkt.get(amount_);
}

RawPtr
Trust::clone() const
{
    return RawPtr(new Trust(*this));
}

/* Base class for single string value subpackets */
void
String::write_data()
{
    data_.assign(value_.begin(), value_.end());
}

bool
String::parse_data(pgp_packet_body_t &pkt)
{
    return get_string(pkt, value_, pkt.left());
}

/* Regular expression signature subpacket */
RawPtr
RegExp::clone() const
{
    return RawPtr(new RegExp(*this));
}

/* Revocable signature subpacket */
RawPtr
Revocable::clone() const
{
    return RawPtr(new Revocable(*this));
}

/* Base class for preferred algorithms */
void
Preferred::write_data()
{
    data_ = algs_;
}

bool
Preferred::check_size(size_t size) const noexcept
{
    /* No reason to have more then 256 bytes */
    return size < 256;
}

bool
Preferred::parse_data(pgp_packet_body_t &pkt)
{
    return pkt.get(algs_, pkt.left());
}

/* Preferred symmetric algorithms */
RawPtr
PreferredSymmetric::clone() const
{
    return RawPtr(new PreferredSymmetric(*this));
}

/* Preferred hash algorithms */
RawPtr
PreferredHash::clone() const
{
    return RawPtr(new PreferredHash(*this));
}

/* Preferred compression algorithms */
RawPtr
PreferredCompress::clone() const
{
    return RawPtr(new PreferredCompress(*this));
}

/* Preferred AEAD algorithms for LibrePGP/pre-2021 crypto-refresh draft */
RawPtr
PreferredAEAD::clone() const
{
    return RawPtr(new PreferredAEAD(*this));
}

#if defined(ENABLE_CRYPTO_REFRESH)
/* Preferred AEAD algorithms as per RFC 9580 */
bool
PreferredAEADv6::check_size(size_t size) const noexcept
{
    if (size % 2) {
        RNP_LOG("v6 AEAD Ciphersuite Preferences must contain an even number of bytes");
        return false;
    }
    return Preferred::check_size(size);
}

RawPtr
PreferredAEADv6::clone() const
{
    return RawPtr(new PreferredAEADv6(*this));
}
#endif

/* Revocation key signature subpacket */
void
RevocationKey::write_data()
{
    data_ = {rev_class_, static_cast<uint8_t>(alg_)};
    data_.insert(data_.end(), fp_.vec().begin(), fp_.vec().end());
}

bool
RevocationKey::check_size(size_t size) const noexcept
{
    return (size == 2 + PGP_FINGERPRINT_V4_SIZE) || (size == 2 + PGP_FINGERPRINT_V5_SIZE);
}

bool
RevocationKey::parse_data(pgp_packet_body_t &pkt)
{
    uint8_t alg = 0;
    if (!pkt.get(rev_class_) || !pkt.get(alg) || !get_fingerprint(pkt, fp_)) {
        return false;
    }
    alg_ = static_cast<pgp_pubkey_alg_t>(alg);
    return true;
}

RawPtr
RevocationKey::clone() const
{
    return RawPtr(new RevocationKey(*this));
}

/* Issuer Key ID signature subpacet */
void
IssuerKeyID::write_data()
{
    data_.assign(keyid_.begin(), keyid_.end());
}

bool
IssuerKeyID::check_size(size_t size) const noexcept
{
    return size == PGP_KEY_ID_SIZE;
}

bool
IssuerKeyID::parse_data(pgp_packet_body_t &pkt)
{
    return pkt.get(keyid_);
}

RawPtr
IssuerKeyID::clone() const
{
    return RawPtr(new IssuerKeyID(*this));
}

/* Notation data signature subpacket */
void
NotationData::write_data()
{
    assert(name_.size() <= 0xffff);
    assert(value_.size() <= 0xffff);
    data_.assign(flags_.begin(), flags_.end());
    data_.resize(8);
    write_uint16(&data_[4], name_.size());
    write_uint16(&data_[6], value_.size());
    data_.insert(data_.end(), name_.begin(), name_.end());
    data_.insert(data_.end(), value_.begin(), value_.end());
}

bool
NotationData::check_size(size_t size) const noexcept
{
    return size >= 8;
}

bool
NotationData::parse_data(pgp_packet_body_t &pkt)
{
    std::array<uint8_t, 4> flags{};
    uint16_t               nlen = 0;
    uint16_t               vlen = 0;
    if (!pkt.get(flags.data(), flags.size()) || !pkt.get(nlen) || !pkt.get(vlen)) {
        return false;
    }
    if (pkt.left() != static_cast<size_t>(nlen) + vlen) {
        return false;
    }
    flags_ = flags;
    return get_string(pkt, name_, nlen) && pkt.get(value_, vlen);
}

void
NotationData::set_human_readable(bool value) noexcept
{
    /* RFC 9580: only bit 7 of the first flags octet is defined, the rest must be zero */
    flags_ = {};
    if (value) {
        flags_[0] = 0x80;
    }
}

void
NotationData::set_name(const std::string &name)
{
    if (name.size() > 0xffff) {
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    name_ = name;
    data_.clear();
}

void
NotationData::set_value(const std::vector<uint8_t> &value)
{
    if (value.size() > 0xffff) {
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    value_ = value;
    data_.clear();
}

RawPtr
NotationData::clone() const
{
    return RawPtr(new NotationData(*this));
}

/* Base class for bit flags subpackets */
void
Flags::write_data()
{
    data_.resize(1);
    data_[0] = flags_;
}

bool
Flags::check_size(size_t size) const noexcept
{
    return size >= 1;
}

bool
Flags::parse_data(pgp_packet_body_t &pkt)
{
    return pkt.get(flags_);
}

/* Key server preferences signature subpacket */
RawPtr
KeyserverPrefs::clone() const
{
    return RawPtr(new KeyserverPrefs(*this));
}

/* Preferred key server signature subpacket */
RawPtr
PreferredKeyserver::clone() const
{
    return RawPtr(new PreferredKeyserver(*this));
}

/* Primary userid signature subpacket */
RawPtr
PrimaryUserID::clone() const
{
    return RawPtr(new PrimaryUserID(*this));
}

/* Policy URI signature subpacket */
RawPtr
PolicyURI::clone() const
{
    return RawPtr(new PolicyURI(*this));
}

/* Key flags signature subpacket */
void
KeyFlags::write_data()
{
    size_t len = 1;
    if (flags32_ > 0xffff) {
        len = 4;
    } else if (flags32_ > 0xff) {
        len = 2;
    }
    data_.resize(len);
    for (size_t i = 0; i < len; i++) {
        data_[i] = static_cast<uint8_t>((flags32_ >> (8 * i)) & 0xff);
    }
}

bool
KeyFlags::parse_data(pgp_packet_body_t &pkt)
{
    flags32_ = 0;
    uint8_t val = 0;
    for (size_t i = 0; (i < 4) && pkt.get(val); i++) {
        flags32_ |= static_cast<uint32_t>(val) << (8 * i);
    }
    return true;
}

RawPtr
KeyFlags::clone() const
{
    return RawPtr(new KeyFlags(*this));
}

/* Signer's user ID signature subpacket */
RawPtr
SignersUserID::clone() const
{
    return RawPtr(new SignersUserID(*this));
}

/* Reason for revocation signature subpacket */
void
RevocationReason::write_data()
{
    data_ = {static_cast<uint8_t>(code_)};
    data_.insert(data_.end(), reason_.begin(), reason_.end());
}

bool
RevocationReason::check_size(size_t size) const noexcept
{
    return size >= 1;
}

bool
RevocationReason::parse_data(pgp_packet_body_t &pkt)
{
    uint8_t code = 0;
    if (!pkt.get(code)) {
        return false;
    }
    code_ = static_cast<pgp_revocation_type_t>(code);
    return get_string(pkt, reason_, pkt.left());
}

RawPtr
RevocationReason::clone() const
{
    return RawPtr(new RevocationReason(*this));
}

/* Features signature subpacket */
RawPtr
Features::clone() const
{
    return RawPtr(new Features(*this));
}

/* Embedded signature signature subpacket */
EmbeddedSignature::EmbeddedSignature(const EmbeddedSignature &src) : Raw(src)
{
    signature_ = std::unique_ptr<Signature>(new Signature(*src.signature_));
}

EmbeddedSignature::EmbeddedSignature(bool hashed, bool critical)
    : Raw(Type::EmbeddedSignature, hashed, critical)
{
}

void
EmbeddedSignature::write_data()
{
    if (!signature_) {
        return;
    }
    data_ = signature_->write(false);
    if (data_.size() > 0xffff) {
        data_.clear();
        throw rnp::rnp_exception(RNP_ERROR_BAD_STATE);
    }
}

bool
EmbeddedSignature::check_size(size_t size) const noexcept
{
    return size > 6;
}

bool
EmbeddedSignature::parse_data(pgp_packet_body_t &pkt)
{
    if (parse_depth_ >= MAX_EMBEDDED_SIGNATURE_DEPTH) {
        RNP_LOG("embedded signature nesting is too deep: %zu", parse_depth_);
        return false;
    }
    Signature sig;
    if (sig.parse(pkt, parse_depth_ + 1)) {
        return false;
    }
    signature_ = std::unique_ptr<Signature>(new Signature(std::move(sig)));
    return true;
}

const Signature *
EmbeddedSignature::signature() const noexcept
{
    return signature_.get();
}

Signature *
EmbeddedSignature::signature() noexcept
{
    return signature_.get();
}

void
EmbeddedSignature::set_signature(const Signature &sig)
{
    signature_ = std::unique_ptr<Signature>(new Signature(sig));
    data_.clear();
}

RawPtr
EmbeddedSignature::clone() const
{
    return RawPtr(new EmbeddedSignature(*this));
}

/* Issuer fingerprint signature subpacket */
void
IssuerFingerprint::write_data()
{
    data_ = {version_};
    data_.insert(data_.end(), fp_.vec().begin(), fp_.vec().end());
}

bool
IssuerFingerprint::check_size(size_t size) const noexcept
{
    return (size >= 21) && (size <= PGP_MAX_FINGERPRINT_SIZE + 1);
}

bool
IssuerFingerprint::parse_data(pgp_packet_body_t &pkt)
{
    return pkt.get(version_) && get_fingerprint(pkt, fp_);
}

RawPtr
IssuerFingerprint::clone() const
{
    return RawPtr(new IssuerFingerprint(*this));
}

#if defined(ENABLE_CRYPTO_REFRESH)
/* Intended recipient fingerprint signature subpacket */
void
IntendedRecipientFingerprint::write_data()
{
    data_ = {version_};
    data_.insert(data_.end(), fp_.vec().begin(), fp_.vec().end());
}

bool
IntendedRecipientFingerprint::check_size(size_t size) const noexcept
{
    return (size >= 21) && (size <= PGP_MAX_FINGERPRINT_SIZE + 1);
}

bool
IntendedRecipientFingerprint::parse_data(pgp_packet_body_t &pkt)
{
    return pkt.get(version_) && get_fingerprint(pkt, fp_);
}

RawPtr
IntendedRecipientFingerprint::clone() const
{
    return RawPtr(new IntendedRecipientFingerprint(*this));
}
#endif

/* Replacement key signature subpacket (draft-ietf-openpgp-replacementkey) */

bool
ReplacementKey::parse_data(pgp_packet_body_t &pkt)
{
    targets_.clear();
    record_count_ = 0;
    malformed_ = false;
    empty_body_ = false;
    raw_tail_.clear();
    if (!pkt.get(class_)) {
        /* No class octet. Type 100 is the TEMPORARY code point and remains
         * available to private uses, so an empty or malformed body must not
         * fail parsing of the enclosing signature; keep the subpacket as
         * malformed instead. */
        class_ = 0;
        malformed_ = true;
        empty_body_ = true;
        return true;
    }
    const bool backward = class_ & FLAG_BACKWARD_REFERENCES;
    uint8_t    reclen = 0;
    while (pkt.get(reclen)) {
        std::vector<uint8_t> rec;
        if (!pkt.get(rec, reclen)) {
            /* An overrunning record length leaves the remaining body
             * unparsable. The record length is authoritative (draft section
             * 4), so keep the remaining bytes verbatim and mark the subpacket
             * malformed rather than failing the signature. */
            RNP_LOG("malformed replacement-key target record (length %" PRIu8 ")", reclen);
            malformed_ = true;
            pkt.skip_back(1);
            pkt.get(raw_tail_, pkt.left());
            break;
        }
        record_count_++;
        if (rec.empty()) {
            /* Zero-length record: malformed target record, ignored per the
             * draft. Kept verbatim as an empty body for round-tripping. */
            Target target;
            target.raw_present = true;
            targets_.push_back(std::move(target));
            continue;
        }
        const uint8_t version = rec[0];
        size_t        fplen = 0;
        switch (version) {
        case 4:
            fplen = V4_FINGERPRINT_LEN;
            break;
        case 5:
            fplen = V5_FINGERPRINT_LEN;
            break;
        case 6:
            fplen = V6_FINGERPRINT_LEN;
            break;
        default:
            /* Unknown target key version: skip the record, keeping it raw. */
            break;
        }
        Target target;
        target.version = version;
        if (fplen && rec.size() >= 1 + fplen + IMPRINT_LEN) {
            auto imprint = rec.begin() + 1 + fplen;
            target.fingerprint.assign(rec.begin() + 1, imprint);
            /* Any octets beyond the imprint are ignored, per the draft. */
            target.imprint.assign(imprint, imprint + IMPRINT_LEN);
        } else {
            /* Unknown version, or a record too short for the known layout:
             * keep the body verbatim so a round-trip preserves the octets. */
            target.raw = std::move(rec);
            target.raw_present = true;
        }
        targets_.push_back(std::move(target));
    }
    if (!record_count_) {
        /* Either the class octet alone or a trailing byte that could not be
         * parsed as a record length: the subpacket has no target records. */
        RNP_LOG("replacement-key subpacket carries no target records");
        malformed_ = true;
    } else if (!backward && record_count_ != 1) {
        /* Forward references name exactly one replacement primary key; only
         * backward references may carry multiple target records. */
        RNP_LOG("replacement-key forward reference must carry exactly one record");
        malformed_ = true;
    }
    return true;
}

void
ReplacementKey::write_data()
{
    data_.clear();
    if (empty_body_) {
        return;
    }
    data_.push_back(class_);
    for (const auto &target : targets_) {
        if (target.raw.empty() && !target.raw_present) {
            const size_t reclen = 1 + target.fingerprint.size() + target.imprint.size();
            if (reclen > UINT8_MAX) {
                throw std::invalid_argument("replacement-key target record too long");
            }
            data_.push_back(static_cast<uint8_t>(reclen));
            data_.push_back(target.version);
            data_.insert(data_.end(), target.fingerprint.begin(), target.fingerprint.end());
            data_.insert(data_.end(), target.imprint.begin(), target.imprint.end());
        } else {
            if (target.raw.size() > UINT8_MAX) {
                throw std::invalid_argument("replacement-key target record too long");
            }
            data_.push_back(static_cast<uint8_t>(target.raw.size()));
            data_.insert(data_.end(), target.raw.begin(), target.raw.end());
        }
    }
    data_.insert(data_.end(), raw_tail_.begin(), raw_tail_.end());
}

RawPtr
ReplacementKey::clone() const
{
    return RawPtr(new ReplacementKey(*this));
}

List::List(const List &src)
{
    items.reserve(src.items.size());
    for (auto &item : src.items) {
        items.push_back(item->clone());
    }
}

List &
List::operator=(const List &src)
{
    if (&src == this) {
        return *this;
    }
    items.clear();
    items.reserve(src.items.size());
    for (auto &item : src.items) {
        items.push_back(item->clone());
    }
    return *this;
}

} // namespace sigsub
} // namespace pkt
} // namespace pgp
