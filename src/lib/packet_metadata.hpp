/*
 * Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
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

#ifndef RNP_PACKET_METADATA_HPP_
#define RNP_PACKET_METADATA_HPP_

#include <cstddef>
#include <cstdint>
#include "librepgp/stream-packet.h"
#include "librepgp/stream-armor.h"
#include "sig_subpacket.hpp"

namespace pgp {

/* Packet content-classification and container flags.  These replace the
 * separate tag switches which used to answer the same questions in different
 * places (packet dumping, keyring parsing, armor classification). */
enum PacketFlags : uint32_t {
    PACKET_KEY = 1u << 0,            /* key or subkey packet */
    PACKET_SUBKEY = 1u << 1,         /* subkey packet */
    PACKET_PRIMARY = 1u << 2,        /* primary key packet */
    PACKET_PUBLIC = 1u << 3,         /* public key or subkey packet */
    PACKET_SECRET = 1u << 4,         /* secret key or subkey packet */
    PACKET_STREAM = 1u << 5,         /* counted as a stream packet while dumping */
    PACKET_CONTAINER = 1u << 6,      /* body holds a nested OpenPGP packet stream */
    PACKET_PK_SESSION_KEY = 1u << 7, /* public-key encrypted session key */
    PACKET_SK_SESSION_KEY = 1u << 8, /* symmetric-key encrypted session key */
    PACKET_SESSION_KEY = PACKET_PK_SESSION_KEY | PACKET_SK_SESSION_KEY,
    PACKET_ENCRYPTED = 1u << 9,  /* data packet terminates the session-key list */
    PACKET_USER_ID = 1u << 10,   /* user ID packet */
    PACKET_USER_ATTR = 1u << 11, /* user attribute packet */
};

/* Packet body version bits, indexed by the version octet value. */
enum PacketVersionBit : uint16_t {
    PKT_VERSION_1 = 1u << 1,
    PKT_VERSION_2 = 1u << 2,
    PKT_VERSION_3 = 1u << 3,
    PKT_VERSION_4 = 1u << 4,
    PKT_VERSION_5 = 1u << 5,
    PKT_VERSION_6 = 1u << 6,
};

/* How a packet type is dispatched by the OpenPGP message stream reader. */
enum class PacketStreamAction : uint8_t {
    Unknown = 0,
    Encrypted,  /* PKESK/SKESK start an encrypted packet sequence */
    Signed,     /* one-pass signature or signature starts a signed sequence */
    Compressed, /* compressed data packet */
    Literal,    /* literal data packet */
    Marker,     /* marker packet is validated and skipped */
};

class PacketVisitor;
using PacketVisitHook = rnp_result_t (PacketVisitor::*)(pgp_packet_hdr_t &);

/* Metadata for one OpenPGP packet tag. */
struct PacketSpec {
    pgp_pkt_type_t     tag;
    const char *       name;       /* dump tag name, nullptr -> "Unknown" */
    const char *       text_title; /* complete text dump heading (with newline) */
    uint32_t           flags;      /* PacketFlags */
    uint16_t           versions;   /* PacketVersionBit mask, 0 if unversioned */
    pgp_armored_msg_t  armor;      /* armor classification of the packet */
    PacketStreamAction stream_action;
    uint8_t            uid_hash_prefix; /* hash header octet for user ID packets */
    /* Parsing and writing properties are separate: lenient parsing retains or
     * skips malformed input, while strict writing validates the generated
     * encoding and throws on invalid state. */
    bool            lenient_parse;
    bool            strict_write;
    PacketVisitHook visit;

    bool
    has_flag(uint32_t flag) const noexcept
    {
        return (flags & flag) != 0;
    }

    bool
    supports_version(uint8_t version) const noexcept
    {
        return (versions != 0) && (version < 16) &&
               ((versions & static_cast<uint16_t>(1u << version)) != 0);
    }
};

/* Lookup a packet descriptor.  Unknown tags return a shared descriptor which
 * reports an unknown packet and provides no names or classification. */
const PacketSpec &packet_spec(pgp_pkt_type_t tag) noexcept;
/* Iterate the metadata table. */
const PacketSpec *packet_specs(size_t &count) noexcept;
/* Dump name for a tag, or "Unknown". */
const char *packet_name(pgp_pkt_type_t tag) noexcept;

/* Typed dispatch for packet dumps.  Table rows store the member function which
 * renders that packet, so the dump contexts do not need their own tag ladders. */
class PacketVisitor {
  public:
    virtual ~PacketVisitor() = default;

    /* Called before the visit method when PACKET_STREAM is set. */
    virtual void         note_stream_packet() = 0;
    virtual rnp_result_t visit_signature(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_key(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_userid(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_pk_session_key(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_sk_session_key(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_encrypted(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_aead_encrypted(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_one_pass(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_compressed(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_literal(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_marker(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_unhandled(pgp_packet_hdr_t &hdr) = 0;
    virtual rnp_result_t visit_unknown(pgp_packet_hdr_t &hdr) = 0;
};

inline rnp_result_t
dispatch_packet(const PacketSpec &spec, PacketVisitor &visitor, pgp_packet_hdr_t &hdr)
{
    if (spec.has_flag(PACKET_STREAM)) {
        visitor.note_stream_packet();
    }
    return (visitor.*spec.visit)(hdr);
}

/* Signature subpacket metadata. */

enum class SubpacketStatus : uint8_t {
    Typed,       /* code point with a typed value class */
    KnownRaw,    /* known wire type without a typed class, kept as raw bytes */
    Reserved,    /* reserved code point, silently ignored */
    Placeholder, /* placeholder code point, silently ignored */
    Private,     /* private/experimental code point */
    Unassigned,  /* unassigned code point */
};

enum SubpacketArea : uint8_t {
    SUBPKT_AREA_HASHED = 1u << 0,
    SUBPKT_AREA_UNHASHED = 1u << 1,
    SUBPKT_AREA_BOTH = SUBPKT_AREA_HASHED | SUBPKT_AREA_UNHASHED,
};

enum SubpacketSignatureVersion : uint8_t {
    SUBPKT_SIG_V4 = 1u << 4,
    SUBPKT_SIG_V5 = 1u << 5,
    SUBPKT_SIG_V6 = 1u << 6,
    SUBPKT_SIG_V4_UP = SUBPKT_SIG_V4 | SUBPKT_SIG_V5 | SUBPKT_SIG_V6,
};

enum class SubpacketCriticality : uint8_t {
    Allowed,               /* critical flag is allowed and handled */
    RejectCriticalHashed,  /* critical in the hashed area invalidates the signature */
    RejectCriticalNotation /* critical notation in the hashed area is an error */
};

using SubpacketCreateHook = pkt::sigsub::RawPtr (*)(bool hashed, bool critical);
using SubpacketAcceptHook = void (*)(const pkt::sigsub::Raw &, pkt::sigsub::Visitor &);

/* Metadata for one signature subpacket type. */
struct SubpacketSpec {
    pkt::sigsub::Type    type; /* typed class type; Unknown for raw-only rows */
    uint8_t              raw_type;
    const char *         name; /* dump name, nullptr -> "Unknown" */
    SubpacketStatus      status;
    uint8_t              versions; /* SubpacketSignatureVersion mask */
    uint8_t              areas;    /* SubpacketArea mask */
    SubpacketCriticality criticality;
    /* Lenient input parsing and strict output writing are independent
     * properties: a descriptor may accept malformed input while still
     * validating the encoding it produces (e.g. ReplacementKey). */
    bool                lenient_parse;
    bool                strict_write;
    SubpacketCreateHook create; /* parse factory, nullptr for raw code points */
    SubpacketAcceptHook accept; /* visitor dispatch hook, nullptr for raw ones */

    bool
    is_typed() const noexcept
    {
        return status == SubpacketStatus::Typed;
    }

    bool
    area_allowed(bool hashed) const noexcept
    {
        return (areas & (hashed ? SUBPKT_AREA_HASHED : SUBPKT_AREA_UNHASHED)) != 0;
    }

    bool
    version_allowed(pgp_version_t version) const noexcept
    {
        auto ver = static_cast<uint8_t>(version);
        return (ver < 8) && ((versions & static_cast<uint8_t>(1u << ver)) != 0);
    }
};

/* Lookup a subpacket descriptor.  Unassigned raw types return a shared
 * descriptor with status Unassigned and no typed factory. */
const SubpacketSpec &subpacket_spec(uint8_t raw_type) noexcept;
const SubpacketSpec &subpacket_spec(pkt::sigsub::Type type) noexcept;
const SubpacketSpec *subpacket_specs(size_t &count) noexcept;
/* Dump name for a subpacket type, or "Unknown". */
const char *subpacket_name(uint8_t raw_type) noexcept;

/* Create a subpacket through its descriptor's factory, falling back to the raw
 * representation for code points without a typed class. */
inline pkt::sigsub::RawPtr
create_subpacket(uint8_t raw_type, bool hashed, bool critical)
{
    const auto &spec = subpacket_spec(raw_type);
    if (spec.create) {
        return spec.create(hashed, critical);
    }
    return pkt::sigsub::RawPtr(new pkt::sigsub::Raw(raw_type, hashed, critical));
}

/* Dispatch a typed subpacket to a visitor through the descriptor table. */
inline void
accept_subpacket(const pkt::sigsub::Raw &subpkt, pkt::sigsub::Visitor &visitor)
{
    const auto &spec = subpacket_spec(subpkt.raw_type());
    if (spec.accept && (subpkt.type() == spec.type)) {
        spec.accept(subpkt, visitor);
    } else {
        visitor.visit(subpkt);
    }
}

} // namespace pgp

#endif
