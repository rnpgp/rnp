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

#include "packet_metadata.hpp"

namespace pgp {

namespace {

/* Packet version sets, kept in one place so parsers and the metadata table
 * follow the same build-dependent version rules. */
#if defined(ENABLE_CRYPTO_REFRESH)
static constexpr uint16_t KEY_SIG_VERSIONS =
  PKT_VERSION_2 | PKT_VERSION_3 | PKT_VERSION_4 | PKT_VERSION_5 | PKT_VERSION_6;
static constexpr uint16_t PKESK_VERSIONS = PKT_VERSION_3 | PKT_VERSION_6;
static constexpr uint16_t SKESK_VERSIONS = PKT_VERSION_4 | PKT_VERSION_5 | PKT_VERSION_6;
static constexpr uint16_t OPS_VERSIONS = PKT_VERSION_3 | PKT_VERSION_6;
static constexpr uint16_t SEIPD_VERSIONS = PKT_VERSION_1 | PKT_VERSION_2;
#else
static constexpr uint16_t KEY_SIG_VERSIONS =
  PKT_VERSION_2 | PKT_VERSION_3 | PKT_VERSION_4 | PKT_VERSION_5;
static constexpr uint16_t PKESK_VERSIONS = PKT_VERSION_3;
static constexpr uint16_t SKESK_VERSIONS = PKT_VERSION_4 | PKT_VERSION_5;
static constexpr uint16_t OPS_VERSIONS = PKT_VERSION_3;
static constexpr uint16_t SEIPD_VERSIONS = PKT_VERSION_1;
#endif

/* Packet metadata table.  The text_title field is the exact heading emitted by
 * the text packet dumper, including its trailing newlines. */
static const PacketSpec packet_specs_table[] = {
  /* tag, name, text_title, flags, versions, armor, stream_action,
     uid_hash_prefix, lenient_parse, strict_write, visit */
  {PGP_PKT_RESERVED,
   "Reserved",
   nullptr,
   0,
   0,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0,
   true,
   false,
   &PacketVisitor::visit_unknown},
  {PGP_PKT_PK_SESSION_KEY,
   "Public-Key Encrypted Session Key",
   "Public-key encrypted session key packet\n",
   PACKET_PK_SESSION_KEY,
   PKESK_VERSIONS,
   PGP_ARMORED_MESSAGE,
   PacketStreamAction::Encrypted,
   0,
   false,
   true,
   &PacketVisitor::visit_pk_session_key},
  {PGP_PKT_SIGNATURE,
   "Signature",
   "Signature packet\n",
   0,
   KEY_SIG_VERSIONS,
   PGP_ARMORED_SIGNATURE,
   PacketStreamAction::Signed,
   0,
   true,
   true,
   &PacketVisitor::visit_signature},
  {PGP_PKT_SK_SESSION_KEY,
   "Symmetric-Key Encrypted Session Key",
   "Symmetric-key encrypted session key packet\n",
   PACKET_SK_SESSION_KEY,
   SKESK_VERSIONS,
   PGP_ARMORED_MESSAGE,
   PacketStreamAction::Encrypted,
   0,
   false,
   true,
   &PacketVisitor::visit_sk_session_key},
  {PGP_PKT_ONE_PASS_SIG,
   "One-Pass Signature",
   "One-pass signature packet\n",
   0,
   OPS_VERSIONS,
   PGP_ARMORED_MESSAGE,
   PacketStreamAction::Signed,
   0,
   false,
   true,
   &PacketVisitor::visit_one_pass},
  {PGP_PKT_SECRET_KEY,
   "Secret Key",
   "Secret key packet\n",
   PACKET_KEY | PACKET_PRIMARY | PACKET_SECRET,
   KEY_SIG_VERSIONS,
   PGP_ARMORED_SECRET_KEY,
   PacketStreamAction::Unknown,
   0,
   false,
   true,
   &PacketVisitor::visit_key},
  {PGP_PKT_PUBLIC_KEY,
   "Public Key",
   "Public key packet\n",
   PACKET_KEY | PACKET_PRIMARY | PACKET_PUBLIC,
   KEY_SIG_VERSIONS,
   PGP_ARMORED_PUBLIC_KEY,
   PacketStreamAction::Unknown,
   0,
   false,
   true,
   &PacketVisitor::visit_key},
  {PGP_PKT_SECRET_SUBKEY,
   "Secret Subkey",
   "Secret subkey packet\n",
   PACKET_KEY | PACKET_SUBKEY | PACKET_SECRET,
   KEY_SIG_VERSIONS,
   PGP_ARMORED_SECRET_KEY,
   PacketStreamAction::Unknown,
   0,
   false,
   true,
   &PacketVisitor::visit_key},
  {PGP_PKT_COMPRESSED,
   "Compressed Data",
   "Compressed data packet\n",
   PACKET_STREAM | PACKET_CONTAINER,
   0,
   PGP_ARMORED_MESSAGE,
   PacketStreamAction::Compressed,
   0,
   true,
   false,
   &PacketVisitor::visit_compressed},
  {PGP_PKT_SE_DATA,
   "Symmetrically Encrypted Data",
   "Symmetrically-encrypted data packet\n\n",
   PACKET_STREAM | PACKET_CONTAINER | PACKET_ENCRYPTED,
   0,
   PGP_ARMORED_MESSAGE,
   PacketStreamAction::Unknown,
   0,
   true,
   false,
   &PacketVisitor::visit_encrypted},
  {PGP_PKT_MARKER,
   "Marker",
   "Marker packet\n",
   0,
   0,
   PGP_ARMORED_MESSAGE,
   PacketStreamAction::Marker,
   0,
   false,
   false,
   &PacketVisitor::visit_marker},
  {PGP_PKT_LITDATA,
   "Literal Data",
   "Literal data packet\n",
   PACKET_STREAM,
   0,
   PGP_ARMORED_MESSAGE,
   PacketStreamAction::Literal,
   0,
   false,
   false,
   &PacketVisitor::visit_literal},
  {PGP_PKT_TRUST,
   "Trust",
   nullptr,
   0,
   0,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0,
   true,
   false,
   &PacketVisitor::visit_unhandled},
  {PGP_PKT_USER_ID,
   "User ID",
   "UserID packet\n",
   PACKET_USER_ID,
   0,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0xB4,
   true,
   true,
   &PacketVisitor::visit_userid},
  {PGP_PKT_PUBLIC_SUBKEY,
   "Public Subkey",
   "Public subkey packet\n",
   PACKET_KEY | PACKET_SUBKEY | PACKET_PUBLIC,
   KEY_SIG_VERSIONS,
   PGP_ARMORED_PUBLIC_KEY,
   PacketStreamAction::Unknown,
   0,
   false,
   true,
   &PacketVisitor::visit_key},
  {PGP_PKT_RESERVED2,
   "reserved2",
   nullptr,
   0,
   0,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0,
   true,
   false,
   &PacketVisitor::visit_unknown},
  {PGP_PKT_RESERVED3,
   "reserved3",
   nullptr,
   0,
   0,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0,
   true,
   false,
   &PacketVisitor::visit_unknown},
  {PGP_PKT_USER_ATTR,
   "User Attribute",
   "UserAttr packet\n",
   PACKET_USER_ATTR,
   0,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0xD1,
   true,
   true,
   &PacketVisitor::visit_userid},
  {PGP_PKT_SE_IP_DATA,
   "Symmetric Encrypted and Integrity Protected Data",
   "Symmetrically-encrypted integrity protected data packet\n\n",
   PACKET_STREAM | PACKET_CONTAINER | PACKET_ENCRYPTED,
   SEIPD_VERSIONS,
   PGP_ARMORED_MESSAGE,
   PacketStreamAction::Unknown,
   0,
   true,
   false,
   &PacketVisitor::visit_encrypted},
  {PGP_PKT_MDC,
   "Modification Detection Code",
   nullptr,
   0,
   0,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0,
   true,
   false,
   &PacketVisitor::visit_unhandled},
  {PGP_PKT_AEAD_ENCRYPTED,
   "AEAD Encrypted Data Packet",
   "AEAD-encrypted data packet\n",
   PACKET_STREAM | PACKET_CONTAINER | PACKET_ENCRYPTED,
   PKT_VERSION_1,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0,
   true,
   false,
   &PacketVisitor::visit_aead_encrypted},
  {PGP_PKT_PADDING,
   "Padding",
   nullptr,
   0,
   0,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0,
   true,
   false,
   &PacketVisitor::visit_unknown},
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
  {PGP_PKT_PERSISTENT_SYMMETRIC_KEY,
   "Persistent Symmetric Key",
   nullptr,
   PACKET_KEY | PACKET_PRIMARY | PACKET_SECRET,
   PKT_VERSION_6,
   PGP_ARMORED_UNKNOWN,
   PacketStreamAction::Unknown,
   0,
   false,
   false,
   &PacketVisitor::visit_unknown},
#endif
};

/* Shared descriptor for code points which are not in the table. */
static const PacketSpec unknown_packet_spec = {
  PGP_PKT_RESERVED,
  nullptr,
  nullptr,
  0,
  0,
  PGP_ARMORED_UNKNOWN,
  PacketStreamAction::Unknown,
  0,
  true,
  false,
  &PacketVisitor::visit_unknown,
};

template <class T>
static pkt::sigsub::RawPtr
create_typed_subpacket(bool hashed, bool critical)
{
    return pkt::sigsub::RawPtr(new T(hashed, critical));
}

template <class T>
static void
accept_typed_subpacket(const pkt::sigsub::Raw &raw, pkt::sigsub::Visitor &visitor)
{
    visitor.visit(static_cast<const T &>(raw));
}

/* Typed subpacket descriptor: strict input parsing, strict output writing. */
#define SUBPKT_TYPED(TYPE, RAW, NAME, AREAS, CRIT)                                           \
    {                                                                                        \
        pkt::sigsub::Type::TYPE, RAW, NAME, SubpacketStatus::Typed, SUBPKT_SIG_V4_UP, AREAS, \
          CRIT, false, true, &create_typed_subpacket<pkt::sigsub::TYPE>,                     \
          &accept_typed_subpacket<pkt::sigsub::TYPE>                                         \
    }

/* Raw-only subpacket descriptor: lenient parsing, verbatim writing. */
#define SUBPKT_RAW(TYPE, RAW, NAME, STATUS, AREAS, CRIT)                                 \
    {                                                                                    \
        pkt::sigsub::Type::TYPE, RAW, NAME, STATUS, SUBPKT_SIG_V4_UP, AREAS, CRIT, true, \
          false, nullptr, nullptr                                                        \
    }

/* Subpacket metadata table, ordered by raw type code.
 *
 * Area rules: a subpacket is consulted in the hashed area unless noted.  Issuer
 * Key ID is written unhashed and looked up from either area for v4
 * compatibility; Notation Data is valid in both areas; the Embedded Signature
 * is read from either area and emitted unhashed; Replacement Key is restricted
 * to the hashed area by its draft (section 3), and the Intended Recipient
 * Fingerprint and Preferred AEAD Ciphersuites are hashed-area subpackets.
 *
 * Criticality rules: known subpackets allow the critical flag (Notation Data
 * critical in the hashed area raises the unknown-notation error); unhandled,
 * reserved, private and unassigned code points invalidate a signature when
 * critical in the hashed area.
 */
static const SubpacketSpec subpacket_specs_table[] = {
  SUBPKT_RAW(Reserved_1,
             1,
             nullptr,
             SubpacketStatus::Reserved,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_TYPED(CreationTime,
               2,
               "signature creation time",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(ExpirationTime,
               3,
               "signature expiration time",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(ExportableCert,
               4,
               "exportable certification",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(Trust, 5, "trust signature", SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
  SUBPKT_TYPED(
    RegExp, 6, "regular expression", SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
  SUBPKT_TYPED(Revocable, 7, "revocable", SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
  SUBPKT_RAW(Reserved_8,
             8,
             nullptr,
             SubpacketStatus::Reserved,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_TYPED(KeyExpirationTime,
               9,
               "key expiration time",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_RAW(Placeholder,
             10,
             nullptr,
             SubpacketStatus::Placeholder,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_TYPED(PreferredSymmetric,
               11,
               "preferred symmetric algorithms",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(
    RevocationKey, 12, "revocation key", SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
  SUBPKT_RAW(Reserved_13,
             13,
             nullptr,
             SubpacketStatus::Reserved,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Reserved_14,
             14,
             nullptr,
             SubpacketStatus::Reserved,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Reserved_15,
             15,
             nullptr,
             SubpacketStatus::Reserved,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_TYPED(
    IssuerKeyID, 16, "issuer key ID", SUBPKT_AREA_BOTH, SubpacketCriticality::Allowed),
  SUBPKT_RAW(Reserved_17,
             17,
             nullptr,
             SubpacketStatus::Reserved,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Reserved_18,
             18,
             nullptr,
             SubpacketStatus::Reserved,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Reserved_19,
             19,
             nullptr,
             SubpacketStatus::Reserved,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_TYPED(NotationData,
               20,
               "notation data",
               SUBPKT_AREA_BOTH,
               SubpacketCriticality::RejectCriticalNotation),
  SUBPKT_TYPED(PreferredHash,
               21,
               "preferred hash algorithms",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(PreferredCompress,
               22,
               "preferred compression algorithms",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(KeyserverPrefs,
               23,
               "key server preferences",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(PreferredKeyserver,
               24,
               "preferred key server",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(
    PrimaryUserID, 25, "primary user ID", SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
  SUBPKT_TYPED(PolicyURI, 26, "policy URI", SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
  SUBPKT_TYPED(KeyFlags, 27, "key flags", SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
  SUBPKT_TYPED(
    SignersUserID, 28, "signer's user ID", SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
  SUBPKT_TYPED(RevocationReason,
               29,
               "reason for revocation",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(Features, 30, "features", SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
  SUBPKT_RAW(SignatureTarget,
             31,
             "signature target",
             SubpacketStatus::KnownRaw,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_TYPED(EmbeddedSignature,
               32,
               "embedded signature",
               SUBPKT_AREA_BOTH,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(IssuerFingerprint,
               33,
               "issuer fingerprint",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  SUBPKT_TYPED(PreferredAEAD,
               34,
               "preferred AEAD algorithms",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
#if defined(ENABLE_CRYPTO_REFRESH)
  SUBPKT_TYPED(IntendedRecipientFingerprint,
               35,
               "intended recipient fingerprint",
               SUBPKT_AREA_HASHED,
               SubpacketCriticality::Allowed),
  /* Name intentionally omitted to keep the existing dump output for type 39. */
  SUBPKT_TYPED(
    PreferredAEADv6, 39, nullptr, SUBPKT_AREA_HASHED, SubpacketCriticality::Allowed),
#endif
  {pkt::sigsub::Type::Private_100,
   100,
   "replacement key",
   SubpacketStatus::Typed,
   SUBPKT_SIG_V4_UP,
   SUBPKT_AREA_HASHED,
   SubpacketCriticality::Allowed,
   true,
   true,
   &create_typed_subpacket<pkt::sigsub::ReplacementKey>,
   &accept_typed_subpacket<pkt::sigsub::ReplacementKey>},
  SUBPKT_RAW(Private_101,
             101,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Private_102,
             102,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Private_103,
             103,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Private_104,
             104,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Private_105,
             105,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Private_106,
             106,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Private_107,
             107,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Private_108,
             108,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Private_109,
             109,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
  SUBPKT_RAW(Private_110,
             110,
             nullptr,
             SubpacketStatus::Private,
             SUBPKT_AREA_BOTH,
             SubpacketCriticality::RejectCriticalHashed),
};

#undef SUBPKT_TYPED
#undef SUBPKT_RAW

static const SubpacketSpec unknown_subpacket_spec = {
  pkt::sigsub::Type::Unknown,
  0,
  nullptr,
  SubpacketStatus::Unassigned,
  SUBPKT_SIG_V4_UP,
  SUBPKT_AREA_BOTH,
  SubpacketCriticality::RejectCriticalHashed,
  true,
  false,
  nullptr,
  nullptr,
};

} // namespace

const PacketSpec &
packet_spec(pgp_pkt_type_t tag) noexcept
{
    for (const auto &spec : packet_specs_table) {
        if (spec.tag == tag) {
            return spec;
        }
    }
    return unknown_packet_spec;
}

const PacketSpec *
packet_specs(size_t &count) noexcept
{
    count = sizeof(packet_specs_table) / sizeof(packet_specs_table[0]);
    return packet_specs_table;
}

const char *
packet_name(pgp_pkt_type_t tag) noexcept
{
    const auto &spec = packet_spec(tag);
    return spec.name ? spec.name : "Unknown";
}

const SubpacketSpec &
subpacket_spec(uint8_t raw_type) noexcept
{
    for (const auto &spec : subpacket_specs_table) {
        if (spec.raw_type == raw_type) {
            return spec;
        }
    }
    return unknown_subpacket_spec;
}

const SubpacketSpec &
subpacket_spec(pkt::sigsub::Type type) noexcept
{
    if (type == pkt::sigsub::Type::Unknown) {
        return unknown_subpacket_spec;
    }
    return subpacket_spec(static_cast<uint8_t>(type));
}

const SubpacketSpec *
subpacket_specs(size_t &count) noexcept
{
    count = sizeof(subpacket_specs_table) / sizeof(subpacket_specs_table[0]);
    return subpacket_specs_table;
}

const char *
subpacket_name(uint8_t raw_type) noexcept
{
    const auto &spec = subpacket_spec(raw_type);
    return spec.name ? spec.name : "Unknown";
}

} // namespace pgp
