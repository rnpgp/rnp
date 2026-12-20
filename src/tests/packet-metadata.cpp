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

#include <gtest/gtest.h>
#include <string>
#include "packet_metadata.hpp"
#include "rnp_tests.h"
#include "support.h"
#include "librepgp/stream-packet.h"
#include "librepgp/stream-sig.h"
#include "librepgp/stream-armor.h"

namespace pgp {
namespace pkt {
namespace sigsub {

class RecordingSubpacketVisitor final : public Visitor {
  public:
    int raw_count = 0;
    int creation_count = 0;
    int notation_count = 0;
    int replacement_count = 0;

    void
    visit(const Raw &) override
    {
        raw_count++;
    }
    void
    visit(const CreationTime &) override
    {
        creation_count++;
    }
    void
    visit(const NotationData &) override
    {
        notation_count++;
    }
    void
    visit(const ReplacementKey &) override
    {
        replacement_count++;
    }
};

class CountingSubpacketVisitor final : public Visitor {
  public:
    int count = 0;
    void
    visit(const Raw &) override
    {
        count++;
    }
};

} // namespace sigsub
} // namespace pkt

static const char *const SUBPACKET_TEST_NAMES[] = {
  "signature creation time",
  "signature expiration time",
  "exportable certification",
  "trust signature",
  "regular expression",
  "revocable",
  "key expiration time",
  "preferred symmetric algorithms",
  "revocation key",
  "issuer key ID",
  "notation data",
  "preferred hash algorithms",
  "preferred compression algorithms",
  "key server preferences",
  "preferred key server",
  "primary user ID",
  "policy URI",
  "key flags",
  "signer's user ID",
  "reason for revocation",
  "features",
  "signature target",
  "embedded signature",
  "issuer fingerprint",
  "preferred AEAD algorithms",
#if defined(ENABLE_CRYPTO_REFRESH)
  "intended recipient fingerprint",
#endif
  "replacement key",
};

class RecordingPacketVisitor final : public PacketVisitor {
  public:
    enum class Action {
        None,
        Signature,
        Key,
        UserID,
        PKESK,
        SKESK,
        Encrypted,
        AEAD,
        OnePass,
        Compressed,
        Literal,
        Marker,
        Unhandled,
        Unknown,
    };

    Action action = Action::None;
    int    stream_notes = 0;
    int    calls = 0;

    void
    note_stream_packet() override
    {
        stream_notes++;
    }

    rnp_result_t
    visit_signature(pgp_packet_hdr_t &) override
    {
        action = Action::Signature;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_key(pgp_packet_hdr_t &) override
    {
        action = Action::Key;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_userid(pgp_packet_hdr_t &) override
    {
        action = Action::UserID;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_pk_session_key(pgp_packet_hdr_t &) override
    {
        action = Action::PKESK;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_sk_session_key(pgp_packet_hdr_t &) override
    {
        action = Action::SKESK;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_encrypted(pgp_packet_hdr_t &) override
    {
        action = Action::Encrypted;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_aead_encrypted(pgp_packet_hdr_t &) override
    {
        action = Action::AEAD;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_one_pass(pgp_packet_hdr_t &) override
    {
        action = Action::OnePass;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_compressed(pgp_packet_hdr_t &) override
    {
        action = Action::Compressed;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_literal(pgp_packet_hdr_t &) override
    {
        action = Action::Literal;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_marker(pgp_packet_hdr_t &) override
    {
        action = Action::Marker;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_unhandled(pgp_packet_hdr_t &) override
    {
        action = Action::Unhandled;
        calls++;
        return RNP_SUCCESS;
    }
    rnp_result_t
    visit_unknown(pgp_packet_hdr_t &) override
    {
        action = Action::Unknown;
        calls++;
        return RNP_SUCCESS;
    }
};

} // namespace pgp

TEST_F(rnp_tests, subpacket_metadata_table_consistency)
{
    using namespace pgp;
    using namespace pgp::pkt::sigsub;
    size_t               count = 0;
    const SubpacketSpec *specs = subpacket_specs(count);
    ASSERT_GT(count, 0);
    ASSERT_NE(specs, nullptr);

    uint8_t last_raw = 0;
    bool    first = true;
    for (size_t idx = 0; idx < count; idx++) {
        const auto &spec = specs[idx];
        if (!first) {
            ASSERT_LT(last_raw, spec.raw_type) << "subpacket table must be sorted and unique";
        }
        first = false;
        last_raw = spec.raw_type;
        ASSERT_EQ(static_cast<uint8_t>(spec.type), spec.raw_type);
        ASSERT_EQ(spec.versions, pgp::SUBPKT_SIG_V4_UP);
        ASSERT_TRUE(spec.version_allowed(PGP_V4));
        ASSERT_TRUE(spec.version_allowed(PGP_V5));
#if defined(ENABLE_CRYPTO_REFRESH)
        ASSERT_TRUE(spec.version_allowed(PGP_V6));
#else
        ASSERT_FALSE(spec.version_allowed((pgp_version_t) 6));
#endif
        ASSERT_FALSE(spec.version_allowed(PGP_V3));
        ASSERT_FALSE(spec.version_allowed(PGP_V2));
        ASSERT_NE(spec.areas, 0);

        if (spec.is_typed()) {
            ASSERT_NE(spec.create, nullptr);
            ASSERT_NE(spec.accept, nullptr);
            ASSERT_TRUE(spec.name != nullptr || spec.raw_type == 39);
            if (spec.raw_type == 100) {
                /* lenient input parsing and strict output writing are separate */
                ASSERT_TRUE(spec.lenient_parse);
                ASSERT_TRUE(spec.strict_write);
            } else {
                ASSERT_FALSE(spec.lenient_parse);
                ASSERT_TRUE(spec.strict_write);
            }
        } else {
            ASSERT_EQ(spec.create, nullptr);
            ASSERT_EQ(spec.accept, nullptr);
            ASSERT_TRUE(spec.lenient_parse);
            ASSERT_FALSE(spec.strict_write);
        }
    }
}

TEST_F(rnp_tests, subpacket_metadata_lookup_and_names)
{
    size_t      table_count = 0;
    const auto *table = pgp::subpacket_specs(table_count);
    for (uint8_t raw_type = 0; raw_type < 128; raw_type++) {
        bool known = false;
        for (size_t idx = 0; idx < table_count; idx++) {
            if (table[idx].raw_type == raw_type) {
                known = true;
                break;
            }
        }
        if (known) {
            continue;
        }
        const auto &spec = pgp::subpacket_spec(raw_type);
        ASSERT_EQ(spec.status, pgp::SubpacketStatus::Unassigned);
        ASSERT_EQ(spec.name, nullptr);
        ASSERT_EQ(spec.create, nullptr);
        ASSERT_EQ(spec.accept, nullptr);
        ASSERT_TRUE(spec.lenient_parse);
        ASSERT_FALSE(spec.strict_write);
        ASSERT_EQ(spec.criticality, pgp::SubpacketCriticality::RejectCriticalHashed);
        ASSERT_STREQ("Unknown", pgp::subpacket_name(raw_type));
    }

    for (const char *name : pgp::SUBPACKET_TEST_NAMES) {
        bool found = false;
        for (size_t idx = 0; idx < table_count; idx++) {
            if (table[idx].name && (std::string(table[idx].name) == name)) {
                found = true;
                break;
            }
        }
        ASSERT_TRUE(found) << "missing subpacket name: " << name;
    }

    ASSERT_EQ(pgp::subpacket_spec(PGP_SIG_SUBPKT_CREATION_TIME).raw_type, 2);
    ASSERT_EQ(pgp::subpacket_spec(PGP_SIG_SUBPKT_CREATION_TIME).type,
              pgp::pkt::sigsub::Type::CreationTime);
    ASSERT_EQ(pgp::subpacket_spec(PGP_SIG_SUBPKT_CREATION_TIME).status,
              pgp::SubpacketStatus::Typed);
    ASSERT_STREQ("signature creation time", pgp::subpacket_name(PGP_SIG_SUBPKT_CREATION_TIME));
    ASSERT_STREQ("signature target", pgp::subpacket_name(PGP_SIG_SUBPKT_SIGNATURE_TARGET));
    ASSERT_EQ(pgp::subpacket_spec(PGP_SIG_SUBPKT_SIGNATURE_TARGET).status,
              pgp::SubpacketStatus::KnownRaw);
    ASSERT_STREQ("Unknown", pgp::subpacket_name(50));
}

TEST_F(rnp_tests, subpacket_metadata_rules)
{
    using namespace pgp;

    /* Replacement key: hashed-only area, critical allowed, lenient parse, strict write */
    const auto &rk = subpacket_spec(100);
    ASSERT_EQ(rk.status, SubpacketStatus::Typed);
    ASSERT_EQ(rk.areas, SUBPKT_AREA_HASHED);
    ASSERT_TRUE(rk.area_allowed(true));
    ASSERT_FALSE(rk.area_allowed(false));
    ASSERT_EQ(rk.criticality, SubpacketCriticality::Allowed);
    ASSERT_TRUE(rk.lenient_parse);
    ASSERT_TRUE(rk.strict_write);

    /* Area rules */
    ASSERT_EQ(subpacket_spec(16).areas, SUBPKT_AREA_BOTH); /* issuer key ID */
    ASSERT_EQ(subpacket_spec(20).areas, SUBPKT_AREA_BOTH); /* notation data */
    ASSERT_EQ(subpacket_spec(32).areas, SUBPKT_AREA_BOTH); /* embedded signature */
    ASSERT_EQ(subpacket_spec(2).areas, SUBPKT_AREA_HASHED);
    ASSERT_EQ(subpacket_spec(33).areas, SUBPKT_AREA_HASHED);
#if defined(ENABLE_CRYPTO_REFRESH)
    ASSERT_EQ(subpacket_spec(35).areas, SUBPKT_AREA_HASHED);
    ASSERT_EQ(subpacket_spec(39).areas, SUBPKT_AREA_HASHED);
#endif

    /* Criticality rules */
    ASSERT_EQ(subpacket_spec(20).criticality, SubpacketCriticality::RejectCriticalNotation);
    ASSERT_EQ(subpacket_spec(31).criticality, SubpacketCriticality::RejectCriticalHashed);
    ASSERT_EQ(subpacket_spec(1).status, SubpacketStatus::Reserved);
    ASSERT_EQ(subpacket_spec(10).status, SubpacketStatus::Placeholder);
    ASSERT_EQ(subpacket_spec(101).status, SubpacketStatus::Private);
    ASSERT_EQ(subpacket_spec(50).status, SubpacketStatus::Unassigned);
    ASSERT_EQ(subpacket_spec(50).criticality, SubpacketCriticality::RejectCriticalHashed);

    /* Unknown critical subpacket handling is unchanged */
    pgp::pkt::Signature sig;
    sig.version = PGP_V4;
    auto add = [&](uint8_t type, bool hashed, bool critical) {
        auto sub = pgp::pkt::sigsub::Raw::create(type, hashed, critical);
        ASSERT_NE(sub, nullptr);
        sig.subpkts.items.push_back(std::move(sub));
    };
    add(50, true, true);
    ASSERT_TRUE(sig.has_unknown_critical());

    sig.subpkts.items.clear();
    add(50, false, true);
    ASSERT_FALSE(sig.has_unknown_critical());

    sig.subpkts.items.clear();
    add(50, true, false);
    ASSERT_FALSE(sig.has_unknown_critical());

    sig.subpkts.items.clear();
    add(2, true, true); /* known critical creation time */
    ASSERT_FALSE(sig.has_unknown_critical());

    sig.subpkts.items.clear();
    add(20, true, true); /* critical notation handled by the notation rule */
    ASSERT_FALSE(sig.has_unknown_critical());

    sig.subpkts.items.clear();
    add(31, true, true); /* known raw signature target */
    ASSERT_TRUE(sig.has_unknown_critical());

    sig.subpkts.items.clear();
    add(1, true, true); /* reserved critical subpacket still rejects */
    ASSERT_TRUE(sig.has_unknown_critical());

    sig.subpkts.items.clear();
    add(101, true, true); /* private critical subpacket still rejects */
    ASSERT_TRUE(sig.has_unknown_critical());
}

TEST_F(rnp_tests, subpacket_metadata_factory_and_visitor)
{
    using namespace pgp;
    using namespace pgp::pkt::sigsub;

    /* Every typed descriptor can create its typed class and dispatch it through the
     * visitor table. */
    size_t               count = 0;
    const SubpacketSpec *specs = subpacket_specs(count);
    size_t               typed_count = 0;
    for (size_t idx = 0; idx < count; idx++) {
        const auto &spec = specs[idx];
        if (!spec.is_typed()) {
            continue;
        }
        typed_count++;
        auto sub = Raw::create(spec.raw_type, true, false);
        ASSERT_NE(sub, nullptr);
        ASSERT_EQ(sub->raw_type(), spec.raw_type);
        ASSERT_EQ(sub->type(), spec.type);
        CountingSubpacketVisitor visitor;
        accept_subpacket(*sub, visitor);
        ASSERT_EQ(visitor.count, 1) << "typed subpacket not dispatched: " << spec.raw_type;
    }
    ASSERT_GT(typed_count, 0);

    RecordingSubpacketVisitor visitor;
    const auto                spec2 = subpacket_spec(2);
    const auto                spec20 = subpacket_spec(20);
    const auto                spec100 = subpacket_spec(100);
    auto                      creation = Raw::create(spec2.raw_type, true, false);
    auto                      notation = Raw::create(spec20.raw_type, true, false);
    auto                      replacement = Raw::create(spec100.raw_type, true, false);
    auto                      unknown = Raw::create(50, true, false);
    auto                      reserved = Raw::create(1, true, false);
    auto                      target = Raw::create(31, true, false);
    ASSERT_NE(creation, nullptr);
    ASSERT_NE(notation, nullptr);
    ASSERT_NE(replacement, nullptr);
    ASSERT_NE(unknown, nullptr);
    ASSERT_NE(reserved, nullptr);
    ASSERT_NE(target, nullptr);

    accept_subpacket(*creation, visitor);
    accept_subpacket(*notation, visitor);
    accept_subpacket(*replacement, visitor);
    accept_subpacket(*unknown, visitor);
    accept_subpacket(*reserved, visitor);
    accept_subpacket(*target, visitor);
    ASSERT_EQ(visitor.creation_count, 1);
    ASSERT_EQ(visitor.notation_count, 1);
    ASSERT_EQ(visitor.replacement_count, 1);
    ASSERT_EQ(visitor.raw_count, 3);

    /* Factory falls back to the raw class for unhandled code points. */
    auto raw50 = create_subpacket(50, true, false);
    ASSERT_NE(raw50, nullptr);
    ASSERT_EQ(raw50->type(), Type::Unknown);
    ASSERT_EQ(raw50->raw_type(), 50);

    /* Writing is gated by the descriptor's strict_write property: raw code points
     * keep their parsed bytes verbatim. */
    ASSERT_TRUE(raw50->write().empty());
    auto rk = create_subpacket(100, true, false);
    ASSERT_NE(rk, nullptr);
    ASSERT_EQ(rk->type(), Type::Private_100);
    ASSERT_EQ(rk->write().size(), 1); /* default class octet */
}

TEST_F(rnp_tests, packet_metadata_table_and_classification)
{
    using namespace pgp;
    size_t            count = 0;
    const PacketSpec *specs = packet_specs(count);
    ASSERT_GT(count, 0);
    ASSERT_NE(specs, nullptr);

    uint8_t last_tag = 0;
    bool    first = true;
    for (size_t idx = 0; idx < count; idx++) {
        const auto &spec = specs[idx];
        if (!first) {
            ASSERT_LT(static_cast<uint8_t>(last_tag), static_cast<uint8_t>(spec.tag))
              << "packet table must be sorted and unique";
        }
        first = false;
        last_tag = static_cast<uint8_t>(spec.tag);
        ASSERT_NE(spec.name, nullptr);
        ASSERT_TRUE(spec.visit != nullptr);
        ASSERT_NE(spec.armor, PGP_ARMORED_CLEARTEXT);
        ASSERT_NE(spec.armor, PGP_ARMORED_BASE64);
    }

    ASSERT_STREQ("Public Key", packet_name(PGP_PKT_PUBLIC_KEY));
    ASSERT_STREQ("User ID", packet_name(PGP_PKT_USER_ID));
    ASSERT_STREQ("Reserved", packet_name(PGP_PKT_RESERVED));
    ASSERT_STREQ("AEAD Encrypted Data Packet", packet_name(PGP_PKT_AEAD_ENCRYPTED));
    ASSERT_STREQ("Unknown", packet_name(static_cast<pgp_pkt_type_t>(22)));

    ASSERT_STREQ("Signature packet\n", packet_spec(PGP_PKT_SIGNATURE).text_title);
    ASSERT_STREQ("Public key packet\n", packet_spec(PGP_PKT_PUBLIC_KEY).text_title);
    ASSERT_STREQ("Secret key packet\n", packet_spec(PGP_PKT_SECRET_KEY).text_title);
    ASSERT_STREQ("UserID packet\n", packet_spec(PGP_PKT_USER_ID).text_title);
    ASSERT_STREQ("UserAttr packet\n", packet_spec(PGP_PKT_USER_ATTR).text_title);
    ASSERT_STREQ("Symmetrically-encrypted data packet\n\n",
                 packet_spec(PGP_PKT_SE_DATA).text_title);
    ASSERT_STREQ("Symmetrically-encrypted integrity protected data packet\n\n",
                 packet_spec(PGP_PKT_SE_IP_DATA).text_title);
    ASSERT_STREQ("AEAD-encrypted data packet\n",
                 packet_spec(PGP_PKT_AEAD_ENCRYPTED).text_title);

    /* Container/classification flags */
    ASSERT_TRUE(is_key_pkt(PGP_PKT_PUBLIC_KEY));
    ASSERT_TRUE(is_key_pkt(PGP_PKT_SECRET_KEY));
    ASSERT_TRUE(is_key_pkt(PGP_PKT_PUBLIC_SUBKEY));
    ASSERT_TRUE(is_key_pkt(PGP_PKT_SECRET_SUBKEY));
    ASSERT_FALSE(is_key_pkt(PGP_PKT_SIGNATURE));
    ASSERT_FALSE(is_key_pkt(PGP_PKT_USER_ID));
    ASSERT_TRUE(is_subkey_pkt(PGP_PKT_PUBLIC_SUBKEY));
    ASSERT_TRUE(is_subkey_pkt(PGP_PKT_SECRET_SUBKEY));
    ASSERT_FALSE(is_subkey_pkt(PGP_PKT_PUBLIC_KEY));
    ASSERT_TRUE(is_primary_key_pkt(PGP_PKT_PUBLIC_KEY));
    ASSERT_TRUE(is_primary_key_pkt(PGP_PKT_SECRET_KEY));
    ASSERT_FALSE(is_primary_key_pkt(PGP_PKT_PUBLIC_SUBKEY));
    ASSERT_TRUE(is_public_key_pkt(PGP_PKT_PUBLIC_KEY));
    ASSERT_TRUE(is_public_key_pkt(PGP_PKT_PUBLIC_SUBKEY));
    ASSERT_FALSE(is_public_key_pkt(PGP_PKT_SECRET_KEY));
    ASSERT_TRUE(is_secret_key_pkt(PGP_PKT_SECRET_KEY));
    ASSERT_TRUE(is_secret_key_pkt(PGP_PKT_SECRET_SUBKEY));
    ASSERT_FALSE(is_secret_key_pkt(PGP_PKT_PUBLIC_KEY));
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    ASSERT_TRUE(is_key_pkt(PGP_PKT_PERSISTENT_SYMMETRIC_KEY));
    ASSERT_TRUE(is_primary_key_pkt(PGP_PKT_PERSISTENT_SYMMETRIC_KEY));
    ASSERT_TRUE(is_secret_key_pkt(PGP_PKT_PERSISTENT_SYMMETRIC_KEY));
    ASSERT_FALSE(is_public_key_pkt(PGP_PKT_PERSISTENT_SYMMETRIC_KEY));
    ASSERT_FALSE(is_subkey_pkt(PGP_PKT_PERSISTENT_SYMMETRIC_KEY));
#endif

    /* Version rules */
    const auto &sig = packet_spec(PGP_PKT_SIGNATURE);
    ASSERT_TRUE(sig.supports_version(PGP_V2));
    ASSERT_TRUE(sig.supports_version(PGP_V3));
    ASSERT_TRUE(sig.supports_version(PGP_V4));
    ASSERT_TRUE(sig.supports_version(PGP_V5));
#if defined(ENABLE_CRYPTO_REFRESH)
    ASSERT_TRUE(sig.supports_version(PGP_V6));
#else
    ASSERT_FALSE(sig.supports_version(6));
#endif
    ASSERT_FALSE(sig.supports_version(1));

    const auto &pub = packet_spec(PGP_PKT_PUBLIC_KEY);
    ASSERT_FALSE(pub.supports_version(1));
    ASSERT_TRUE(pub.supports_version(PGP_V2));
    ASSERT_TRUE(pub.supports_version(PGP_V3));
    ASSERT_TRUE(pub.supports_version(PGP_V4));
    ASSERT_TRUE(packet_spec(PGP_PKT_PK_SESSION_KEY).supports_version(PGP_PKSK_V3));
    ASSERT_TRUE(packet_spec(PGP_PKT_SK_SESSION_KEY).supports_version(PGP_SKSK_V4));
    ASSERT_TRUE(packet_spec(PGP_PKT_SK_SESSION_KEY).supports_version(PGP_SKSK_V5));
    ASSERT_TRUE(packet_spec(PGP_PKT_ONE_PASS_SIG).supports_version(PGP_OPS_V3));
    ASSERT_TRUE(packet_spec(PGP_PKT_SE_IP_DATA).supports_version(PGP_SE_IP_DATA_V1));
    ASSERT_EQ(packet_spec(PGP_PKT_LITDATA).versions, 0);
    ASSERT_FALSE(packet_spec(PGP_PKT_LITDATA).supports_version(1));

    /* Container/trailer flags and dump hooks */
    ASSERT_TRUE(packet_spec(PGP_PKT_SE_DATA).has_flag(PACKET_STREAM));
    ASSERT_TRUE(packet_spec(PGP_PKT_SE_DATA).has_flag(PACKET_CONTAINER));
    ASSERT_TRUE(packet_spec(PGP_PKT_COMPRESSED).has_flag(PACKET_STREAM));
    ASSERT_TRUE(packet_spec(PGP_PKT_COMPRESSED).has_flag(PACKET_CONTAINER));
    ASSERT_TRUE(packet_spec(PGP_PKT_LITDATA).has_flag(PACKET_STREAM));
    ASSERT_FALSE(packet_spec(PGP_PKT_LITDATA).has_flag(PACKET_CONTAINER));
    ASSERT_TRUE(packet_spec(PGP_PKT_PK_SESSION_KEY).has_flag(PACKET_SESSION_KEY));
    ASSERT_TRUE(packet_spec(PGP_PKT_SK_SESSION_KEY).has_flag(PACKET_SESSION_KEY));
    ASSERT_TRUE(packet_spec(PGP_PKT_USER_ID).has_flag(PACKET_USER_ID));
    ASSERT_TRUE(packet_spec(PGP_PKT_USER_ATTR).has_flag(PACKET_USER_ATTR));
    ASSERT_EQ(packet_spec(PGP_PKT_USER_ID).uid_hash_prefix, 0xB4);
    ASSERT_EQ(packet_spec(PGP_PKT_USER_ATTR).uid_hash_prefix, 0xD1);

    ASSERT_TRUE(packet_spec(PGP_PKT_TRUST).visit == &PacketVisitor::visit_unhandled);
    ASSERT_TRUE(packet_spec(PGP_PKT_MDC).visit == &PacketVisitor::visit_unhandled);
    ASSERT_TRUE(packet_spec(PGP_PKT_PADDING).visit == &PacketVisitor::visit_unknown);
    ASSERT_TRUE(packet_spec(PGP_PKT_AEAD_ENCRYPTED).visit ==
                &PacketVisitor::visit_aead_encrypted);
    ASSERT_TRUE(packet_spec(static_cast<pgp_pkt_type_t>(22)).visit ==
                &PacketVisitor::visit_unknown);
    ASSERT_EQ(packet_spec(static_cast<pgp_pkt_type_t>(22)).name, nullptr);

    /* Armor classification */
    ASSERT_EQ(packet_spec(PGP_PKT_PUBLIC_KEY).armor, PGP_ARMORED_PUBLIC_KEY);
    ASSERT_EQ(packet_spec(PGP_PKT_PUBLIC_SUBKEY).armor, PGP_ARMORED_PUBLIC_KEY);
    ASSERT_EQ(packet_spec(PGP_PKT_SECRET_KEY).armor, PGP_ARMORED_SECRET_KEY);
    ASSERT_EQ(packet_spec(PGP_PKT_SECRET_SUBKEY).armor, PGP_ARMORED_SECRET_KEY);
    ASSERT_EQ(packet_spec(PGP_PKT_SIGNATURE).armor, PGP_ARMORED_SIGNATURE);
    ASSERT_EQ(packet_spec(PGP_PKT_SK_SESSION_KEY).armor, PGP_ARMORED_MESSAGE);
    ASSERT_EQ(packet_spec(PGP_PKT_SE_DATA).armor, PGP_ARMORED_MESSAGE);
    ASSERT_EQ(packet_spec(PGP_PKT_AEAD_ENCRYPTED).armor, PGP_ARMORED_UNKNOWN);

    /* Stream actions */
    ASSERT_EQ(packet_spec(PGP_PKT_PK_SESSION_KEY).stream_action,
              PacketStreamAction::Encrypted);
    ASSERT_EQ(packet_spec(PGP_PKT_SIGNATURE).stream_action, PacketStreamAction::Signed);
    ASSERT_EQ(packet_spec(PGP_PKT_COMPRESSED).stream_action, PacketStreamAction::Compressed);
    ASSERT_EQ(packet_spec(PGP_PKT_LITDATA).stream_action, PacketStreamAction::Literal);
    ASSERT_EQ(packet_spec(PGP_PKT_MARKER).stream_action, PacketStreamAction::Marker);
    ASSERT_EQ(packet_spec(PGP_PKT_SE_DATA).stream_action, PacketStreamAction::Unknown);

    /* Parse/write properties are independent */
    ASSERT_TRUE(packet_spec(PGP_PKT_SIGNATURE).lenient_parse);
    ASSERT_TRUE(packet_spec(PGP_PKT_SIGNATURE).strict_write);
    ASSERT_FALSE(packet_spec(PGP_PKT_PUBLIC_KEY).lenient_parse);
    ASSERT_TRUE(packet_spec(PGP_PKT_PUBLIC_KEY).strict_write);
    ASSERT_TRUE(packet_spec(PGP_PKT_TRUST).lenient_parse);
    ASSERT_FALSE(packet_spec(PGP_PKT_TRUST).strict_write);
}

TEST_F(rnp_tests, packet_metadata_visitor_dispatch)
{
    using namespace pgp;
    RecordingPacketVisitor visitor;
    pgp_packet_hdr_t       hdr{};

    hdr.tag = PGP_PKT_SIGNATURE;
    ASSERT_EQ(dispatch_packet(packet_spec(hdr.tag), visitor, hdr), RNP_SUCCESS);
    ASSERT_EQ(visitor.action, RecordingPacketVisitor::Action::Signature);
    ASSERT_EQ(visitor.calls, 1);
    ASSERT_EQ(visitor.stream_notes, 0);

    hdr.tag = PGP_PKT_COMPRESSED;
    ASSERT_EQ(dispatch_packet(packet_spec(hdr.tag), visitor, hdr), RNP_SUCCESS);
    ASSERT_EQ(visitor.action, RecordingPacketVisitor::Action::Compressed);
    ASSERT_EQ(visitor.calls, 2);
    ASSERT_EQ(visitor.stream_notes, 1);

    hdr.tag = PGP_PKT_AEAD_ENCRYPTED;
    ASSERT_EQ(dispatch_packet(packet_spec(hdr.tag), visitor, hdr), RNP_SUCCESS);
    ASSERT_EQ(visitor.action, RecordingPacketVisitor::Action::AEAD);
    ASSERT_EQ(visitor.calls, 3);
    ASSERT_EQ(visitor.stream_notes, 2);

    hdr.tag = PGP_PKT_TRUST;
    ASSERT_EQ(dispatch_packet(packet_spec(hdr.tag), visitor, hdr), RNP_SUCCESS);
    ASSERT_EQ(visitor.action, RecordingPacketVisitor::Action::Unhandled);

    hdr.tag = static_cast<pgp_pkt_type_t>(22);
    ASSERT_EQ(dispatch_packet(packet_spec(hdr.tag), visitor, hdr), RNP_SUCCESS);
    ASSERT_EQ(visitor.action, RecordingPacketVisitor::Action::Unknown);

    /* Every table row dispatches exactly once through its visitor hook. */
    size_t            count = 0;
    const PacketSpec *specs = packet_specs(count);
    for (size_t idx = 0; idx < count; idx++) {
        RecordingPacketVisitor row_visitor;
        pgp_packet_hdr_t       row_hdr{};
        row_hdr.tag = specs[idx].tag;
        ASSERT_EQ(dispatch_packet(specs[idx], row_visitor, row_hdr), RNP_SUCCESS);
        ASSERT_EQ(row_visitor.calls, 1) << "packet not dispatched: " << (int) specs[idx].tag;
        ASSERT_EQ(row_visitor.stream_notes, specs[idx].has_flag(PACKET_STREAM) ? 1 : 0);
    }
}
