/*
 * Copyright (c) 2018-2022, [Ribose Inc](https://www.ribose.com).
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
#include <stdlib.h>
#include <stdio.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#else
#include "uniwin.h"
#endif
#include <cstring>
#include <time.h>
#ifndef __STDC_FORMAT_MACROS
#define __STDC_FORMAT_MACROS
#endif
#include <cinttypes>
#include "stream-def.h"
#include "stream-key.h"
#include "stream-armor.h"
#include "stream-packet.h"
#include "stream-sig.h"
#include "packet_metadata.hpp"
#include "types.h"
#include "key.hpp"
#include "crypto/signatures.h"
#include "crypto/mem.h"
#include "str-utils.h"
#include <set>
#include <algorithm>
#include <cassert>
#if defined(ENABLE_CRYPTO_REFRESH)
#include "crypto/hkdf.hpp"
#endif

static bool
skip_pgp_packets(pgp_source_t &src, const std::set<pgp_pkt_type_t> &pkts)
{
    do {
        int pkt = stream_pkt_type(src);
        if (!pkt) {
            break;
        }
        if (pkt < 0) {
            return false;
        }
        if (pkts.find((pgp_pkt_type_t) pkt) == pkts.end()) {
            return true;
        }
        uint64_t ppos = src.readb;
        if (stream_skip_packet(&src)) {
            RNP_LOG("failed to skip packet at %" PRIu64, ppos);
            return false;
        }
    } while (1);

    return true;
}

bool
error_skippable(rnp_result_t ret, bool skiperrors) noexcept
{
    if (ret == RNP_ERROR_NOT_SUPPORTED) {
        return true;
    }
    return skiperrors && (ret == RNP_ERROR_BAD_FORMAT);
}

static void
record_key_parse_error(std::vector<pgp_key_parse_error_t> *errors,
                       uint64_t                            offset,
                       pgp_pkt_type_t                      tag,
                       rnp_result_t                        code,
                       const pgp_key_pkt_t *               key = nullptr)
{
    if (!errors) {
        return;
    }
    try {
        pgp_key_parse_error_t err;
        err.offset = offset;
        err.tag = tag;
        err.code = code;
        if (key && key->tag != PGP_PKT_RESERVED && key->material && !key->pub_data.empty()) {
            try {
                err.fingerprint = pgp::Fingerprint(*key);
            } catch (const std::exception &) {
                /* Fingerprint is optional when the key packet cannot be fingerprinted. */
            }
        }
        errors->push_back(std::move(err));
    } catch (const std::exception &e) {
        RNP_LOG("failed to record key parse error: %s", e.what());
    }
}

/* rnp 0.18.x used the provisional identifiers 105 to 119 as constants of its own enum, so the
 * constants no longer exist and the values are unknown to this version. Identifiers 105, 107
 * and 109 lie in the private or experimental range 100 to 110 of the OpenPGP algorithm
 * registry, and 111 to 119 are unassigned there, so no key that rnp 0.19.0 writes carries
 * them. RFC 9980 specifies identifiers 30 to 36, and the Internet-Draft
 * draft-ietf-openpgp-nist-bp-comp specifies identifiers 37 to 44. */
const char *
legacy_pqc_alg_description(pgp_pubkey_alg_t alg) noexcept
{
    switch ((int) alg) {
    case 105:
        return "algorithm 105 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-KEM-768 + X25519, which RFC 9980 replaced with identifier 35";
    case 107:
        return "algorithm 107 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-DSA-65 + Ed25519, which RFC 9980 replaced with identifier 30";
    case 109:
        return "algorithm 109 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for SLH-DSA-SHA2, which RFC 9980 did not standardize";
    case 111:
        return "algorithm 111 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-KEM-768 + NIST P-256, which rnp 0.19.0 replaced with ML-KEM-768 "
               "+ NIST P-384 under identifier 37";
    case 112:
        return "algorithm 112 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-KEM-1024 + NIST P-384, which rnp 0.19.0 replaced with "
               "ML-KEM-1024 + NIST P-521 under identifier 38";
    case 113:
        return "algorithm 113 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-KEM-768 + brainpoolP256r1, which rnp 0.19.0 replaced with "
               "ML-KEM-768 + brainpoolP384r1 under identifier 39";
    case 114:
        return "algorithm 114 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-KEM-1024 + brainpoolP384r1, which rnp 0.19.0 replaced with "
               "ML-KEM-1024 + brainpoolP512r1 under identifier 40";
    case 115:
        return "algorithm 115 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-DSA-65 + NIST P-256, which rnp 0.19.0 replaced with ML-DSA-65 + "
               "NIST P-384 under identifier 41";
    case 116:
        return "algorithm 116 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-DSA-87 + NIST P-384, which rnp 0.19.0 replaced with ML-DSA-87 + "
               "NIST P-521 under identifier 42";
    case 117:
        return "algorithm 117 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-DSA-65 + brainpoolP256r1, which rnp 0.19.0 replaced with "
               "ML-DSA-65 + brainpoolP384r1 under identifier 43";
    case 118:
        return "algorithm 118 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for ML-DSA-87 + brainpoolP384r1, which rnp 0.19.0 replaced with "
               "ML-DSA-87 + brainpoolP512r1 under identifier 44";
    case 119:
        return "algorithm 119 is the provisional post-quantum identifier that rnp 0.18.x "
               "used for SLH-DSA-SHAKE, which RFC 9980 replaced with identifiers 32, 33 and "
               "34 (SLH-DSA-SHAKE-128s, 128f and 256s)";
    default:
        return nullptr;
    }
}

/* RFC 9580, 4.3: packets with type IDs 40-63 are non-critical, so packets of
 * these types unknown to us MUST be ignored when encountered in a packet
 * sequence. This also covers padding packets (5.14), which must be ignored
 * wherever they appear. */
static bool
pkt_is_ignorable(int ptag)
{
    return ((ptag >= 40) && (ptag <= 63)) || (ptag == PGP_PKT_PADDING);
}

bool
skip_ignorable_packets(pgp_source_t &src)
{
    int pkt = stream_pkt_type(src);
    while (pkt_is_ignorable(pkt)) {
        uint64_t ppos = src.readb;
        RNP_LOG("skipping non-critical packet %d at %" PRIu64, pkt, ppos);
        if (stream_skip_packet(&src)) {
            RNP_LOG("failed to skip packet at %" PRIu64, ppos);
            return false;
        }
        pkt = stream_pkt_type(src);
    }
    return pkt >= 0;
}

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
/* Skips ignorable packets at a transferable-key boundary, stopping at a
 * persistent symmetric key packet: type 40 is among the non-critical
 * types but may be a parseable key at the boundary, so it is left for
 * process_pgp_key() instead of being skipped. */
static bool
skip_ignorable_packets_no_psk(pgp_source_t &src)
{
    int pkt = stream_pkt_type(src);
    while (pkt_is_ignorable(pkt) && (pkt != PGP_PKT_PERSISTENT_SYMMETRIC_KEY)) {
        uint64_t ppos = src.readb;
        RNP_LOG("skipping non-critical packet %d at %" PRIu64, pkt, ppos);
        if (stream_skip_packet(&src)) {
            RNP_LOG("failed to skip packet at %" PRIu64, ppos);
            return false;
        }
        pkt = stream_pkt_type(src);
    }
    return pkt >= 0;
}
#endif

static bool
collect_raw_packets(pgp_source_t &                  src,
                    const std::set<pgp_pkt_type_t> &pkts,
                    const std::set<pgp_pkt_type_t> &keep,
                    bool                            secret,
                    std::vector<pgp_raw_packet_t> & out)
{
    do {
        int pkt = stream_pkt_type(src);
        if (!pkt) {
            break;
        }
        if (pkt < 0) {
            return false;
        }
        if (!pkts.count((pgp_pkt_type_t) pkt)) {
            return true;
        }
        if (!keep.count((pgp_pkt_type_t) pkt)) {
            uint64_t ppos = src.readb;
            if (stream_skip_packet(&src)) {
                RNP_LOG("failed to skip packet at %" PRIu64, ppos);
                return false;
            }
            continue;
        }
        pgp_packet_hdr_t hdr;
        if (stream_peek_packet_hdr(&src, &hdr) || hdr.partial || hdr.indeterminate ||
            (hdr.pkt_len > PGP_MAX_PKT_SIZE)) {
            uint64_t ppos = src.readb;
            if (stream_skip_packet(&src)) {
                RNP_LOG("failed to skip packet at %" PRIu64, ppos);
                return false;
            }
            continue;
        }
        pgp_packet_body_t body((pgp_pkt_type_t) pkt);
        if (body.read(src)) {
            RNP_LOG("failed to read packet at %" PRIu64, src.readb);
            return false;
        }
        pgp_raw_packet_t rp;
        rp.tag = (pgp_pkt_type_t) pkt;
        /* Key/subkey packets take their secretness from their own tag; non-key
         * group packets inherit the secretness of the group they belong to. */
        rp.secret =
          is_key_pkt((pgp_pkt_type_t) pkt) ? is_secret_key_pkt((pgp_pkt_type_t) pkt) : secret;
        body.raw_into(rp.data);
        out.push_back(std::move(rp));
    } while (1);
    return true;
}

static rnp_result_t
process_pgp_key_signatures(pgp_source_t &                      src,
                           pgp::pkt::Signatures &              sigs,
                           bool                                skiperrors,
                           std::vector<pgp_key_parse_error_t> *errors,
                           const pgp_key_pkt_t *               owner)
{
    int ptag;
    while (true) {
        if (!skip_ignorable_packets(src) && src.error()) {
            return RNP_ERROR_READ;
        }
        if ((ptag = stream_pkt_type(src)) != PGP_PKT_SIGNATURE) {
            break;
        }
        uint64_t sigpos = src.readb;
        try {
            pgp::pkt::Signature sig;
            rnp_result_t        ret = sig.parse(src);
            if (ret) {
                RNP_LOG("failed to parse signature at %" PRIu64, sigpos);
                record_key_parse_error(errors, sigpos, PGP_PKT_SIGNATURE, ret, owner);
                if (!skiperrors) {
                    return ret;
                }
                /* preserve the malformed signature bytes so that they are not lost on
                 * export */
                if (sig.has_raw()) {
                    sig.mark_unparsed();
                    sigs.emplace_back(std::move(sig));
                }
            } else {
                sigs.emplace_back(std::move(sig));
            }
        } catch (const std::exception &e) {
            RNP_LOG("%s", e.what());
            return RNP_ERROR_OUT_OF_MEMORY;
        }
        if (!skip_pgp_packets(src, {PGP_PKT_TRUST})) {
            return RNP_ERROR_READ;
        }
    }
    return ptag < 0 ? RNP_ERROR_BAD_FORMAT : RNP_SUCCESS;
}

static rnp_result_t
process_pgp_userid(pgp_source_t &                      src,
                   pgp_transferable_userid_t &         uid,
                   bool                                skiperrors,
                   std::vector<pgp_key_parse_error_t> *errors,
                   pgp_pkt_type_t                      tag,
                   const pgp_key_pkt_t *               owner)
{
    rnp_result_t ret;
    uint64_t     uidpos = src.readb;
    try {
        ret = uid.uid.parse(src);
    } catch (const std::exception &e) {
        ret = RNP_ERROR_GENERIC;
    }
    if (ret) {
        RNP_LOG("failed to parse userid at %" PRIu64, uidpos);
        record_key_parse_error(errors, uidpos, tag, ret, owner);
        return ret;
    }
    if (!skip_pgp_packets(src, {PGP_PKT_TRUST})) {
        return RNP_ERROR_READ;
    }
    return process_pgp_key_signatures(src, uid.signatures, skiperrors, errors, owner);
}

rnp_result_t
process_pgp_subkey(pgp_source_t &                      src,
                   pgp_transferable_subkey_t &         subkey,
                   bool                                skiperrors,
                   std::vector<pgp_key_parse_error_t> *errors,
                   const pgp_key_pkt_t *               owner)
{
    int ptag;
    subkey = pgp_transferable_subkey_t();
    uint64_t keypos = src.readb;
    if (!skip_ignorable_packets(src) && src.error()) {
        return RNP_ERROR_READ;
    }
    if (!is_subkey_pkt(ptag = stream_pkt_type(src))) {
        RNP_LOG("wrong subkey ptag: %d at %" PRIu64, ptag, keypos);
        record_key_parse_error(
          errors, keypos, PGP_PKT_PUBLIC_SUBKEY, RNP_ERROR_BAD_FORMAT, owner);
        return RNP_ERROR_BAD_FORMAT;
    }

    rnp_result_t ret = RNP_ERROR_BAD_FORMAT;
    try {
        ret = subkey.subkey.parse(src);
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        ret = RNP_ERROR_GENERIC;
    }
    if (ret) {
        RNP_LOG("failed to parse subkey at %" PRIu64, keypos);
        record_key_parse_error(errors, keypos, (pgp_pkt_type_t) ptag, ret, owner);
        if (subkey.subkey.has_raw()) {
            pgp_raw_packet_t rp;
            rp.tag = subkey.subkey.tag;
            rp.secret = is_secret_key_pkt(rp.tag);
            rp.data.swap(subkey.subkey.raw_packet);
            subkey.raw_packets.push_back(std::move(rp));
        }
        subkey.subkey = {};
        return ret;
    }

    if (!skip_pgp_packets(src, {PGP_PKT_TRUST})) {
        return RNP_ERROR_READ;
    }

    return process_pgp_key_signatures(src, subkey.signatures, skiperrors, errors, owner);
}

static bool
take_key_raw(pgp_key_pkt_t &key, std::vector<pgp_raw_packet_t> &out, bool secret)
{
    if (!key.has_raw()) {
        return false;
    }
    pgp_raw_packet_t rp;
    rp.tag = key.tag;
    rp.secret = secret;
    rp.data.swap(key.raw_packet);
    out.push_back(std::move(rp));
    return true;
}

static bool
is_secret_group_tag(pgp_pkt_type_t tag)
{
    return is_secret_key_pkt(tag) || (tag == PGP_PKT_SECRET_KEY) ||
           (tag == PGP_PKT_SECRET_SUBKEY);
}

rnp_result_t
process_pgp_key_auto(pgp_source_t &                      src,
                     pgp_transferable_key_t &            key,
                     bool                                allowsub,
                     bool                                skiperrors,
                     std::vector<pgp_key_parse_error_t> *errors)
{
    key = {};
    uint64_t srcpos = src.readb;
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    /* A type-40 packet at a transferable-key boundary may be a persistent
     * symmetric key (draft-ietf-openpgp-persistent-symmetric-keys), so it
     * must not be skipped as an unknown non-critical packet: the boundary
     * skip stops at it and process_pgp_key() below attempts to read it as
     * a key, falling back to the non-critical skip if it does not parse. */
    if (!skip_ignorable_packets_no_psk(src) && src.error()) {
        return RNP_ERROR_READ;
    }
#else
    if (!skip_ignorable_packets(src) && src.error()) {
        return RNP_ERROR_READ;
    }
#endif
    int ptag = stream_pkt_type(src);
    if (ptag <= 0) {
        /* eof or invalid header: only ignorable packets were skipped, if any */
        RNP_LOG("wrong key tag: %d at pos %" PRIu64, ptag, src.readb);
        /* If nothing was read at all there is no progress a permissive caller could
         * skip past, so report it as a bad state rather than a skippable format error. */
        return (!ptag || (srcpos == src.readb)) ? RNP_ERROR_BAD_STATE : RNP_ERROR_BAD_FORMAT;
    }
    if (is_subkey_pkt(ptag) && allowsub) {
        pgp_transferable_subkey_t subkey;
        rnp_result_t              ret = process_pgp_subkey(src, subkey, skiperrors, errors);
        if (subkey.subkey.tag != PGP_PKT_RESERVED) {
            try {
                key.subkeys.push_back(std::move(subkey));
            } catch (const std::exception &e) {
                RNP_LOG("%s", e.what());
                ret = RNP_ERROR_OUT_OF_MEMORY;
            }
        } else if (!subkey.raw_packets.empty()) {
            key.raw_packets = std::move(subkey.raw_packets);
        }
        /* change error code if we didn't process anything at all */
        if (srcpos == src.readb) {
            ret = RNP_ERROR_BAD_STATE;
        }
        return ret;
    }

    rnp_result_t ret = RNP_ERROR_BAD_FORMAT;
    if (!is_primary_key_pkt(ptag)) {
        RNP_LOG("wrong key tag: %d at pos %" PRIu64, ptag, src.readb);
        record_key_parse_error(errors, src.readb, (pgp_pkt_type_t) ptag, ret);
    } else {
        try {
            ret = process_pgp_key(src, key, skiperrors, errors);
        } catch (const rnp::rnp_exception &e) {
            RNP_LOG("%s", e.what());
            ret = e.code();
        } catch (const std::exception &e) {
            RNP_LOG("%s", e.what());
            ret = RNP_ERROR_GENERIC;
        }
    }
    if (skiperrors && (ret == RNP_ERROR_BAD_FORMAT)) {
        bool secret = !key.raw_packets.empty() ? key.raw_packets.front().secret :
                                                 is_secret_group_tag((pgp_pkt_type_t) ptag);
        if (!collect_raw_packets(src,
                                 {PGP_PKT_TRUST,
                                  PGP_PKT_SIGNATURE,
                                  PGP_PKT_USER_ID,
                                  PGP_PKT_USER_ATTR,
                                  PGP_PKT_PUBLIC_SUBKEY,
                                  PGP_PKT_SECRET_SUBKEY},
                                 {PGP_PKT_SIGNATURE,
                                  PGP_PKT_USER_ID,
                                  PGP_PKT_USER_ATTR,
                                  PGP_PKT_PUBLIC_SUBKEY,
                                  PGP_PKT_SECRET_SUBKEY},
                                 secret,
                                 key.raw_packets)) {
            ret = RNP_ERROR_READ;
        }
    }
    /* change error code if we didn't process anything at all */
    if (srcpos == src.readb) {
        ret = RNP_ERROR_BAD_STATE;
    }
    return ret;
}

rnp_result_t
process_pgp_keys(pgp_source_t &                      src,
                 pgp_key_sequence_t &                keys,
                 bool                                skiperrors,
                 std::vector<pgp_key_parse_error_t> *errors)
{
    bool has_secret = false;
    bool has_public = false;

    keys.keys.clear();
    keys.raw_packets.clear();
    /* create maybe-armored stream */
    rnp::ArmoredSource armor(
      src, rnp::ArmoredSource::AllowBinary | rnp::ArmoredSource::AllowMultiple);

    /* read sequence of transferable OpenPGP keys as described in RFC 4880, 11.1 - 11.2 */
    while (!armor.error()) {
        /* Allow multiple armored messages in a single stream */
        if (armor.eof() && armor.multiple()) {
            armor.restart();
        }
        if (armor.eof()) {
            break;
        }
        /* RFC 9580, 4.3: ignore unknown non-critical and padding packets anywhere
         * in the sequence. A type-40 packet may be a persistent symmetric key,
         * so it is not skipped here: process_pgp_key_auto() below attempts to
         * parse it and falls back to the non-critical skip if it does not
         * parse (draft-ietf-openpgp-persistent-symmetric-keys). */
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
        if (!skip_ignorable_packets_no_psk(armor.src()) && armor.error()) {
            keys.keys.clear();
            return RNP_ERROR_READ;
        }
#else
        if (!skip_ignorable_packets(armor.src()) && armor.error()) {
            keys.keys.clear();
            return RNP_ERROR_READ;
        }
#endif
        if (armor.eof()) {
            break;
        }
        /* Attempt to read the next key */
        pgp_transferable_key_t curkey;
        rnp_result_t           ret =
          process_pgp_key_auto(armor.src(), curkey, false, skiperrors, errors);
        if (ret && !error_skippable(ret, skiperrors)) {
            keys.keys.clear();
            keys.raw_packets.clear();
            return ret;
        }
        /* check whether we actually read any key or just skipped erroneous packets */
        if (curkey.key.tag == PGP_PKT_RESERVED) {
            for (auto &rp : curkey.raw_packets) {
                keys.raw_packets.push_back(std::move(rp));
            }
            continue;
        }
        has_secret |= (curkey.key.tag == PGP_PKT_SECRET_KEY);
        /* public primary key with secret subkey(s) is not a public key, see #1469 */
        if (curkey.key.tag == PGP_PKT_PUBLIC_KEY) {
            bool sec_sub = false;
            for (auto &subkey : curkey.subkeys) {
                sec_sub |= (subkey.subkey.tag == PGP_PKT_SECRET_SUBKEY);
            }
            has_public |= !sec_sub;
        }

        keys.keys.emplace_back(std::move(curkey));
    }

    if (has_secret && has_public) {
        RNP_LOG("warning! public keys are mixed together with secret ones!");
    }

    if (armor.error()) {
        keys.keys.clear();
        keys.raw_packets.clear();
        return RNP_ERROR_READ;
    }
    return RNP_SUCCESS;
}

rnp_result_t
process_pgp_key(pgp_source_t &                      src,
                pgp_transferable_key_t &            key,
                bool                                skiperrors,
                std::vector<pgp_key_parse_error_t> *errors)
{
    key = pgp_transferable_key_t();
    /* create maybe-armored stream */
    rnp::ArmoredSource armor(
      src, rnp::ArmoredSource::AllowBinary | rnp::ArmoredSource::AllowMultiple);

    /* main key packet */
    uint64_t keypos = armor.readb();
    int      ptag = stream_pkt_type(armor.src());
    if ((ptag <= 0) || !is_primary_key_pkt(ptag)) {
        RNP_LOG("wrong key packet tag: %d at %" PRIu64, ptag, keypos);
        return RNP_ERROR_BAD_FORMAT;
    }

    rnp_result_t ret = RNP_ERROR_GENERIC;
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if (ptag == PGP_PKT_PERSISTENT_SYMMETRIC_KEY) {
        /* a malformed type-40 packet may throw during parsing; per RFC 9580,
         * 4.3 it is non-critical, so treat any parse failure as ignorable */
        try {
            ret = key.key.parse(armor.src());
        } catch (const std::exception &e) {
            RNP_LOG("unparsable persistent symmetric key packet at %" PRIu64 ": %s",
                    keypos,
                    e.what());
            key.key = {};
            return RNP_ERROR_NOT_SUPPORTED;
        }
    } else
#endif
    {
        ret = key.key.parse(armor.src());
    }
    if (ret == RNP_ERROR_NOT_SUPPORTED) {
        /* unknown or unsupported-in-this-build key algorithm: skip the rest of
         * this transferable key (user ids, subkeys) and let the caller continue
         * with the next one, see issue #2370 */
        RNP_LOG("skipping key with unsupported algorithm at %" PRIu64, keypos);
        record_key_parse_error(errors, keypos, (pgp_pkt_type_t) ptag, ret, &key.key);
        bool secret = is_secret_group_tag((pgp_pkt_type_t) ptag);
        take_key_raw(key.key, key.raw_packets, secret);
        key.key = {};
        collect_raw_packets(armor.src(),
                            {PGP_PKT_TRUST,
                             PGP_PKT_SIGNATURE,
                             PGP_PKT_USER_ID,
                             PGP_PKT_USER_ATTR,
                             PGP_PKT_PUBLIC_SUBKEY,
                             PGP_PKT_SECRET_SUBKEY},
                            {PGP_PKT_SIGNATURE,
                             PGP_PKT_USER_ID,
                             PGP_PKT_USER_ATTR,
                             PGP_PKT_PUBLIC_SUBKEY,
                             PGP_PKT_SECRET_SUBKEY},
                            secret,
                            key.raw_packets);
        return ret;
    }
    if (ret) {
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
        if (ptag == PGP_PKT_PERSISTENT_SYMMETRIC_KEY) {
            /* RFC 9580, 4.3: type ID 40 is non-critical. A type-40 packet that
             * does not parse as a persistent symmetric key packet — another
             * draft revision, or a producer using the ID for something else —
             * is ignored, and loading continues with the next transferable key.
             * The failed parse consumed the whole packet. */
            RNP_LOG("ignoring unparsable persistent symmetric key packet at %" PRIu64, keypos);
            key.key = {};
            return RNP_ERROR_NOT_SUPPORTED;
        }
#endif
        RNP_LOG("failed to parse key pkt at %" PRIu64, keypos);
        record_key_parse_error(errors, keypos, (pgp_pkt_type_t) ptag, ret, &key.key);
        take_key_raw(key.key, key.raw_packets, is_secret_group_tag((pgp_pkt_type_t) ptag));
        key.key = {};
        return ret;
    }

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if (ptag == PGP_PKT_PERSISTENT_SYMMETRIC_KEY) {
        /* Section 6 of the draft: a persistent symmetric key Transferable
         * Secret Key consists of exactly one packet. Trust packets,
         * direct-key signatures, user IDs/attributes and subkeys MUST NOT
         * follow it, and implementations MUST reject such a key. Per the
         * non-critical status of the packet type the key is skipped and
         * the load continues with the next transferable key. */
        bool forbidden = false;
        while (true) {
            int next = stream_pkt_type(armor.src());
            if ((next <= 0) || is_primary_key_pkt(next)) {
                break;
            }
            if ((next == PGP_PKT_TRUST) || (next == PGP_PKT_SIGNATURE) ||
                (next == PGP_PKT_USER_ID) || (next == PGP_PKT_USER_ATTR) ||
                is_subkey_pkt(next)) {
                forbidden = true;
                break;
            }
            /* padding or an unknown non-critical packet (41-63): skip the
             * single packet, so a following persistent symmetric key
             * packet is not consumed with it */
            if (!skip_pgp_packets(armor.src(), {(pgp_pkt_type_t) next})) {
                return RNP_ERROR_READ;
            }
        }
        if (forbidden) {
            RNP_LOG("persistent symmetric key at %" PRIu64
                    " is followed by packets forbidden by the draft; "
                    "rejecting the key",
                    keypos);
            skip_pgp_packets(armor.src(),
                             {PGP_PKT_TRUST,
                              PGP_PKT_SIGNATURE,
                              PGP_PKT_USER_ID,
                              PGP_PKT_USER_ATTR,
                              PGP_PKT_PUBLIC_SUBKEY,
                              PGP_PKT_SECRET_SUBKEY});
            key.key = {};
            return RNP_ERROR_NOT_SUPPORTED;
        }
        return RNP_SUCCESS;
    }
#endif

    if (!skip_pgp_packets(armor.src(), {PGP_PKT_TRUST})) {
        return RNP_ERROR_READ;
    }

    /* direct-key signatures */
    if ((ret = process_pgp_key_signatures(
           armor.src(), key.signatures, skiperrors, errors, &key.key))) {
        return ret;
    }

    /* user ids/attrs with signatures */
    while (true) {
        if (!skip_ignorable_packets(armor.src()) && armor.src().error()) {
            return RNP_ERROR_READ;
        }
        if ((ptag = stream_pkt_type(armor.src())) <= 0) {
            break;
        }
        if ((ptag != PGP_PKT_USER_ID) && (ptag != PGP_PKT_USER_ATTR)) {
            break;
        }

        pgp_transferable_userid_t uid;
        ret = process_pgp_userid(
          armor.src(), uid, skiperrors, errors, (pgp_pkt_type_t) ptag, &key.key);
        if ((ret == RNP_ERROR_BAD_FORMAT) && skiperrors) {
            std::vector<pgp_raw_packet_t> skipped;
            bool                          secret = is_secret_group_tag(key.key.tag);
            if (collect_raw_packets(armor.src(),
                                    {PGP_PKT_TRUST, PGP_PKT_SIGNATURE},
                                    {PGP_PKT_SIGNATURE},
                                    secret,
                                    skipped)) {
                /* preserve the malformed uid packet and its signatures */
                if (!uid.uid.raw_packet.empty()) {
                    pgp_raw_packet_t rp;
                    rp.tag = (pgp_pkt_type_t) ptag;
                    rp.secret = secret;
                    rp.data.assign(uid.uid.raw_packet.begin(), uid.uid.raw_packet.end());
                    key.raw_packets.push_back(std::move(rp));
                }
                for (auto &rp : skipped) {
                    key.raw_packets.push_back(std::move(rp));
                }
                continue;
            }
        }
        if (ret) {
            return ret;
        }
        key.userids.push_back(std::move(uid));
    }

    /* subkeys with signatures */
    while (ptag > 0) {
        if (!skip_ignorable_packets(armor.src()) && armor.src().error()) {
            return RNP_ERROR_READ;
        }
        if (!is_subkey_pkt(ptag = stream_pkt_type(armor.src()))) {
            break;
        }

        pgp_transferable_subkey_t subkey;
        ret = process_pgp_subkey(armor.src(), subkey, skiperrors, errors, &key.key);
        if (((ret == RNP_ERROR_BAD_FORMAT) && skiperrors) ||
            (ret == RNP_ERROR_NOT_SUPPORTED)) {
            std::vector<pgp_raw_packet_t> skipped;
            bool                          secret = is_secret_group_tag(key.key.tag);
            if (collect_raw_packets(armor.src(),
                                    {PGP_PKT_TRUST, PGP_PKT_SIGNATURE},
                                    {PGP_PKT_SIGNATURE},
                                    secret,
                                    skipped)) {
                /* preserve the malformed/unsupported subkey and its signatures */
                for (auto &rp : subkey.raw_packets) {
                    key.raw_packets.push_back(std::move(rp));
                }
                for (auto &rp : skipped) {
                    key.raw_packets.push_back(std::move(rp));
                }
                continue;
            }
        }
        if (ret) {
            return ret;
        }
        key.subkeys.emplace_back(std::move(subkey));
    }
    return ptag >= 0 ? RNP_SUCCESS : RNP_ERROR_BAD_FORMAT;
}

static rnp_result_t
decrypt_secret_key_v3(pgp_crypt_t *crypt, uint8_t *dec, const uint8_t *enc, size_t len)
{
    size_t idx;
    size_t pos = 0;
    size_t mpilen;
    size_t blsize;

    if (!(blsize = pgp_cipher_block_size(crypt))) {
        RNP_LOG("wrong crypto");
        return RNP_ERROR_BAD_STATE;
    }

    /* 4 RSA secret mpis with cleartext header */
    for (idx = 0; idx < 4; idx++) {
        if (pos + 2 > len) {
            RNP_LOG("bad v3 secret key data");
            return RNP_ERROR_BAD_FORMAT;
        }
        mpilen = (read_uint16(enc + pos) + 7) >> 3;
        memcpy(dec + pos, enc + pos, 2);
        pos += 2;
        if (pos + mpilen > len) {
            RNP_LOG("bad v3 secret key data");
            return RNP_ERROR_BAD_FORMAT;
        }
        pgp_cipher_cfb_decrypt(crypt, dec + pos, enc + pos, mpilen);
        pos += mpilen;
        if (mpilen < blsize) {
            RNP_LOG("bad rsa v3 mpi len");
            return RNP_ERROR_BAD_FORMAT;
        }
        pgp_cipher_cfb_resync(crypt, enc + pos - blsize);
    }

    /* sum16 */
    if (pos + 2 != len) {
        return RNP_ERROR_BAD_FORMAT;
    }
    memcpy(dec + pos, enc + pos, 2);
    return RNP_SUCCESS;
}

static rnp_result_t
parse_secret_key_mpis(pgp_key_pkt_t &key, const uint8_t *mpis, size_t len)
{
    if (!mpis) {
        return RNP_ERROR_NULL_POINTER;
    }

    /* check the cleartext data */
    switch (key.sec_protection.s2k.usage) {
    case PGP_S2KU_NONE:
#if defined(ENABLE_CRYPTO_REFRESH)
        if (key.version == PGP_V6) {
            break; /* checksum removed for v6 and usage byte zero */
        }
        FALLTHROUGH_STATEMENT;
#endif
    case PGP_S2KU_ENCRYPTED: {
        /* calculate and check sum16 of the cleartext */
        if (len < 2) {
            RNP_LOG("No space for checksum.");
            return RNP_ERROR_BAD_FORMAT;
        }
        uint16_t sum = 0;
        len -= 2;
        for (size_t idx = 0; idx < len; idx++) {
            sum += mpis[idx];
        }
        uint16_t expsum = read_uint16(mpis + len);
        if (sum != expsum) {
            RNP_LOG("Wrong key checksum, got 0x%X instead of 0x%X.", (int) sum, (int) expsum);
            return RNP_ERROR_DECRYPT_FAILED;
        }
        break;
    }
    case PGP_S2KU_ENCRYPTED_AND_HASHED: {
        if (len < PGP_SHA1_HASH_SIZE) {
            RNP_LOG("No space for hash");
            return RNP_ERROR_BAD_FORMAT;
        }
        /* calculate and check sha1 hash of the cleartext */
        uint8_t hval[PGP_SHA1_HASH_SIZE];
        try {
            auto hash = rnp::Hash::create(PGP_HASH_SHA1);
            assert(hash->size() == sizeof(hval));
            len -= PGP_SHA1_HASH_SIZE;
            hash->add(mpis, len);
            hash->finish(hval);
        } catch (const std::exception &e) {
            RNP_LOG("hash calculation failed: %s", e.what());
            return RNP_ERROR_BAD_STATE;
        }
        if (memcmp(hval, mpis + len, PGP_SHA1_HASH_SIZE) != 0) {
            return RNP_ERROR_DECRYPT_FAILED;
        }
        break;
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_S2KU_AEAD: {
        break; // nothing to do here
    }
#endif
    default:
        RNP_LOG("unknown s2k usage: %d", (int) key.sec_protection.s2k.usage);
        return RNP_ERROR_BAD_PARAMETERS;
    }

    try {
        /* parse mpis depending on algorithm */
        pgp_packet_body_t body(mpis, len);

        if (!key.material) {
            RNP_LOG("unknown pk alg : %d", (int) key.alg);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (!key.material->parse_secret(body)) {
            return RNP_ERROR_BAD_FORMAT;
        }

        if (body.left()) {
            RNP_LOG("extra data in sec key");
            return RNP_ERROR_BAD_FORMAT;
        }
        return RNP_SUCCESS;
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return RNP_ERROR_GENERIC;
    }
}

#if defined(ENABLE_CRYPTO_REFRESH)
static rnp_result_t
crypt_secret_key_aead(pgp_key_pkt_t *                    key,
                      rnp::secure_vector<uint8_t> const &s2k_derived_key,
                      rnp::secure_vector<uint8_t> const &in_vec,
                      rnp::secure_vector<uint8_t> &      out_vec,
                      bool                               decrypt)
{
    size_t      nonce_len = pgp_cipher_aead_nonce_len(key->sec_protection.aead_alg);
    bool        success = true;
    pgp_crypt_t crypt;
    size_t      keysize = pgp_key_size(key->sec_protection.symm_alg);
    if (!keysize) {
        RNP_LOG("invalid algorithm");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    /* derive kek using HKDF */
    auto                 hkdf = rnp::Hkdf::create(PGP_HASH_SHA256);
    std::vector<uint8_t> kek(keysize);
    std::vector<uint8_t> hkdf_info;
    hkdf_info.push_back(key->tag | 0xC0);
    hkdf_info.push_back(key->version);
    hkdf_info.push_back(key->sec_protection.symm_alg);
    hkdf_info.push_back(key->sec_protection.aead_alg);

    hkdf->extract_expand(NULL,
                         0,
                         s2k_derived_key.data(),
                         s2k_derived_key.size(),
                         hkdf_info.data(),
                         hkdf_info.size(),
                         kek.data(),
                         keysize);

    if (!pgp_cipher_aead_init(&crypt,
                              key->sec_protection.symm_alg,
                              key->sec_protection.aead_alg,
                              kek.data(),
                              decrypt)) {
        secure_clear(kek.data(), kek.size());
        RNP_LOG("failed to init AEAD encryption");
        return RNP_ERROR_ENCRYPT_FAILED;
    }
    secure_clear(kek.data(), kek.size());

    /* set up ad (associated data) */
    std::vector<uint8_t> ad;
    uint8_t              bytes[4];
    // tag and version
    ad.push_back(key->tag | 0xC0);
    ad.push_back(key->version);
    // creation time
    write_uint32(bytes, key->creation_time);
    ad.insert(ad.end(), bytes, bytes + 4);
    // pk alg
    ad.push_back(key->alg);

    // public material
    pgp_packet_body_t material_body(PGP_PKT_RESERVED);
    key->material->write(material_body);
    // also add the key material length for v6
    if (key->version == PGP_V6) {
        write_uint32(bytes, material_body.size());
        ad.insert(ad.end(), bytes, bytes + 4);
    }
    // add public key material itself
    ad.insert(ad.end(), material_body.data(), material_body.data() + material_body.size());

    success = pgp_cipher_aead_set_ad(&crypt, ad.data(), ad.size());
    if (success) {
        success = pgp_cipher_aead_start(&crypt, key->sec_protection.iv, nonce_len);
    }
    if (success) {
        success = pgp_cipher_aead_finish(&crypt, out_vec.data(), in_vec.data(), in_vec.size());
    }

    pgp_cipher_aead_destroy(&crypt);
    if (!success) {
        return RNP_ERROR_DECRYPT_FAILED;
    }

    return RNP_SUCCESS;
}
#endif

rnp_result_t
decrypt_secret_key(pgp_key_pkt_t *key, const char *password)
{
    if (!key) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!is_secret_key_pkt(key->tag)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* mark material as not validated as it may be valid for public part */
    key->material->reset_validity();

    /* check whether data is not encrypted */
    if (!key->sec_protection.s2k.usage) {
        return parse_secret_key_mpis(*key, key->sec_data.data(), key->sec_data.size());
    }

    /* check whether secret key data present */
    if (key->sec_data.empty()) {
        RNP_LOG("No secret key data");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    /* data is encrypted */
    if (!password) {
        return RNP_ERROR_NULL_POINTER;
    }

    if (key->sec_protection.cipher_mode != PGP_CIPHER_MODE_CFB) {
        RNP_LOG("unsupported secret key encryption mode");
        return RNP_ERROR_BAD_PARAMETERS;
    }

#if defined(ENABLE_CRYPTO_REFRESH)
    if ((key->sec_protection.s2k.specifier == PGP_S2KS_ARGON2) &&
        key->sec_protection.s2k.usage != PGP_S2KU_AEAD) {
        RNP_LOG("s2k usage must be AEAD if using Argon2");
        return RNP_ERROR_BAD_PARAMETERS;
    }
#endif

    rnp::secure_array<uint8_t, PGP_MAX_KEY_SIZE> keybuf;
    size_t keysize = pgp_key_size(key->sec_protection.symm_alg);
    if (!keysize ||
        !pgp_s2k_derive_key(&key->sec_protection.s2k, password, keybuf.data(), keysize)) {
        RNP_LOG("failed to derive key");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    try {
        rnp::secure_bytes decdata(key->sec_data.size(), 0);
        pgp_crypt_t       crypt;
        rnp_result_t      ret = RNP_ERROR_GENERIC;

#if defined(ENABLE_CRYPTO_REFRESH)
        /* AEAD case */
        if (key->sec_protection.s2k.usage == PGP_S2KU_AEAD) {
            /* HKDF input keying material is exactly the s2k-derived key */
            rnp::secure_vector<uint8_t> keybuf_vec(keybuf.data(), keybuf.data() + keysize);
            rnp::secure_vector<uint8_t> encr_vec(key->sec_data.data(),
                                                 key->sec_data.data() + key->sec_data.size());

            ret = crypt_secret_key_aead(key, keybuf_vec, encr_vec, decdata, true);
            if (ret) {
                RNP_LOG("could not successfully decrypt key");
                return ret;
            }

            // subtract authentication tag length to get the encrypted data length
            size_t sec_len =
              key->sec_data.size() - pgp_cipher_aead_tag_len(key->sec_protection.aead_alg);
            return parse_secret_key_mpis(*key, decdata.data(), sec_len);
        }
#endif

        if (!pgp_cipher_cfb_start(
              &crypt, key->sec_protection.symm_alg, keybuf.data(), key->sec_protection.iv)) {
            RNP_LOG("failed to start cfb decryption");
            return RNP_ERROR_DECRYPT_FAILED;
        }

        switch (key->version) {
        case PGP_V3:
            if (!is_rsa_key_alg(key->alg)) {
                RNP_LOG("non-RSA v3 key");
                ret = RNP_ERROR_BAD_PARAMETERS;
                break;
            }
            ret = decrypt_secret_key_v3(
              &crypt, decdata.data(), key->sec_data.data(), key->sec_data.size());
            break;
#if defined(ENABLE_CRYPTO_REFRESH)
        case PGP_V6:
            FALLTHROUGH_STATEMENT;
#endif
        case PGP_V4:
        case PGP_V5:
            pgp_cipher_cfb_decrypt(
              &crypt, decdata.data(), key->sec_data.data(), key->sec_data.size());
            ret = RNP_SUCCESS;
            break;
        default:
            ret = RNP_ERROR_BAD_PARAMETERS;
        }

        pgp_cipher_cfb_finish(&crypt);
        if (ret) {
            return ret;
        }

        return parse_secret_key_mpis(*key, decdata.data(), decdata.size());
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return RNP_ERROR_GENERIC;
    }
}

static void
write_secret_key_mpis(pgp_packet_body_t &body, pgp_key_pkt_t &key)
{
    /* add mpis */
    key.material->write_secret(body);

#if defined(ENABLE_CRYPTO_REFRESH)
    if (key.version == PGP_V6 && key.sec_protection.s2k.usage == PGP_S2KU_NONE) {
        return; /* checksum removed for v6 and usage byte zero */
    }
    if (key.sec_protection.s2k.usage == PGP_S2KU_AEAD) {
        return; /* for AEAD we add the authentication tag (later) */
    }
#endif

    /* add sum16 if sha1 is not used */
    if (key.sec_protection.s2k.usage != PGP_S2KU_ENCRYPTED_AND_HASHED) {
        uint16_t sum = 0;
        for (size_t i = 0; i < body.size(); i++) {
            sum += body.data()[i];
        }
        body.add_uint16(sum);
        return;
    }

    /* add sha1 hash */
    auto hash = rnp::Hash::create(PGP_HASH_SHA1);
    hash->add(body.data(), body.size());
    assert(hash->size() == PGP_SHA1_HASH_SIZE);
    body.add(hash->finish());
}

rnp_result_t
encrypt_secret_key(pgp_key_pkt_t *key, const char *password, rnp::RNG &rng)
{
    if (!is_secret_key_pkt(key->tag) || !key->material->secret()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    key->clear_raw();
#if defined(ENABLE_CRYPTO_REFRESH)
    /* check that we either use AEAD or PGP_CIPHER_MODE_CFB */
    if (key->sec_protection.s2k.usage == PGP_S2KU_AEAD) {
        // do nothing
    } else
#endif
      if (key->sec_protection.s2k.usage &&
          (key->sec_protection.cipher_mode != PGP_CIPHER_MODE_CFB)) {
        RNP_LOG("unsupported secret key encryption mode");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    try {
        /* build secret key data */
        pgp_packet_body_t body(PGP_PKT_RESERVED);
        write_secret_key_mpis(body, *key);

        /* check whether data is not encrypted */
        if (key->sec_protection.s2k.usage == PGP_S2KU_NONE) {
            secure_clear(key->sec_data.data(), key->sec_data.size());
            key->sec_data.assign(body.data(), body.data() + body.size());
            return RNP_SUCCESS;
        }
        if (key->version < PGP_V4) {
            RNP_LOG("encryption of v3 keys is not supported");
            return RNP_ERROR_BAD_PARAMETERS;
        }

        /* data is encrypted */
        size_t keysize = pgp_key_size(key->sec_protection.symm_alg);
        size_t blsize = pgp_block_size(key->sec_protection.symm_alg);
        rnp::secure_array<uint8_t, PGP_MAX_KEY_SIZE> keybuf;
        if (!keysize || !blsize) {
            RNP_LOG("wrong symm alg");
            return RNP_ERROR_BAD_PARAMETERS;
        }
        /* generate s2k salt */
        if ((key->sec_protection.s2k.specifier != PGP_S2KS_SIMPLE)) {
            rng.get(key->sec_protection.s2k.salt,
                    key->sec_protection.s2k.salt_size(key->sec_protection.s2k.specifier));
        }
#if defined(ENABLE_CRYPTO_REFRESH)
        /* AEAD case */
        if (key->sec_protection.s2k.usage == PGP_S2KU_AEAD) {
            switch (key->version) {
            case PGP_V4:
                FALLTHROUGH_STATEMENT;
            case PGP_V6:
                break;
            default:
                RNP_LOG("AEAD secret-key encryption only defined for v4 and v6 packets");
                return RNP_ERROR_BAD_STATE;
            }
            /* check for reasonable symmetric algorithm */
            switch (key->sec_protection.symm_alg) {
            case PGP_SA_AES_128:
                FALLTHROUGH_STATEMENT;
            case PGP_SA_AES_192:
                FALLTHROUGH_STATEMENT;
            case PGP_SA_AES_256:
                FALLTHROUGH_STATEMENT;
            case PGP_SA_TWOFISH:
                FALLTHROUGH_STATEMENT;
            case PGP_SA_CAMELLIA_128:
                FALLTHROUGH_STATEMENT;
            case PGP_SA_CAMELLIA_192:
                FALLTHROUGH_STATEMENT;
            case PGP_SA_CAMELLIA_256:
                break;
            default:
                RNP_LOG("Not using outdated symmetric algorithm in combination with AEAD "
                        "encryption");
                return RNP_ERROR_BAD_PARAMETERS;
            }

            rnp::secure_vector<uint8_t> key_vec(keysize);

            // For OpenPGP AEAD modes (OCB, EAX, GCM) ciphertext len = plaintext len + tag len
            size_t tag_len = pgp_cipher_aead_tag_len(key->sec_protection.aead_alg);
            size_t ciphertext_size = body.size() + tag_len;
            rnp::secure_vector<uint8_t> encdata(ciphertext_size);

            /* generate IV */
            size_t nonce_len = pgp_cipher_aead_nonce_len(key->sec_protection.aead_alg);
            rng.get(key->sec_protection.iv, nonce_len);
            /* derive key */
            if (!pgp_s2k_derive_key(
                  &key->sec_protection.s2k, password, key_vec.data(), keysize)) {
                RNP_LOG("failed to derive key");
                return RNP_ERROR_BAD_PARAMETERS;
            }

            rnp::secure_vector<uint8_t> plaintext(body.data(), body.data() + body.size());
            rnp_result_t ret = crypt_secret_key_aead(key, key_vec, plaintext, encdata, false);
            if (ret) {
                RNP_LOG("could not successfully encrypt key");
                return ret;
            }

            secure_clear(key->sec_data.data(), key->sec_data.size());
            key->sec_data.assign(encdata.data(), encdata.data() + encdata.size());
            /* cleanup cleartext fields */
            key->material->clear_secret();
            return RNP_SUCCESS;
        }
#endif
        /* CFB case */
        /* generate IV */
        rng.get(key->sec_protection.iv, blsize);

        /* derive key */
        if (!pgp_s2k_derive_key(&key->sec_protection.s2k, password, keybuf.data(), keysize)) {
            RNP_LOG("failed to derive key");
            return RNP_ERROR_BAD_PARAMETERS;
        }
        /* encrypt sec data */
        pgp_crypt_t crypt;
        if (!pgp_cipher_cfb_start(
              &crypt, key->sec_protection.symm_alg, keybuf.data(), key->sec_protection.iv)) {
            RNP_LOG("failed to start cfb encryption");
            return RNP_ERROR_ENCRYPT_FAILED;
        }
        pgp_cipher_cfb_encrypt(&crypt, body.data(), body.data(), body.size());
        pgp_cipher_cfb_finish(&crypt);
        secure_clear(key->sec_data.data(), key->sec_data.size());
        key->sec_data.assign(body.data(), body.data() + body.size());
        /* cleanup cleartext fields */
        key->material->clear_secret();
        return RNP_SUCCESS;
    } catch (const std::exception &e) {
        RNP_LOG("%s", e.what());
        return RNP_ERROR_GENERIC;
    }
}

bool
pgp_userid_pkt_t::operator==(const pgp_userid_pkt_t &src) const
{
    return (tag == src.tag) && (uid == src.uid);
}

bool
pgp_userid_pkt_t::operator!=(const pgp_userid_pkt_t &src) const
{
    return !(*this == src);
}
void
pgp_userid_pkt_t::write(pgp_dest_t &dst) const
{
    if ((tag != PGP_PKT_USER_ID) && (tag != PGP_PKT_USER_ATTR)) {
        RNP_LOG("wrong userid tag");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    if (!raw_packet.empty()) {
        dst_write(&dst, raw_packet.data(), raw_packet.size());
        return;
    }

    pgp_packet_body_t pktbody(tag);
    pktbody.add(uid.data(), uid.size());
    pktbody.write(dst);
}

rnp_result_t
pgp_userid_pkt_t::parse(pgp_source_t &src)
{
    clear_raw();
    /* check the tag */
    int stag = stream_pkt_type(src);
    if ((stag != PGP_PKT_USER_ID) && (stag != PGP_PKT_USER_ATTR)) {
        RNP_LOG("wrong userid tag: %d", stag);
        return RNP_ERROR_BAD_FORMAT;
    }

    pgp_packet_body_t pkt(PGP_PKT_RESERVED);
    rnp_result_t      res = pkt.read(src);
    if (res) {
        return res;
    }
    /* preserve the exact packet bytes as read */
    pkt.raw_into(raw_packet);

    /* userid type, i.e. tag */
    tag = (pgp_pkt_type_t) stag;
    uid.resize(pkt.size());
    if (pkt.size()) {
        std::memcpy(uid.data(), pkt.data(), pkt.size());
    }
    return RNP_SUCCESS;
}

pgp_key_pkt_t::pgp_key_pkt_t(const pgp_key_pkt_t &src, bool pubonly)
{
    if (pubonly && is_secret_key_pkt(src.tag)) {
        tag = (src.tag == PGP_PKT_SECRET_KEY) ? PGP_PKT_PUBLIC_KEY : PGP_PKT_PUBLIC_SUBKEY;
    } else {
        tag = src.tag;
    }
    version = src.version;
    creation_time = src.creation_time;
    alg = src.alg;
    v3_days = src.v3_days;
    v5_pub_len = src.v5_pub_len;
    pub_data = src.pub_data;
    material = src.material ? src.material->clone() : nullptr;
    if (pubonly) {
        if (material) {
            material->clear_secret();
        }
        sec_data.resize(0);
        v5_s2k_len = 0;
        v5_sec_len = 0;
        sec_protection = {};
        /* a public key packet is unchanged by a public-only copy, so its raw bytes
         * remain valid; a secret key packet is rewritten as a public one instead */
        if (!is_secret_key_pkt(src.tag)) {
            raw_packet = src.raw_packet;
        }
        return;
    }
    sec_data = src.sec_data;
    v5_s2k_len = src.v5_s2k_len;
    v5_sec_len = src.v5_sec_len;
    sec_protection = src.sec_protection;
    raw_packet = src.raw_packet;
}

pgp_key_pkt_t::pgp_key_pkt_t(pgp_key_pkt_t &&src)
{
    tag = src.tag;
    version = src.version;
    creation_time = src.creation_time;
    alg = src.alg;
    v3_days = src.v3_days;
    pub_data = std::move(src.pub_data);
    material = std::move(src.material);
    sec_data = std::move(src.sec_data);
    v5_s2k_len = src.v5_s2k_len;
    v5_sec_len = src.v5_sec_len;
    v5_pub_len = src.v5_pub_len;
    sec_protection = src.sec_protection;
    raw_packet = std::move(src.raw_packet);
}

pgp_key_pkt_t &
pgp_key_pkt_t::operator=(pgp_key_pkt_t &&src)
{
    if (this == &src) {
        return *this;
    }
    tag = src.tag;
    version = src.version;
    creation_time = src.creation_time;
    alg = src.alg;
    v3_days = src.v3_days;
    v5_pub_len = src.v5_pub_len;
    pub_data = std::move(src.pub_data);
    material = std::move(src.material);
    secure_clear(sec_data.data(), sec_data.size());
    sec_data = std::move(src.sec_data);
    v5_s2k_len = src.v5_s2k_len;
    v5_sec_len = src.v5_sec_len;
    sec_protection = src.sec_protection;
    raw_packet = std::move(src.raw_packet);
    return *this;
}

pgp_key_pkt_t &
pgp_key_pkt_t::operator=(const pgp_key_pkt_t &src)
{
    if (this == &src) {
        return *this;
    }
    tag = src.tag;
    version = src.version;
    creation_time = src.creation_time;
    alg = src.alg;
    v3_days = src.v3_days;
    v5_pub_len = src.v5_pub_len;
    pub_data = src.pub_data;
    material = src.material ? src.material->clone() : nullptr;
    secure_clear(sec_data.data(), sec_data.size());
    sec_data = std::move(src.sec_data);
    v5_s2k_len = src.v5_s2k_len;
    v5_sec_len = src.v5_sec_len;
    sec_protection = src.sec_protection;
    clear_raw();
    raw_packet = src.raw_packet;
    return *this;
}

pgp_key_pkt_t::~pgp_key_pkt_t()
{
    secure_clear(sec_data.data(), sec_data.size());
}

void
pgp_key_pkt_t::clear_raw() noexcept
{
    rnp::secure_bytes().swap(raw_packet);
}

void
pgp_key_pkt_t::set_raw_packet(const uint8_t *data, size_t len)
{
    clear_raw();
    if (data && len) {
        raw_packet.assign(data, data + len);
    }
}

void
pgp_key_pkt_t::make_s2k_params(pgp_packet_body_t &hbody)
{
    switch (sec_protection.s2k.usage) {
    case PGP_S2KU_NONE:
        break;
    case PGP_S2KU_ENCRYPTED:
    case PGP_S2KU_ENCRYPTED_AND_HASHED: {
        hbody.add_byte(sec_protection.symm_alg);
        hbody.add(sec_protection.s2k, version);
        if (sec_protection.s2k.specifier != PGP_S2KS_EXPERIMENTAL) {
            size_t blsize = pgp_block_size(sec_protection.symm_alg);
            if (!blsize) {
                RNP_LOG("wrong block size");
                throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
            }
            hbody.add(sec_protection.iv, blsize);
        }
        break;
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_S2KU_AEAD: {
        hbody.add_byte(sec_protection.symm_alg);
        hbody.add_byte(sec_protection.aead_alg);
        hbody.add(sec_protection.s2k, version);
        size_t nonce_len = pgp_cipher_aead_nonce_len(sec_protection.aead_alg);
        if (!nonce_len) {
            RNP_LOG("invalid nonce size");
            throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
        }
        hbody.add(sec_protection.iv, nonce_len);
        break;
    }
#endif
    default:
        RNP_LOG("wrong s2k usage");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
}

void
pgp_key_pkt_t::write(pgp_dest_t &dst)
{
    if (!is_key_pkt(tag)) {
        RNP_LOG("wrong key tag");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    if (!raw_packet.empty()) {
        dst_write(&dst, raw_packet.data(), raw_packet.size());
        return;
    }
    if (pub_data.empty()) {
        fill_hashed_data();
    }

    pgp_packet_body_t pktbody(tag);
    /* all public key data is written in hashed_data */
    pktbody.add(pub_data);
    /* if we have public key then we do not need further processing */
    if (!is_secret_key_pkt(tag)) {
        pktbody.write(dst);
        return;
    }

    /* secret key fields should be pre-populated in sec_data field */
    if ((sec_protection.s2k.specifier != PGP_S2KS_EXPERIMENTAL) && sec_data.empty()) {
        RNP_LOG("secret key data is not populated");
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }
    pktbody.add_byte(sec_protection.s2k.usage);
    if (version == PGP_V5) {
        pktbody.add_byte(v5_s2k_len);
    }

    pgp_packet_body_t s2k_params(tag);
    make_s2k_params(s2k_params);
#if defined(ENABLE_CRYPTO_REFRESH)
    if ((version == PGP_V6) && (sec_protection.s2k.usage != PGP_S2KU_NONE)) {
        // V6 packages contain the count of the optional 1-byte parameters
        pktbody.add_byte(s2k_params.size());
    }
#endif
    pktbody.add(s2k_params.data(), s2k_params.size());

    if (version == PGP_V5) {
        pktbody.add_uint32(sec_data.size());
    }
    /* if key is stored on card, or exported via gpg --export-secret-subkeys, then
     * sec_data is empty */
    pktbody.add(sec_data);
    pktbody.write(dst);
}

rnp_result_t
pgp_key_pkt_t::parse(pgp_source_t &src)
{
    clear_raw();
    /* check the key tag */
    int atag = stream_pkt_type(src);
    if (!is_key_pkt(atag)) {
        RNP_LOG("wrong key packet tag: %d", atag);
        return RNP_ERROR_BAD_FORMAT;
    }

    pgp_packet_body_t pkt((pgp_pkt_type_t) atag);
    /* Read the packet into memory */
    rnp_result_t res = pkt.read(src);
    if (res) {
        return res;
    }
    /* preserve the exact packet bytes as read, even if parsing fails below */
    pkt.raw_into(raw_packet);
    /* key type, i.e. tag */
    tag = (pgp_pkt_type_t) atag;
    /* version */
    uint8_t ver = 0;
    if (!pkt.get(ver)) {
        RNP_LOG("unable to retrieve key packet version");
        return RNP_ERROR_BAD_FORMAT;
    }
    if (!pgp::packet_spec((pgp_pkt_type_t) atag).supports_version(ver)) {
        RNP_LOG("wrong key packet version");
        return RNP_ERROR_BAD_FORMAT;
    }
    version = (pgp_version_t) ver;
    /* creation time */
    if (!pkt.get(creation_time)) {
        return RNP_ERROR_BAD_FORMAT;
    }
    /* v3: validity days */
    if ((version < PGP_V4) && !pkt.get(v3_days)) {
        return RNP_ERROR_BAD_FORMAT;
    }
    /* key algorithm */
    uint8_t analg = 0;
    if (!pkt.get(analg)) {
        return RNP_ERROR_BAD_FORMAT;
    }
    alg = (pgp_pubkey_alg_t) analg;
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if (tag == PGP_PKT_PERSISTENT_SYMMETRIC_KEY) {
        /* draft-ietf-openpgp-persistent-symmetric-keys: only version 6 is
         * defined (enforced by the packet metadata), the algorithm field is
         * the special algorithm ID 0, and the body layout is identical to the
         * v6 secret key packet. */
        if (analg != 0) {
            RNP_LOG("persistent symmetric key packet must use algorithm ID 0");
            return RNP_ERROR_BAD_FORMAT;
        }
        alg = PGP_PKA_PERSISTENT_SYMMETRIC;
    }
#endif
    material = pgp::KeyMaterial::create(alg);
    if (!material) {
        /* Unknown or unsupported-in-this-build algorithm (for example a PQC
         * algorithm when the build has ENABLE_PQC off, issue #2370). The whole
         * packet is already framed and read, so skip the rest of it and let the
         * caller skip the key while continuing with the rest of the keyring. */
        const char *legacy = legacy_pqc_alg_description(alg);
        if (legacy) {
            RNP_LOG("%s; the key cannot be read and must be regenerated", legacy);
        } else {
            RNP_LOG("unknown key algorithm: %d", (int) alg);
        }
        pkt.skip(pkt.left());
        return RNP_ERROR_NOT_SUPPORTED;
    }
    switch (version) {
    case PGP_V2:
    case PGP_V3:
        /* v3 keys must be RSA-only */
        if (!is_rsa_key_alg(alg)) {
            RNP_LOG("wrong v3 pk algorithm");
            return RNP_ERROR_BAD_FORMAT;
        }
        break;
    case PGP_V5:
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_V6:
#endif
        /* v5-v6 public key material length  */
        if (!pkt.get(v5_pub_len)) {
            RNP_LOG("failed to get v5 octet count field");
            return RNP_ERROR_BAD_FORMAT;
        }
        if (is_public_key_pkt(atag) && (v5_pub_len != pkt.left())) {
            RNP_LOG("v5 octet count mismatch");
            return RNP_ERROR_BAD_FORMAT;
        }
        break;
    default:;
    }

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    /* PQC only for v6 keys aside from MLKEM768+X25519 */
    if (rnp::Key::is_pqc_v6_only_alg(alg) && version < PGP_V6) {
        RNP_LOG("Invalid algorithm for key version");
        return RNP_ERROR_BAD_FORMAT;
    }
#endif

    /* algorithm specific fields */
    if (!material->parse(pkt)) {
        return RNP_ERROR_BAD_FORMAT;
    }

    /* fill hashed data used for signatures */
    pub_data.assign(pkt.data(), pkt.data() + pkt.size() - pkt.left());

    /* the algorithm-specific fields must exactly fill a public key packet
     * body; secret key packets continue with the protection fields below */
    if (!is_secret_key_pkt(tag) && pkt.left()) {
        RNP_LOG("extra data at the end of the key packet");
        return RNP_ERROR_BAD_FORMAT;
    }

    /* secret key fields if any */
    if (is_secret_key_pkt(tag)) {
        uint8_t usage = 0;
        if (!pkt.get(usage)) {
            RNP_LOG("failed to read key protection");
            return RNP_ERROR_BAD_FORMAT;
        }
#if defined(ENABLE_CRYPTO_REFRESH)
        if (version == PGP_V6 && usage == 255) {
            RNP_LOG(
              "Error when parsing S2K usage: A version 6 packet MUST NOT use the value 255.");
            return RNP_ERROR_BAD_FORMAT;
        }
#endif
        sec_protection.s2k.usage = (pgp_s2k_usage_t) usage;
        sec_protection.cipher_mode = PGP_CIPHER_MODE_CFB;

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
        /* Protected persistent symmetric key material MUST use AEAD
         * (S2K usage 253); legacy CFB protection is not permitted. */
        if ((tag == PGP_PKT_PERSISTENT_SYMMETRIC_KEY) &&
            (sec_protection.s2k.usage != PGP_S2KU_NONE) &&
            (sec_protection.s2k.usage != PGP_S2KU_AEAD)) {
            RNP_LOG("persistent symmetric key material must use AEAD protection "
                    "or be unprotected");
            return RNP_ERROR_BAD_FORMAT;
        }
#endif

        /* v5 s2k length, ignored for now */
        if (version == PGP_V5) {
            if (!pkt.get(v5_s2k_len)) {
                RNP_LOG("failed to read v5 s2k len");
                return RNP_ERROR_BAD_FORMAT;
            }
        }
#if defined(ENABLE_CRYPTO_REFRESH)
        if (version == PGP_V6 && sec_protection.s2k.usage != PGP_S2KU_NONE) {
            // v6 packets contain the count of the following parameters
            // ignored for now
            uint8_t bt;
            if (!pkt.get(bt)) {
                RNP_LOG("failed to read s2k parameter length");
                return RNP_ERROR_BAD_FORMAT;
            }
        }
#endif

        switch (sec_protection.s2k.usage) {
        case PGP_S2KU_NONE:
            break;
        case PGP_S2KU_ENCRYPTED:
        case PGP_S2KU_ENCRYPTED_AND_HASHED: {
            /* we have s2k */
            uint8_t salg = 0;
            if (!pkt.get(salg)) {
                RNP_LOG("failed to read key protection (symmetric alg)");
                return RNP_ERROR_BAD_FORMAT;
            }
#if defined(ENABLE_CRYPTO_REFRESH)
            if (version == PGP_V6) {
                // V6 packages contain the length of the following field
                uint8_t s2k_specifier_len;
                if (!pkt.get(s2k_specifier_len)) {
                    RNP_LOG("failed to read key protection (s2k specifier length)");
                    return RNP_ERROR_BAD_FORMAT;
                }
            }
#endif
            if (!pkt.get(sec_protection.s2k)) {
                RNP_LOG("failed to read key protection (s2k)");
                return RNP_ERROR_BAD_FORMAT;
            }
            sec_protection.symm_alg = (pgp_symm_alg_t) salg;
            break;
        }
#if defined(ENABLE_CRYPTO_REFRESH)
        case PGP_S2KU_AEAD: {
            uint8_t symm_alg = 0;
            uint8_t aead_alg = 0;
            if (!pkt.get(symm_alg)) {
                RNP_LOG("failed to read key protection (symmetric alg)");
                return RNP_ERROR_BAD_FORMAT;
            }
            if (!pkt.get(aead_alg)) {
                RNP_LOG("failed to read key protection (aead alg)");
                return RNP_ERROR_BAD_FORMAT;
            }
            if (version == PGP_V6) {
                // V6 packages contain the length of the following field
                uint8_t s2k_specifier_len;
                if (!pkt.get(s2k_specifier_len)) {
                    RNP_LOG("failed to read key protection (s2k specifier length)");
                    return RNP_ERROR_BAD_FORMAT;
                }
            }
            if (!pkt.get(sec_protection.s2k)) {
                RNP_LOG("failed to read key protection (s2k)");
                return RNP_ERROR_BAD_FORMAT;
            }
            sec_protection.symm_alg = (pgp_symm_alg_t) symm_alg;
            sec_protection.aead_alg = (pgp_aead_alg_t) aead_alg;
            break;
        }
#endif
        default:
            /* old-style: usage is symmetric algorithm identifier */
            sec_protection.symm_alg = (pgp_symm_alg_t) usage;
            sec_protection.s2k.usage = PGP_S2KU_ENCRYPTED;
            sec_protection.s2k.specifier = PGP_S2KS_SIMPLE;
            sec_protection.s2k.hash_alg = PGP_HASH_MD5;
            break;
        }

        /* iv */
        if ((sec_protection.s2k.usage != PGP_S2KU_NONE)
#if defined(ENABLE_CRYPTO_REFRESH)
            && (sec_protection.s2k.usage != PGP_S2KU_AEAD)
#endif
            && (sec_protection.s2k.specifier != PGP_S2KS_EXPERIMENTAL)) {
            size_t bl_size = pgp_block_size(sec_protection.symm_alg);
            if (!bl_size || !pkt.get(sec_protection.iv, bl_size)) {
                RNP_LOG("failed to read iv");
                return RNP_ERROR_BAD_FORMAT;
            }
        }
#if defined(ENABLE_CRYPTO_REFRESH)
        else if ((sec_protection.s2k.usage == PGP_S2KU_AEAD) &&
                 (sec_protection.s2k.specifier != PGP_S2KS_EXPERIMENTAL)) {
            size_t nonce_len = pgp_cipher_aead_nonce_len(sec_protection.aead_alg);
            if (!nonce_len || !pkt.get(sec_protection.iv, nonce_len)) {
                RNP_LOG("failed to read iv");
                return RNP_ERROR_BAD_FORMAT;
            }
        }
#endif

        /* v5 secret key fields length */
        if (version == PGP_V5) {
            if (!pkt.get(v5_sec_len)) {
                RNP_LOG("failed to read v5 secret fields length");
                return RNP_ERROR_BAD_FORMAT;
            }
            if (v5_sec_len != pkt.left()) {
                RNP_LOG("v5 secret fields length mismatch");
                return RNP_ERROR_BAD_FORMAT;
            }
        }

        /* encrypted/cleartext secret MPIs are left */
        size_t sec_len = pkt.left();
        sec_data.resize(sec_len);
        if (sec_len && !pkt.get(sec_data.data(), sec_len)) {
            return RNP_ERROR_BAD_STATE;
        }
    }

    if (pkt.left()) {
        RNP_LOG("extra %zu bytes in key packet", pkt.left());
        return RNP_ERROR_BAD_FORMAT;
    }
    return RNP_SUCCESS;
}

void
pgp_key_pkt_t::fill_hashed_data()
{
    clear_raw();
    /* we don't have a need to write v2-v3 signatures */
    switch (version) {
    case PGP_V4:
        break;
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_V6:
        break;
#endif
    default:
        RNP_LOG("unknown key version %d", (int) version);
        throw rnp::rnp_exception(RNP_ERROR_BAD_PARAMETERS);
    }

    pgp_packet_body_t hbody(PGP_PKT_RESERVED);
    hbody.add_byte(version);
    hbody.add_uint32(creation_time);
    /* The persistent symmetric algorithm's wire ID is 0; the internal
     * representation is PGP_PKA_PERSISTENT_SYMMETRIC. */
    hbody.add_byte(alg == PGP_PKA_PERSISTENT_SYMMETRIC ? 0 : alg);

    /* Algorithm specific fields */
    pgp_packet_body_t alg_spec_fields(PGP_PKT_RESERVED);
    material->write(alg_spec_fields);
#if defined(ENABLE_CRYPTO_REFRESH)
    if (version == PGP_V6) {
        hbody.add_uint32(alg_spec_fields.size());
    }
#endif
    hbody.add(alg_spec_fields.data(), alg_spec_fields.size());
    pub_data.assign(hbody.data(), hbody.data() + hbody.size());
}

pgp_transferable_subkey_t::pgp_transferable_subkey_t(const pgp_transferable_subkey_t &src,
                                                     bool                             pubonly)
{
    subkey = pgp_key_pkt_t(src.subkey, pubonly);
    signatures = src.signatures;
    for (const auto &rp : src.raw_packets) {
        if (!pubonly || !(rp.secret || is_secret_key_pkt(rp.tag))) {
            raw_packets.push_back(rp);
        }
    }
}

pgp_transferable_key_t::pgp_transferable_key_t(const pgp_transferable_key_t &src, bool pubonly)
{
    key = pgp_key_pkt_t(src.key, pubonly);
    userids = src.userids;
    subkeys = src.subkeys;
    signatures = src.signatures;
    for (const auto &rp : src.raw_packets) {
        if (!pubonly || !(rp.secret || is_secret_key_pkt(rp.tag))) {
            raw_packets.push_back(rp);
        }
    }
}
