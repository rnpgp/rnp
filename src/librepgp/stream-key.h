/*
 * Copyright (c) 2018-2025, [Ribose Inc](https://www.ribose.com).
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

#ifndef STREAM_KEY_H_
#define STREAM_KEY_H_

#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>
#include "rnp.h"
#include "stream-common.h"
#include "stream-sig.h"
#include "stream-packet.h"
#include "key_material.hpp"

/** Struct to hold a key packet. May contain public or private key/subkey */
typedef struct pgp_key_pkt_t {
    pgp_pkt_type_t   tag;           /* packet tag: public key/subkey or private key/subkey */
    pgp_version_t    version;       /* Key packet version */
    uint32_t         creation_time; /* Key creation time */
    pgp_pubkey_alg_t alg;
    uint16_t         v3_days;    /* v2/v3 validity time */
    uint32_t         v5_pub_len; /* v5 public key material length */

    std::vector<uint8_t> pub_data; /* key's hashed data used for signature calculation */

    std::unique_ptr<pgp::KeyMaterial> material;

    /* secret key data, if available. sec_len == 0, sec_data == NULL for public key/subkey */
    pgp_key_protection_t sec_protection;
    std::vector<uint8_t> sec_data;
    uint8_t              v5_s2k_len;
    uint32_t             v5_sec_len;

    /* exact raw packet bytes (header and body) as read from the source, if available.
     * May contain unprotected secret key material in the clear, so the storage is wiped
     * on release. */
    rnp::secure_bytes raw_packet;

    pgp_key_pkt_t()
        : tag(PGP_PKT_RESERVED), version(PGP_VUNKNOWN), creation_time(0), alg(PGP_PKA_NOTHING),
          v3_days(0), v5_pub_len(0), material(nullptr), sec_protection({}), v5_s2k_len(0),
          v5_sec_len(0){};
    pgp_key_pkt_t(const pgp_key_pkt_t &src, bool pubonly = false);
    pgp_key_pkt_t(pgp_key_pkt_t &&src);
    pgp_key_pkt_t &operator=(pgp_key_pkt_t &&src);
    pgp_key_pkt_t &operator=(const pgp_key_pkt_t &src);
    ~pgp_key_pkt_t();

    bool
    has_raw() const noexcept
    {
        return !raw_packet.empty();
    }
    /** @brief Wipe and drop the captured raw packet bytes (before modifying the packet). */
    void clear_raw() noexcept;
    /** @brief Restore the raw packet bytes, e.g. from the keyring cache. */
    void set_raw_packet(const uint8_t *data, size_t len);

    void         write(pgp_dest_t &dst);
    rnp_result_t parse(pgp_source_t &src);
    /** @brief Fills the hashed (signed) data part of the key packet. Must be called before
     *         pgp_key_pkt_t::write() on the newly generated key */
    void fill_hashed_data();

  private:
    /* create the contents of the algorithm specific public key fields in a separate packet */
    void make_s2k_params(pgp_packet_body_t &hbody);
} pgp_key_pkt_t;

/* A raw packet kept as read from the source, including its header, when it cannot be
 * represented in the parsed structures (malformed or unsupported packets). The `secret`
 * flag classifies the packet for writing to the public or secret keyring. */
typedef struct pgp_raw_packet_t {
    pgp_pkt_type_t    tag{PGP_PKT_RESERVED};
    bool              secret{false};
    rnp::secure_bytes data{};
} pgp_raw_packet_t;

/* userid/userattr with all the corresponding signatures */
typedef struct pgp_transferable_userid_t {
    pgp_userid_pkt_t     uid;
    pgp::pkt::Signatures signatures;
} pgp_transferable_userid_t;

/* subkey with all corresponding signatures */
typedef struct pgp_transferable_subkey_t {
    pgp_key_pkt_t                 subkey;
    pgp::pkt::Signatures          signatures;
    std::vector<pgp_raw_packet_t> raw_packets;

    pgp_transferable_subkey_t() = default;
    pgp_transferable_subkey_t(const pgp_transferable_subkey_t &src, bool pubonly = false);
    pgp_transferable_subkey_t &operator=(const pgp_transferable_subkey_t &) = default;
} pgp_transferable_subkey_t;

/* transferable key with userids, subkeys and revocation signatures */
typedef struct pgp_transferable_key_t {
    pgp_key_pkt_t                          key; /* main key packet */
    std::vector<pgp_transferable_userid_t> userids;
    std::vector<pgp_transferable_subkey_t> subkeys;
    pgp::pkt::Signatures                   signatures;
    /* malformed or unsupported packets that could not be parsed into the structures above */
    std::vector<pgp_raw_packet_t> raw_packets;

    pgp_transferable_key_t() = default;
    pgp_transferable_key_t(const pgp_transferable_key_t &src, bool pubonly = false);
    pgp_transferable_key_t &operator=(const pgp_transferable_key_t &) = default;
} pgp_transferable_key_t;

/* sequence of OpenPGP transferable keys */
typedef struct pgp_key_sequence_t {
    std::vector<pgp_transferable_key_t> keys;
    /* malformed or unsupported primary key groups skipped during the load */
    std::vector<pgp_raw_packet_t> raw_packets;
} pgp_key_sequence_t;

/* A key or key component that failed to parse or is unsupported, recorded during a
 * (possibly permissive) key load so the caller can report it. */
typedef struct pgp_key_parse_error_t {
    uint64_t         offset{0};             /* offset in the decoded input */
    pgp_pkt_type_t   tag{PGP_PKT_RESERVED}; /* packet type that failed */
    rnp_result_t     code{RNP_ERROR_GENERIC};
    pgp::Fingerprint fingerprint{}; /* primary key fingerprint, if known */
} pgp_key_parse_error_t;

/**
 * @brief Whether a key-loading error may be skipped instead of failing the load.
 *
 * Unsupported-algorithm entries (RNP_ERROR_NOT_SUPPORTED) are always skippable,
 * regardless of the lenient mode. Malformed entries (RNP_ERROR_BAD_FORMAT) are
 * skippable only in the lenient (skiperrors) mode. Any other error is fatal.
 */
bool error_skippable(rnp_result_t ret, bool skiperrors) noexcept;

/**
 * @brief Describe a provisional post-quantum algorithm identifier used by rnp 0.18.x.
 *
 * rnp 0.18.x used public key algorithm identifiers 105 to 119 for the post-quantum
 * algorithms while their specification was still a draft. RFC 9980 specifies identifiers 30
 * to 36, and the Internet-Draft draft-ietf-openpgp-nist-bp-comp specifies identifiers 37 to
 * 44. The composite algorithms also use other elliptic curves now, so a key that carries a
 * provisional identifier cannot be read. The identifiers are recognized to explain why such
 * a key is skipped.
 *
 * @param alg public key algorithm identifier from a key packet
 * @return a description of the identifier, or nullptr if alg is not one of them
 */
const char *legacy_pqc_alg_description(pgp_pubkey_alg_t alg) noexcept;

/* Process single primary key or subkey, skipping all key-related packets on error.
   If key.key.tag is zero, then (on success) result is subkey and it is stored in
   key.subkeys[0].
   If returns RNP_ERROR_BAD_FORMAT then some packets failed parsing, but still key may contain
   successfully read key or subkey.
*/
rnp_result_t process_pgp_key_auto(pgp_source_t &                      src,
                                  pgp_transferable_key_t &            key,
                                  bool                                allowsub,
                                  bool                                skiperrors,
                                  std::vector<pgp_key_parse_error_t> *errors = nullptr);

rnp_result_t process_pgp_keys(pgp_source_t &                      src,
                              pgp_key_sequence_t &                keys,
                              bool                                skiperrors,
                              std::vector<pgp_key_parse_error_t> *errors = nullptr);

/* Skip packets which must be ignored per RFC 9580: unknown non-critical packets
 * (type IDs 40-63) and padding packets. Returns false on a read error. */
bool skip_ignorable_packets(pgp_source_t &src);

rnp_result_t process_pgp_key(pgp_source_t &                      src,
                             pgp_transferable_key_t &            key,
                             bool                                skiperrors,
                             std::vector<pgp_key_parse_error_t> *errors = nullptr);

rnp_result_t process_pgp_subkey(pgp_source_t &                      src,
                                pgp_transferable_subkey_t &         subkey,
                                bool                                skiperrors,
                                std::vector<pgp_key_parse_error_t> *errors = nullptr,
                                const pgp_key_pkt_t *               owner = nullptr);

rnp_result_t decrypt_secret_key(pgp_key_pkt_t *key, const char *password);

rnp_result_t encrypt_secret_key(pgp_key_pkt_t *key, const char *password, rnp::RNG &rng);

#endif
