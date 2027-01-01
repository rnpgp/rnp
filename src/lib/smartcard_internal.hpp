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
 * 2.  Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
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

#ifndef RNP_SMARTCARD_INTERNAL_HPP_
#define RNP_SMARTCARD_INTERNAL_HPP_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>
#include "repgp/repgp_def.h"

namespace rnp {
namespace smartcard {

/* Pure parsing and APDU helpers of the PC/SC OpenPGP card driver. They are
 * separated from the transport so that tests and fuzzers can exercise them
 * without a card. */

struct Tlv {
    uint16_t             tag{};
    std::vector<uint8_t> value;
};

struct KeyAttr {
    uint8_t              alg{};
    uint16_t             rsa_bits{};
    uint16_t             rsa_e_bits{};
    uint8_t              rsa_format{};
    std::vector<uint8_t> oid;
    /* Optional trailing ECC import format byte following the curve OID
     * (0xFF = public key included in the private key template). */
    bool    ecc_has_format{};
    uint8_t ecc_format{};
    /* Complete algorithm attribute template as returned by the card, so that
     * attributes for unknown algorithms are preserved for reporting. */
    std::vector<uint8_t> raw;
};

/* DO C4 (PW status bytes): lengths, formats and remaining retry counters. */
struct PinStatus {
    bool    pw1_single_use{};
    uint8_t max_pw1{};
    uint8_t max_rc{};
    uint8_t max_pw3{};
    bool    pw1_pin_block2{};
    bool    pw3_pin_block2{};
    uint8_t retry_pw1{};
    uint8_t retry_rc{};
    uint8_t retry_pw3{};
};

/* DO C0 (extended capabilities), first byte flags. */
struct ExtCaps {
    bool sm{};
    bool get_challenge{};
    bool key_import{};
    bool chv_status_changeable{};
    bool private_dos{};
    bool algo_attr_change{};
    bool decrypt{};
    bool kdf{};
};

struct CardInfo {
    std::vector<uint8_t> aid;
    KeyAttr              attrs[3];
    bool                 has_fprs[3]{};
    std::vector<uint8_t> fprs[3];
    bool                 cmd_chaining{false};
    bool                 ext_lc_le{false};
    uint8_t              version_major{};
    uint8_t              version_minor{};
    /* Last status indicator byte of the historical bytes: 0 = no information,
     * 3 = initialisation state, 5 = operational state. */
    uint8_t   state{};
    bool      has_pins{false};
    PinStatus pins{};
    bool      has_caps{false};
    ExtCaps   caps{};
};

struct ApduResult {
    std::vector<uint8_t> data;
    uint16_t             sw{};

    bool
    ok() const
    {
        return sw == 0x9000;
    }
};

/* Parse a sequence of BER-TLV objects (two-byte tags for tag numbers >= 31,
 * short and 0x81/0x82 length forms). Returns false on malformed input. */
bool parse_tlvs(const uint8_t *data, size_t len, std::vector<Tlv> &tlvs);

/* First TLV with the given tag, or nullptr. */
const Tlv *find_tlv(const std::vector<Tlv> &tlvs, uint16_t tag);

/* Parse a card algorithm attribute template (DO C1-C3). */
void parse_key_attr(const std::vector<uint8_t> &val, KeyAttr &attr);

/* Parse the PW status bytes (DO C4). Returns false if the value is malformed. */
bool parse_pw_status(const std::vector<uint8_t> &val, PinStatus &out);

/* Parse the extended capabilities (DO C0). Returns false if the value is empty. */
bool parse_ext_caps(const std::vector<uint8_t> &val, ExtCaps &out);

/* Last status indicator byte of the historical bytes: 0 = no information,
 * 3 = initialisation state, 5 = operational state. */
uint8_t historical_state(const std::vector<uint8_t> &hb);

/* Whether a KDF data object (DO 00F9) enables PIN KDF: a 90- or 110-byte
 * object using iterated+salted S2K (KDF algorithm 0x03). */
bool kdf_enabled(const std::vector<uint8_t> &kdf);

/* Number of S2K rounds used when enabling the PIN KDF (SHA-256 over
 * 7864320 bytes, the same default as YubiKey Manager). */
constexpr uint32_t KDF_DEFAULT_ITERATIONS = 0x780000;

/* Upper bound on the PIN KDF iteration count accepted from a card. Common
 * card profiles are in the 100000 - 0x780000 range; the cap keeps a hostile
 * KDF data object from turning every PIN verification into an unbounded CPU
 * burn. */
constexpr uint32_t KDF_MAX_ITERATIONS = 0x01000000;

/* Build the 110-byte KDF data object with separate salts for the user PIN,
 * reset code and admin PIN (the layout GnuPG's kdf-setup writes). The
 * embedded initial password hashes are computed over the default PINs
 * "123456" and "12345678". Returns false if the S2K runs fail. */
bool build_kdf_data(const uint8_t         salt_user[8],
                    const uint8_t         salt_reset[8],
                    const uint8_t         salt_admin[8],
                    uint32_t              iterations,
                    std::vector<uint8_t> &out);

/* KDF data object value that turns the PIN KDF off (81 01 00). */
std::vector<uint8_t> kdf_disabled_data();

/* OpenPGP public key algorithm for a card algorithm attribute, or
 * PGP_PKA_NOTHING if the algorithm is not supported. */
pgp_pubkey_alg_t attr_pubkey_alg(const KeyAttr &attr);

/* Append a BER-TLV object (two-byte tags allowed, short/0x81/0x82 lengths). */
void append_tlv(std::vector<uint8_t> &out, uint16_t tag, const std::vector<uint8_t> &value);

/* Append the Control Reference Template of a key slot: 0 = sign (B6 00),
 * 1 = decrypt (B8 00), 2 = auth (A4 00). Returns false for an invalid slot. */
bool append_slot_crt(std::vector<uint8_t> &out, int slot);

/* Build the Cardholder private key template for importing an RSA key: DO 4D
 * containing the slot CRT, DO 7F48 (component lengths) and DO 5F48 (component
 * values). format follows the algorithm attribute: 0 = standard (e, p, q),
 * 1 = standard with n, 2 = CRT (e, p, q, iqmp, dmp1, dmq1), 3 = CRT with n. */
bool build_rsa_import_template(int                         slot,
                               uint8_t                     format,
                               const std::vector<uint8_t> &e,
                               const std::vector<uint8_t> &p,
                               const std::vector<uint8_t> &q,
                               const std::vector<uint8_t> &iqmp,
                               const std::vector<uint8_t> &dmp1,
                               const std::vector<uint8_t> &dmq1,
                               const std::vector<uint8_t> &n,
                               std::vector<uint8_t> &      out);

/* Build the Cardholder private key template for importing an ECC key:
 * DO 92 = private scalar d, and DO 99 = public point when pubkey is set. */
bool build_ecc_import_template(int                         slot,
                               const std::vector<uint8_t> &d,
                               const std::vector<uint8_t> &pubkey,
                               std::vector<uint8_t> &      out);

/* Parse the card capabilities historical bytes (tag 5F52). */
void parse_historical(const std::vector<uint8_t> &hb, CardInfo &info);

/* Parse application data for GET DATA 6E: the 6E container, AID, historical
 * bytes, and the 73 discretionary data with algorithm attributes and
 * fingerprints. */
bool parse_card_info(const std::vector<uint8_t> &data, CardInfo &info);

/* Match the card AID against a GnuPG stub serial (raw AID, or the AID with
 * the application version bytes zeroed). */
bool serial_matches(const CardInfo &info, const std::vector<uint8_t> &serial);

/* Whether the algorithm attribute of a card slot can hold the given key. */
bool attr_supports_key(const KeyAttr &attr, pgp_pubkey_alg_t alg);

/* DigestInfo prefix for RSA PKCS#1 v1.5 signing with the given hash. */
std::vector<uint8_t> digest_info_prefix(pgp_hash_alg_t halg);

/* Encode a command APDU; uses extended length when the data or Le requires it. */
bool apdu_encode(uint8_t                     ins,
                 uint8_t                     p1,
                 uint8_t                     p2,
                 const std::vector<uint8_t> &data,
                 size_t                      le,
                 std::vector<uint8_t> &      cmd);

/* Command/response exchange: returns false on transport failure. */
typedef std::function<bool(const std::vector<uint8_t> &cmd, std::vector<uint8_t> &resp)>
  transceive_fn;

/* Send an APDU through the given transport: handles extended length encoding,
 * retries once with the Le indicated by a 6Cxx status, and collects response
 * data from GET RESPONSE (61xx) continuation statuses. */
bool apdu_transact(const transceive_fn &       io,
                   uint8_t                     ins,
                   uint8_t                     p1,
                   uint8_t                     p2,
                   const std::vector<uint8_t> &data,
                   size_t                      le,
                   ApduResult &                out);

} // namespace smartcard
} // namespace rnp

#endif
