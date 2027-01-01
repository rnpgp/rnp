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

#ifndef RNP_SMARTCARD_HPP_
#define RNP_SMARTCARD_HPP_

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "types.h"
#include "pass-provider.h"
#include "crypto/mem.h"
#include "smartcard_internal.hpp"

namespace rnp {
class Key;
}

namespace pgp {
class EncMaterial;
}

struct pgp_pk_sesskey_t;

namespace rnp {
namespace smartcard {

/* Return true if a PC/SC OpenPGP card holding the secret material of the given
 * GnuPG smartcard stub key is present and a card key slot matches the key for op. */
bool key_available(const rnp::Key &key, pgp_op_t op);

/* Sign an OpenPGP digest with the token key. On success raw_sig holds the raw
 * signature in the format rnp_external_signer_cb documents for the key algorithm.
 * Returns RNP_ERROR_KEY_ON_TOKEN if no matching card is available, or
 * RNP_ERROR_BAD_PASSWORD if the card PIN could not be verified. */
rnp_result_t sign(const rnp::Key &               key,
                  pgp_hash_alg_t                 halg,
                  const std::vector<uint8_t> &   digest,
                  const pgp_password_provider_t &password_provider,
                  std::vector<uint8_t> &         raw_sig);

/* Decrypt the session-key material from a PKESK with the token key. On success out
 * holds the decrypted session-key block (the same bytes that local public-key
 * decryption produces). */
rnp_result_t decrypt_session_key(const rnp::Key &               key,
                                 const pgp_pk_sesskey_t &       sesskey,
                                 const pgp::EncMaterial &       encmaterial,
                                 const pgp_password_provider_t &password_provider,
                                 rnp::secure_bytes &            out);

/* Access to an open card session, passed to AlgorithmHandler operations. */
struct CardSession {
    /* Raw command/response APDU exchange with the card; apdu_transact() from
     * smartcard_internal.hpp can encode commands and collect responses. */
    transceive_fn io;
    CardInfo      info;
    int           slot{0};
};

struct TokenKeyGenParams;

/* Extension point for card key algorithms that the built-in driver does not
 * implement (for example post-quantum card applets). A handler is chosen by
 * its algorithm attribute template (DO C1-C3) match and is consulted for
 * slot matching, signing/decryption and key generation/import when the
 * built-in algorithm is not supported. PIN verification is performed by the
 * driver before the handler operation is called. */
class AlgorithmHandler {
  public:
    virtual ~AlgorithmHandler() = default;

    /* Whether this handler serves the card algorithm attribute template. */
    virtual bool matches(const KeyAttr &attr) const = 0;

    /* OpenPGP public key algorithm of keys held under the attribute, or
     * PGP_PKA_NOTHING when the algorithm is not mapped. */
    virtual pgp_pubkey_alg_t key_alg(const KeyAttr &attr) const = 0;

    /* Compute a raw signature over digest; raw_sig uses the format documented
     * for rnp_external_signer_cb() for the key algorithm. */
    virtual rnp_result_t sign(const CardSession &         session,
                              pgp_hash_alg_t              halg,
                              const std::vector<uint8_t> &digest,
                              std::vector<uint8_t> &      raw_sig) = 0;

    /* Decrypt the session-key material from a PKESK; out receives the same
     * bytes local public-key decryption produces. */
    virtual rnp_result_t decrypt(const CardSession &     session,
                                 const pgp_pk_sesskey_t &sesskey,
                                 const pgp::EncMaterial &encmaterial,
                                 rnp::secure_bytes &     out) = 0;
    /* Optional: generate a key pair in the slot and return the public key as
     * a serialized OpenPGP public (sub)key packet and its v4 fingerprint.
     * The handler is responsible for card metadata specific to its applet;
     * the default returns RNP_ERROR_NOT_SUPPORTED. */
    virtual rnp_result_t generate(const CardSession &      session,
                                  const TokenKeyGenParams &params,
                                  std::vector<uint8_t> &   packet,
                                  std::vector<uint8_t> &   fingerprint);

    /* Optional: import key material into the slot. The driver verifies the
     * admin PIN, then stores the fingerprint and generation time objects and
     * converts the key to a smartcard stub after success; the default returns
     * RNP_ERROR_NOT_SUPPORTED. */
    virtual rnp_result_t import_key(const CardSession &session, rnp::Key &key);
};

/* Register an algorithm handler. Handlers are consulted in registration
 * order; the first handler matching the attribute is used. */
void register_algorithm_handler(std::shared_ptr<AlgorithmHandler> handler);

/* Remove all registered handlers (primarily for tests). */
void clear_algorithm_handlers();

/* The registered handler matching attr, or nullptr. */
std::shared_ptr<AlgorithmHandler> algorithm_handler(const KeyAttr &attr);

/* Dispatch signing to the registered handler for the slot attribute. Returns
 * RNP_ERROR_NOT_SUPPORTED when no handler serves the attribute for alg. */
rnp_result_t algorithm_handler_sign(const CardSession &         session,
                                    pgp_pubkey_alg_t            alg,
                                    pgp_hash_alg_t              halg,
                                    const std::vector<uint8_t> &digest,
                                    std::vector<uint8_t> &      raw_sig);

/* Dispatch PKESK decryption to the registered handler for the slot attribute.
 * Returns RNP_ERROR_NOT_SUPPORTED when no handler serves the attribute for alg. */
rnp_result_t algorithm_handler_decrypt(const CardSession &     session,
                                       pgp_pubkey_alg_t        alg,
                                       const pgp_pk_sesskey_t &sesskey,
                                       const pgp::EncMaterial &encmaterial,
                                       rnp::secure_bytes &     out);

/* Dispatch key generation to the registered handler for the slot attribute.
 * Returns RNP_ERROR_NOT_SUPPORTED when no handler serves the attribute. */
rnp_result_t algorithm_handler_generate(const CardSession &      session,
                                        const TokenKeyGenParams &params,
                                        std::vector<uint8_t> &   packet,
                                        std::vector<uint8_t> &   fingerprint);

/* Dispatch key import to the registered handler for the slot attribute.
 * Returns RNP_ERROR_NOT_SUPPORTED when no handler serves the attribute for alg. */
rnp_result_t algorithm_handler_import_key(const CardSession &session,
                                          pgp_pubkey_alg_t   alg,
                                          rnp::Key &         key);

/* Live information about an OpenPGP card, reported by rnp_token_get_info(). */
struct TokenInfo {
    /* Serial in GnuPG form: 16-byte AID with the application version bytes
     * (6 and 7) zeroed, matching the stub serial of rnp_key_get_token_info(). */
    std::vector<uint8_t>                serial;
    std::string                         version;
    PinStatus                           pins;
    bool                                has_pins{false};
    bool                                pin_kdf{false};
    ExtCaps                             caps;
    bool                                lifecycle{false};
    std::array<std::vector<uint8_t>, 3> attrs;
    std::array<std::vector<uint8_t>, 3> fprs;
};

/* Locate the OpenPGP card with the given serial (full 16-byte AID or the
 * GnuPG serial with zeroed version bytes); an empty serial selects the first
 * card with a usable OpenPGP application. On success actual_aid receives the
 * card's 16-byte application identifier. Returns RNP_ERROR_NOT_FOUND when no
 * matching card is present and RNP_ERROR_NOT_SUPPORTED when PC/SC cannot be
 * loaded. */
rnp_result_t token_find(const std::vector<uint8_t> &serial, std::vector<uint8_t> &actual_aid);

/* Query the live card status (PW status bytes, KDF state, capabilities,
 * algorithm attributes and fingerprints). */
rnp_result_t token_info(const std::vector<uint8_t> &serial, TokenInfo &out);

/* Change the user or admin PIN with CHANGE REFERENCE DATA (00 24). The card
 * PIN KDF is taken into account. */
rnp_result_t token_change_pin(const std::vector<uint8_t> &serial,
                              bool                        admin,
                              const char *                old_pin,
                              const char *                new_pin);

/* Reset the user PIN and its retry counter with RESET RETRY COUNTER (00 2C,
 * P1 = 02) after verifying the admin PIN. */
rnp_result_t token_reset_pin(const std::vector<uint8_t> &serial,
                             const char *                admin_pin,
                             const char *                new_pin);

/* Enable or disable the card PIN KDF by writing DO 00F9. Requires the admin
 * PIN; enabling uses random salts and hashes of the default PINs. */
rnp_result_t token_set_kdf(const std::vector<uint8_t> &serial,
                           const char *                admin_pin,
                           bool                        enable);

/* Factory reset the card: block PW1 and PW3, then send TERMINATE DF (E6)
 * and ACTIVATE FILE (44). All keys, certificates and PINs are destroyed and
 * reset to defaults. */
rnp_result_t token_erase(const std::vector<uint8_t> &serial);

/* Parameters for token_generate_key(): slot 0 = sign, 1 = decrypt, 2 = auth.
 * When algorithm is PGP_PKA_NOTHING the card's current algorithm attributes
 * for the slot are used; otherwise the attributes are set first (RSA uses
 * rsa_bits, EC algorithms use curve). */
struct TokenKeyGenParams {
    int              slot{0};
    pgp_pubkey_alg_t algorithm{PGP_PKA_NOTHING};
    pgp_curve_t      curve{PGP_CURVE_UNKNOWN};
    uint16_t         rsa_bits{0};
};

/* Public-key algorithm, size and curve currently configured in a card key
 * slot, decoded from the card's algorithm attributes (DO C1-C3). Used to
 * evaluate the security profile for token_generate_key() when the caller
 * keeps the card's existing algorithm. */
struct TokenSlotAlgorithm {
    pgp_pubkey_alg_t algorithm{PGP_PKA_NOTHING};
    uint32_t         bits{0};
    pgp_curve_t      curve{PGP_CURVE_UNKNOWN};
};

rnp_result_t token_slot_algorithm(const std::vector<uint8_t> &serial,
                                  int                         slot,
                                  TokenSlotAlgorithm &        out);

/* Generate a key pair on the card in the given slot (GENERATE ASYMMETRIC KEY
 * PAIR, 00 47). On success packet holds the new key as a serialized OpenPGP
 * public key packet (a public key packet for the sign slot, a public subkey
 * packet otherwise) and fingerprint its v4 fingerprint. The card fingerprint
 * (DO C7-C9) and generation time (DO CE-D0) objects are updated. */
rnp_result_t token_generate_key(const std::vector<uint8_t> &serial,
                                const TokenKeyGenParams &   params,
                                const char *                admin_pin,
                                std::vector<uint8_t> &      packet,
                                std::vector<uint8_t> &      fingerprint);

/* Import the secret key material of key into the given card slot (slot 0 =
 * sign, 1 = decrypt, 2 = auth). The card algorithm attribute is updated when
 * needed, the key is written with PUT DATA ODD (DO 4D, Cardholder private key
 * template) and the card fingerprint and generation time objects are updated.
 * On success the secret packet of key is replaced by a GnuPG smartcard stub
 * for the card, so key continues to work through the card. */
rnp_result_t token_import_key(const std::vector<uint8_t> &serial,
                              int                         slot,
                              const char *                admin_pin,
                              rnp::Key &                  key);

/* Replace the secret packet of key by a GnuPG smartcard stub for the given
 * 16-byte serial (the application identifier with the version bytes zeroed),
 * keeping the public key material and fingerprint. */
bool make_token_stub(rnp::Key &key, const std::vector<uint8_t> &serial);

/* Whether PC/SC support is available at runtime (the PC/SC library could be
 * loaded). Exposed for diagnostics and tests. */
bool pcsc_available();

/* Derive the VERIFY payload for a user PIN from the card's KDF data object
 * (DO 00F9) as specified by the OpenPGP card specification and implemented by
 * GnuPG. p2 is the VERIFY mode octet (0x81 signing, 0x82 other, 0x83 admin).
 * Returns false for malformed or unsupported KDF data. Exposed for tests. */
bool derive_pin_hash(
  const uint8_t *kdf, size_t kdf_len, uint8_t p2, const char *pin, std::vector<uint8_t> &out);

/* Context for signer_cb(): the token key and the password provider used to
 * obtain the card PIN. */
struct SignerContext {
    const rnp::Key *               key;
    const pgp_password_provider_t *password_provider;
};

/* External-signer callback adapter that signs through the PC/SC smartcard
 * driver. app_ctx must point to a SignerContext that outlives the call. */
rnp_result_t signer_cb(void *         app_ctx,
                       const uint8_t *fingerprint,
                       size_t         fingerprint_len,
                       uint8_t        key_alg,
                       uint8_t        hash_alg,
                       const uint8_t *hash,
                       size_t         hash_len,
                       uint8_t **     sig_out,
                       size_t *       sig_len_out);

} // namespace smartcard
} // namespace rnp

#endif // RNP_SMARTCARD_HPP_
