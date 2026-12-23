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

#include <cstdint>
#include <vector>
#include "types.h"
#include "pass-provider.h"
#include "crypto/mem.h"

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
