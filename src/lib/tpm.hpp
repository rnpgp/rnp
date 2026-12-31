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
 *     this list of conditions and the following disclaimer in the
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

#ifndef RNP_TPM_HPP_
#define RNP_TPM_HPP_

#include <cstdint>
#include <string>
#include <vector>
#include "types.h"
#include "pass-provider.h"

struct pgp_key_pkt_t;
struct pgp_pk_sesskey_t;

namespace rnp {
class Key;
}

namespace pgp {
class EncMaterial;
}

namespace rnp {
namespace tpm {

/* Persistent TPM handles stored in a TPM-backed key's secret key packet: the
 * key object and the storage parent it was created under. policy holds the
 * canonical JSON policy configuration when the key object is authorized by a
 * TPM policy session; it is empty for keys authorized by the user auth value
 * (userWithAuth). */
struct KeyInfo {
    uint32_t    parent{};
    uint32_t    handle{};
    std::string policy;
};

/* Configure the process-wide TCTI configuration string (for example
 * "device:/dev/tpmrm0" or "swtpm:host=127.0.0.1,port=2321"). Passing NULL or
 * an empty string selects the default TCTI resolved by the TCTI loader.
 * Returns true if the TPM is reachable with the configuration. */
bool set_tcti(const char *tcti);

/* Whether a TPM is reachable with the current TCTI configuration. */
bool available();

/* Whether the packet carries TPM stub metadata, and decode it. */
bool parse_stub(const pgp_key_pkt_t &pkt, KeyInfo &info);

/* Turn the secret key packet into a TPM stub: the public material is kept and
 * the secret material is dropped; the persistent handles are stored in the
 * experimental S2K data of the packet (same approach as GnuPG's smartcard
 * stub, but under an RNP magic). */
void encode_stub(pgp_key_pkt_t &pkt, const KeyInfo &info);

/* Public part of a TPM-generated RSA key. */
struct RsaPublicKey {
    std::vector<uint8_t> n; /* big-endian modulus, no leading zero octets */
    uint32_t             e{};
};

/* Public part of a TPM-generated ECC key. point is the uncompressed point
 * 0x04 || X || Y with both coordinates zero-padded to the curve field size. */
struct EcPublicKey {
    pgp_curve_t          curve{PGP_CURVE_UNKNOWN};
    std::vector<uint8_t> point;
};

/* Generate an RSA key pair in the TPM with the fixedTPM, fixedParent and
 * sensitiveDataOrigin attributes, make the storage parent and the key object
 * persistent, and return the persistent handles and the public material.
 * auth is the key object's authorization value (may be empty). policy is an
 * optional JSON policy configuration; when non-empty the key object is created
 * with the corresponding authPolicy and without userWithAuth, and its
 * canonical form is stored in info.policy. */
rnp_result_t create_rsa_key(uint32_t           bits,
                            const std::string &auth,
                            const std::string &policy,
                            KeyInfo &          info,
                            RsaPublicKey &     pub);

/* Generate a TPM-backed ECDSA primary key and an ECDH encryption subkey (both
 * under the same persistent storage parent) for curve, which must be one of
 * NIST P-256, P-384 or P-521. auth and policy apply to both key objects. */
rnp_result_t create_ec_key_pair(pgp_curve_t        curve,
                                const std::string &auth,
                                const std::string &policy,
                                KeyInfo &          primary_info,
                                EcPublicKey &      primary_pub,
                                KeyInfo &          sub_info,
                                EcPublicKey &      sub_pub);

/* Best-effort eviction of a persistent key object and its storage parent.
 * Used to release TPM persistent object slots when the OpenPGP key could not
 * be completed after the TPM objects were created. Missing handles and an
 * unreachable TPM are ignored. */
void destroy_key(const KeyInfo &info);

/* Sign the OpenPGP digest with the TPM-backed key. The key's auth value is
 * requested from the password provider with operation "sign". */
rnp_result_t sign(const rnp::Key &               key,
                  pgp_hash_alg_t                 halg,
                  const std::vector<uint8_t> &   digest,
                  const pgp_password_provider_t &password_provider,
                  std::vector<uint8_t> &         raw_sig);

/* Decrypt the session-key material from a PKESK with the TPM-backed key. The
 * key's auth value is requested from the password provider with operation
 * "decrypt". */
rnp_result_t decrypt_session_key(const rnp::Key &               key,
                                 const pgp_pk_sesskey_t &       sesskey,
                                 const pgp::EncMaterial &       encmaterial,
                                 const pgp_password_provider_t &password_provider,
                                 rnp::secure_bytes &            out);

/* Context for signer_cb(): the TPM-backed key and the password provider used
 * to obtain the object's auth value. */
struct SignerContext {
    const rnp::Key *               key;
    const pgp_password_provider_t *password_provider;
};

/* External-signer callback adapter that signs through the TPM. app_ctx must
 * point to a SignerContext that outlives the call. */
rnp_result_t signer_cb(void *         app_ctx,
                       const uint8_t *fingerprint,
                       size_t         fingerprint_len,
                       uint8_t        key_alg,
                       uint8_t        hash_alg,
                       const uint8_t *hash,
                       size_t         hash_len,
                       uint8_t **     sig_out,
                       size_t *       sig_len_out);

} // namespace tpm
} // namespace rnp

#endif // RNP_TPM_HPP_
