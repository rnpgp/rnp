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

#ifndef RNP_PKCS11_HPP_
#define RNP_PKCS11_HPP_

#include <cstdint>
#include <string>
#include <vector>
#include "types.h"
#include "pass-provider.h"

namespace rnp {
class Key;
}

namespace pgp {
class EncMaterial;
}

struct pgp_pk_sesskey_t;

namespace rnp {
namespace pkcs11 {

/* Configure the PKCS#11 module (a shared library path) used for PKCS#11-backed
 * keys. Passing NULL or an empty string clears the configuration. The setting is
 * process-wide. Reconfiguring while another operation is using the module
 * fails and leaves the current configuration in place. */
bool set_module(const char *module_path);

/* Whether a PKCS#11 module is configured and can be loaded. */
bool available();

/* Parsed PKCS#11 URI (RFC 7512) path attributes used to locate a key object. */
struct Uri {
    std::string          token;
    std::string          object;
    std::vector<uint8_t> id;
    bool                 has_object{};
    bool                 has_id{};
};

/* Parse a PKCS#11 URI (pkcs11:token=...;id=%01;object=...). The attributes
 * `token`, `object` and `id` are recognised; percent-encoded values are decoded.
 * Returns false if the URI scheme is not pkcs11:. */
bool parse_uri(const std::string &uri, Uri &out);

/* A key binding as stored by Key::pkcs11_uri().
 *
 * A classical key binds to a single PKCS#11 URI. An OpenPGP composite
 * post-quantum key binds to two components separated by whitespace, the
 * classical half first and the post-quantum half second:
 *
 *   pkcs11:<classical-uri> pkcs11:<post-quantum-uri>
 *
 * Either component may be the literal "software" to perform that half of the
 * operation with the key's local secret material; at least one component must
 * be a PKCS#11 URI. */
struct Binding {
    bool        composite{};
    bool        classical_software{};
    bool        pq_software{};
    Uri         classical;
    Uri         pq;
    std::string classical_uri; /* raw component URI, empty when software */
    std::string pq_uri;        /* raw component URI, empty when software */
};

/* Whether an OpenPGP public key algorithm is a composite post-quantum
 * algorithm (ML-DSA/EdDSA, ML-DSA/ECDSA or ML-KEM/ECDH). */
bool is_composite_alg(pgp_pubkey_alg_t alg);

/* Parse a key binding for the given algorithm. For non-composite algorithms
 * this is the single PKCS#11 URI accepted by parse_uri(); for composite
 * algorithms it is the two-component binding described above. */
bool parse_binding(const std::string &uri, pgp_pubkey_alg_t alg, Binding &out);

/* Sign an OpenPGP digest with the PKCS#11-backed key (see rnp_external_signer_cb
 * for the raw signature format). The key's PKCS#11 URI (Key::pkcs11_uri())
 * selects the module object and the password provider supplies the token PIN.
 * For composite post-quantum keys the signature combines the classical and
 * ML-DSA components; each half is performed on its token object or with the
 * local secret material when bound as "software". */
rnp_result_t sign(const rnp::Key &               key,
                  pgp_hash_alg_t                 halg,
                  const std::vector<uint8_t> &   digest,
                  const pgp_password_provider_t &password_provider,
                  std::vector<uint8_t> &         raw_sig);

/* Decrypt the session-key material from a PKESK with the PKCS#11-backed key.
 * On success out holds the decrypted session-key block. For composite
 * post-quantum keys the ECDH half uses CKM_ECDH1_DERIVE and the ML-KEM half
 * uses C_DecapsulateKey with CKM_ML_KEM on the configured token objects; the
 * key shares are combined and the session key unwrapped as for a local key. */
rnp_result_t decrypt_session_key(const rnp::Key &               key,
                                 const pgp_pk_sesskey_t &       sesskey,
                                 const pgp::EncMaterial &       encmaterial,
                                 const pgp_password_provider_t &password_provider,
                                 rnp::secure_bytes &            out);

/* Context for signer_cb(): the PKCS#11-backed key and the password provider used
 * to obtain the token PIN. */
struct SignerContext {
    const rnp::Key *               key;
    const pgp_password_provider_t *password_provider;
};

/* External-signer callback adapter that signs through PKCS#11. app_ctx must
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

} // namespace pkcs11
} // namespace rnp

#endif // RNP_PKCS11_HPP_
