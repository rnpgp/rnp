/*
 * Copyright (c) 2023-2026 [Ribose Inc](https://www.ribose.com).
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

/* SM2 operations on the OpenSSL backend.
 *
 * The backend does not implement the OpenPGP SM2 operations yet (see
 * https://github.com/rnpgp/rnp/issues/1877), so every function below returns
 * RNP_ERROR_NOT_IMPLEMENTED, and the CMake gate keeps ENABLE_SM2 off for the
 * OpenSSL backend. This file only exists so that enabling the gate during
 * development compiles and links; operations still report not-implemented at
 * runtime. The Botan implementation is in sm2.cpp.
 */

#include "sm2.h"
#include "utils.h"

namespace pgp {
namespace sm2 {

rnp_result_t
validate_key(rnp::RNG &rng, const ec::Key &key, bool secret)
{
    return RNP_ERROR_NOT_IMPLEMENTED;
}

rnp_result_t
compute_za(const ec::Key &key, rnp::Hash &hash, const char *ident_field)
{
    return RNP_ERROR_NOT_IMPLEMENTED;
}

rnp_result_t
sign(rnp::RNG &               rng,
     ec::Signature &          sig,
     pgp_hash_alg_t           hash_alg,
     const rnp::secure_bytes &hash,
     const ec::Key &          key)
{
    return RNP_ERROR_NOT_IMPLEMENTED;
}

rnp_result_t
verify(const ec::Signature &    sig,
       pgp_hash_alg_t           hash_alg,
       const rnp::secure_bytes &hash,
       const ec::Key &          key)
{
    return RNP_ERROR_NOT_IMPLEMENTED;
}

rnp_result_t
encrypt(rnp::RNG &               rng,
        Encrypted &              out,
        const rnp::secure_bytes &in,
        pgp_hash_alg_t           hash_algo,
        const ec::Key &          key)
{
    return RNP_ERROR_NOT_IMPLEMENTED;
}

rnp_result_t
decrypt(rnp::secure_bytes &out, const Encrypted &in, const ec::Key &key)
{
    return RNP_ERROR_NOT_IMPLEMENTED;
}

} // namespace sm2
} // namespace pgp
