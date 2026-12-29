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

#include "tpm.hpp"
#include <algorithm>
#include <cstring>
#include <set>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>

#include "crypto/mem.h"
#include "crypto/rsa.h"
#include "enc_material.hpp"
#include "key.hpp"
#include "key_material.hpp"
#include "librepgp/stream-packet.h"
#include "logging.h"
#include "utils.h"

namespace rnp {
namespace tpm {
namespace {

/* The metadata payload carried in the experimental S2K field of a TPM-backed
 * secret key packet. */
constexpr char    STUB_MAGIC[] = "RNPTPM";
constexpr size_t  STUB_MAGIC_SIZE = sizeof(STUB_MAGIC) - 1;
constexpr size_t  STUB_SIZE = STUB_MAGIC_SIZE + 1 + 4 + 4;
constexpr uint8_t STUB_VERSION = 1;
constexpr size_t  TPM_AUTH_MAX = sizeof(TPMU_HA);

std::string g_tcti;

struct Esys {
    ESYS_CONTEXT *     ctx{};
    TSS2_TCTI_CONTEXT *tcti{};
    bool               external_tcti{};

    Esys() = default;
    Esys(const Esys &) = delete;
    Esys &operator=(const Esys &) = delete;

    ~Esys()
    {
        close();
    }

    void
    close()
    {
        if (ctx) {
            Esys_Finalize(&ctx);
        }
        if (external_tcti && tcti) {
            Tss2_TctiLdr_Finalize(&tcti);
        }
        ctx = nullptr;
        tcti = nullptr;
    }
};

void
write_be32(uint8_t *dst, uint32_t val)
{
    dst[0] = static_cast<uint8_t>(val >> 24);
    dst[1] = static_cast<uint8_t>(val >> 16);
    dst[2] = static_cast<uint8_t>(val >> 8);
    dst[3] = static_cast<uint8_t>(val);
}

uint32_t
read_be32(const uint8_t *src)
{
    return (static_cast<uint32_t>(src[0]) << 24) | (static_cast<uint32_t>(src[1]) << 16) |
           (static_cast<uint32_t>(src[2]) << 8) | static_cast<uint32_t>(src[3]);
}

/* Open an ESAPI context with the configured TCTI and make sure the TPM has
 * been started. Returns false if the TPM is unavailable. */
bool
open_esys(Esys &esys)
{
    TSS2_RC rc = TSS2_RC_SUCCESS;
    if (g_tcti.empty()) {
        rc = Esys_Initialize(&esys.ctx, nullptr, nullptr);
    } else {
        rc = Tss2_TctiLdr_Initialize(g_tcti.c_str(), &esys.tcti);
        if (rc != TSS2_RC_SUCCESS) {
            RNP_LOG("failed to initialize TPM TCTI '%s': 0x%x", g_tcti.c_str(), rc);
            return false;
        }
        esys.external_tcti = true;
        rc = Esys_Initialize(&esys.ctx, esys.tcti, nullptr);
    }
    if ((rc != TSS2_RC_SUCCESS) || !esys.ctx) {
        RNP_LOG("failed to initialize TPM ESAPI: 0x%x", rc);
        return false;
    }
    /* TPM already started returns TPM2_RC_INITIALIZE, which is not an error
     * for us. Anything else from a fresh TPM is. */
    TSS2_RC src = Esys_Startup(esys.ctx, TPM2_SU_CLEAR);
    if ((src != TSS2_RC_SUCCESS) && (src != TPM2_RC_INITIALIZE)) {
        RNP_LOG("failed to start the TPM: 0x%x", src);
        return false;
    }
    return true;
}

bool
rc_auth_failure(TSS2_RC rc)
{
    TSS2_RC code = rc & 0xFFF;
    /* Format 1 error codes carry the parameter/session/handle number in the
     * upper bits (and swtpm sets the warning bit on AUTH_FAIL); compare the
     * format 1 code itself. */
    TSS2_RC fmt1 = code & 0xBF;
    return (code == TPM2_RC_AUTH_MISSING) || (code == TPM2_RC_AUTH_UNAVAILABLE) ||
           (fmt1 == TPM2_RC_AUTH_FAIL) || (fmt1 == TPM2_RC_BAD_AUTH) ||
           (fmt1 == TPM2_RC_POLICY_FAIL);
}

bool
rc_missing_object(TSS2_RC rc)
{
    TSS2_RC code = rc & 0xFFF;
    TSS2_RC fmt1 = code & 0xBF;
    return (fmt1 == TPM2_RC_HANDLE) || (fmt1 == TPM2_RC_HIERARCHY);
}

rnp_result_t
auth_value(const rnp::Key &               key,
           pgp_op_t                       op,
           const pgp_password_provider_t &provider,
           std::string &                  auth)
{
    auth.clear();
    if (!provider.callback) {
        /* An object with an empty auth value can be used without a provider. */
        return RNP_SUCCESS;
    }
    secure_array<char, MAX_PASSWORD_LENGTH> buf{};
    pgp_password_ctx_t                      pctx(op, &key);
    if (!pgp_request_password(&provider, &pctx, buf.data(), buf.size())) {
        return RNP_ERROR_BAD_PASSWORD;
    }
    size_t len = 0;
    while ((len < buf.size()) && buf[len]) {
        len++;
    }
    if (len > TPM_AUTH_MAX) {
        RNP_LOG("TPM auth value is too long (%zu bytes, max %zu)", len, TPM_AUTH_MAX);
        secure_clear(buf.data(), buf.size());
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auth.assign(buf.data(), len);
    secure_clear(buf.data(), buf.size());
    return RNP_SUCCESS;
}

TSS2_RC
set_object_auth(ESYS_CONTEXT *esys, ESYS_TR handle, const std::string &auth)
{
    TPM2B_AUTH aval{};
    aval.size = static_cast<UINT16>(auth.size());
    if (!auth.empty()) {
        memcpy(aval.buffer, auth.data(), auth.size());
    }
    return Esys_TR_SetAuth(esys, handle, &aval);
}

/* Import the persistent key object and authorize it. */
rnp_result_t
load_key_handle(Esys &                         esys,
                const KeyInfo &                info,
                pgp_op_t                       op,
                const rnp::Key &               key,
                const pgp_password_provider_t &provider,
                ESYS_TR &                      key_tr)
{
    TSS2_RC rc = Esys_TR_FromTPMPublic(
      esys.ctx, info.handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &key_tr);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM key handle 0x%08x is not available: 0x%x", info.handle, rc);
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    std::string  auth;
    rnp_result_t ret = auth_value(key, op, provider, auth);
    if (ret) {
        return ret;
    }
    rc = set_object_auth(esys.ctx, key_tr, auth);
    if (!auth.empty()) {
        secure_clear(&auth[0], auth.size());
    }
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("failed to set TPM key auth value: 0x%x", rc);
        return RNP_ERROR_BAD_PASSWORD;
    }
    return RNP_SUCCESS;
}

uint16_t
tpm_hash_alg(pgp_hash_alg_t halg, bool &ok)
{
    ok = true;
    switch (halg) {
    case PGP_HASH_SHA1:
        return TPM2_ALG_SHA1;
    case PGP_HASH_SHA256:
        return TPM2_ALG_SHA256;
    case PGP_HASH_SHA384:
        return TPM2_ALG_SHA384;
    case PGP_HASH_SHA512:
        return TPM2_ALG_SHA512;
    default:
        ok = false;
        return TPM2_ALG_NULL;
    }
}

/* Pick a free persistent handle in the owner range. */
rnp_result_t
allocate_persistent(ESYS_CONTEXT *esys, std::set<uint32_t> &used, uint32_t &handle)
{
    TPMI_YES_NO           more = 0;
    TPMS_CAPABILITY_DATA *cap = nullptr;
    TSS2_RC               rc = Esys_GetCapability(esys,
                                    ESYS_TR_NONE,
                                    ESYS_TR_NONE,
                                    ESYS_TR_NONE,
                                    TPM2_CAP_HANDLES,
                                    TPM2_PERSISTENT_FIRST,
                                    64,
                                    &more,
                                    &cap);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_GetCapability failed: 0x%x", rc);
        return RNP_ERROR_BAD_STATE;
    }
    if (cap) {
        for (UINT32 i = 0; i < cap->data.handles.count; i++) {
            used.insert(cap->data.handles.handle[i]);
        }
        Esys_Free(cap);
    }
    for (uint32_t candidate = TPM2_PERSISTENT_FIRST; candidate < TPM2_PLATFORM_PERSISTENT;
         candidate++) {
        if (used.find(candidate) == used.end()) {
            used.insert(candidate);
            handle = candidate;
            return RNP_SUCCESS;
        }
    }
    RNP_LOG("no free TPM persistent handle available");
    return RNP_ERROR_BAD_STATE;
}

void
evict_persistent(ESYS_CONTEXT *esys, ESYS_TR object, uint32_t handle)
{
    ESYS_TR    out = ESYS_TR_NONE;
    TPM2B_AUTH empty{};
    Esys_TR_SetAuth(esys, ESYS_TR_RH_OWNER, &empty);
    TSS2_RC rc = Esys_EvictControl(esys,
                                   ESYS_TR_RH_OWNER,
                                   object,
                                   ESYS_TR_PASSWORD,
                                   ESYS_TR_NONE,
                                   ESYS_TR_NONE,
                                   handle,
                                   &out);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("failed to release TPM persistent handle 0x%08x: 0x%x", handle, rc);
    }
}

/* Build the template for the storage parent (an ECC P-256 restricted
 * decryption key). The template is deterministic, so the same TPM produces
 * the same primary key. */
TPM2B_PUBLIC
storage_primary_template()
{
    TPM2B_PUBLIC pub{};
    pub.publicArea.type = TPM2_ALG_ECC;
    pub.publicArea.nameAlg = TPM2_ALG_SHA256;
    pub.publicArea.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
                                      TPMA_OBJECT_SENSITIVEDATAORIGIN |
                                      TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_RESTRICTED |
                                      TPMA_OBJECT_DECRYPT | TPMA_OBJECT_NODA;
    pub.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_AES;
    pub.publicArea.parameters.eccDetail.symmetric.keyBits.aes = 128;
    pub.publicArea.parameters.eccDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    pub.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
    pub.publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P256;
    pub.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
    return pub;
}

/* Build the template for the OpenPGP signing/decryption key: an RSA key with
 * fixedTPM, fixedParent, non-migratable attributes and the default scheme
 * (selected per operation). */
TPM2B_PUBLIC
rsa_key_template(uint32_t bits)
{
    TPM2B_PUBLIC pub{};
    pub.publicArea.type = TPM2_ALG_RSA;
    pub.publicArea.nameAlg = TPM2_ALG_SHA256;
    pub.publicArea.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
                                      TPMA_OBJECT_SENSITIVEDATAORIGIN |
                                      TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_SIGN_ENCRYPT |
                                      TPMA_OBJECT_DECRYPT | TPMA_OBJECT_NODA;
    pub.publicArea.parameters.rsaDetail.symmetric.algorithm = TPM2_ALG_NULL;
    pub.publicArea.parameters.rsaDetail.scheme.scheme = TPM2_ALG_NULL;
    pub.publicArea.parameters.rsaDetail.keyBits = static_cast<TPMI_RSA_KEY_BITS>(bits);
    pub.publicArea.parameters.rsaDetail.exponent = 0;
    return pub;
}

} // namespace

bool
set_tcti(const char *tcti)
{
    g_tcti = tcti ? tcti : "";
    return available();
}

bool
available()
{
    Esys esys;
    if (!open_esys(esys)) {
        return false;
    }
    TPMI_YES_NO           more = 0;
    TPMS_CAPABILITY_DATA *cap = nullptr;
    TSS2_RC               rc = Esys_GetCapability(esys.ctx,
                                    ESYS_TR_NONE,
                                    ESYS_TR_NONE,
                                    ESYS_TR_NONE,
                                    TPM2_CAP_HANDLES,
                                    TPM2_PERSISTENT_FIRST,
                                    1,
                                    &more,
                                    &cap);
    if (cap) {
        Esys_Free(cap);
    }
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM is not responsive: 0x%x", rc);
        return false;
    }
    return true;
}

bool
parse_stub(const pgp_key_pkt_t &pkt, KeyInfo &info)
{
    if (!is_secret_key_pkt(pkt.tag)) {
        return false;
    }
    const pgp_s2k_t &s2k = pkt.sec_protection.s2k;
    if ((s2k.usage != PGP_S2KU_ENCRYPTED) || (s2k.specifier != PGP_S2KS_EXPERIMENTAL) ||
        (s2k.gpg_ext_num != PGP_S2K_GPG_NONE) || (s2k.experimental.size() != STUB_SIZE) ||
        memcmp(s2k.experimental.data(), STUB_MAGIC, STUB_MAGIC_SIZE) ||
        (s2k.experimental[STUB_MAGIC_SIZE] != STUB_VERSION)) {
        return false;
    }
    const uint8_t *p = s2k.experimental.data() + STUB_MAGIC_SIZE + 1;
    info.parent = read_be32(p);
    info.handle = read_be32(p + 4);
    return info.handle != 0;
}

void
encode_stub(pgp_key_pkt_t &pkt, const KeyInfo &info)
{
    pkt.sec_protection = {};
    pkt.sec_protection.s2k.usage = PGP_S2KU_ENCRYPTED;
    pkt.sec_protection.symm_alg = static_cast<pgp_symm_alg_t>(0);
    pkt.sec_protection.cipher_mode = PGP_CIPHER_MODE_CFB;
    pkt.sec_protection.s2k.specifier = PGP_S2KS_EXPERIMENTAL;
    pkt.sec_protection.s2k.hash_alg = static_cast<pgp_hash_alg_t>(0);
    pkt.sec_protection.s2k.gpg_ext_num = PGP_S2K_GPG_NONE;
    std::vector<uint8_t> payload(STUB_SIZE, 0);
    memcpy(payload.data(), STUB_MAGIC, STUB_MAGIC_SIZE);
    payload[STUB_MAGIC_SIZE] = STUB_VERSION;
    write_be32(payload.data() + STUB_MAGIC_SIZE + 1, info.parent);
    write_be32(payload.data() + STUB_MAGIC_SIZE + 5, info.handle);
    pkt.sec_protection.s2k.experimental = std::move(payload);
    pkt.sec_data.clear();
    if (pkt.material) {
        pkt.material->clear_secret();
    }
}

rnp_result_t
create_rsa_key(uint32_t bits, const std::string &auth, KeyInfo &info, RsaPublicKey &pub)
{
    if ((bits < 1024) || (bits > 4096) || (bits % 8)) {
        RNP_LOG("unsupported TPM RSA key size: %u", bits);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (auth.size() > TPM_AUTH_MAX) {
        RNP_LOG("TPM auth value is too long (%zu bytes, max %zu)", auth.size(), TPM_AUTH_MAX);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    Esys esys;
    if (!open_esys(esys)) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    TPM2B_SENSITIVE_CREATE primary_sensitive{};
    TPM2B_PUBLIC           primary_public = storage_primary_template();
    TPM2B_DATA             outside_info{};
    TPML_PCR_SELECTION     creation_pcr{};
    ESYS_TR                primary_tr = ESYS_TR_NONE;
    TPM2B_PUBLIC *         out_public = nullptr;
    TPM2B_CREATION_DATA *  creation_data = nullptr;
    TPM2B_DIGEST *         creation_hash = nullptr;
    TPMT_TK_CREATION *     creation_ticket = nullptr;
    TPM2B_AUTH             empty_auth{};
    Esys_TR_SetAuth(esys.ctx, ESYS_TR_RH_OWNER, &empty_auth);

    TSS2_RC rc = Esys_CreatePrimary(esys.ctx,
                                    ESYS_TR_RH_OWNER,
                                    ESYS_TR_PASSWORD,
                                    ESYS_TR_NONE,
                                    ESYS_TR_NONE,
                                    &primary_sensitive,
                                    &primary_public,
                                    &outside_info,
                                    &creation_pcr,
                                    &primary_tr,
                                    &out_public,
                                    &creation_data,
                                    &creation_hash,
                                    &creation_ticket);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_CreatePrimary failed: 0x%x", rc);
        if (rc_missing_object(rc)) {
            return RNP_ERROR_KEY_ON_TOKEN;
        }
        return RNP_ERROR_KEY_GENERATION;
    }
    Esys_Free(out_public);
    Esys_Free(creation_data);
    Esys_Free(creation_hash);
    Esys_Free(creation_ticket);

    std::set<uint32_t> used;
    uint32_t           parent_handle = 0;
    uint32_t           key_handle = 0;
    rnp_result_t       ret = allocate_persistent(esys.ctx, used, parent_handle);
    if (ret) {
        Esys_FlushContext(esys.ctx, primary_tr);
        return ret;
    }
    ret = allocate_persistent(esys.ctx, used, key_handle);
    if (ret) {
        Esys_FlushContext(esys.ctx, primary_tr);
        return ret;
    }

    ESYS_TR persistent_parent = ESYS_TR_NONE;
    Esys_TR_SetAuth(esys.ctx, ESYS_TR_RH_OWNER, &empty_auth);
    rc = Esys_EvictControl(esys.ctx,
                           ESYS_TR_RH_OWNER,
                           primary_tr,
                           ESYS_TR_PASSWORD,
                           ESYS_TR_NONE,
                           ESYS_TR_NONE,
                           parent_handle,
                           &persistent_parent);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_EvictControl (parent) failed: 0x%x", rc);
        Esys_FlushContext(esys.ctx, primary_tr);
        return RNP_ERROR_KEY_GENERATION;
    }
    /* The primary is persistent now; release its transient object handle so
     * repeated key creations do not exhaust the TPM transient object slots. */
    Esys_FlushContext(esys.ctx, primary_tr);

    TPM2B_SENSITIVE_CREATE key_sensitive{};
    key_sensitive.sensitive.userAuth.size = static_cast<UINT16>(auth.size());
    if (!auth.empty()) {
        memcpy(key_sensitive.sensitive.userAuth.buffer, auth.data(), auth.size());
    }
    TPM2B_PUBLIC   key_public = rsa_key_template(bits);
    TPM2B_PRIVATE *key_private = nullptr;
    TPM2B_PUBLIC * key_out_public = nullptr;
    creation_data = nullptr;
    creation_hash = nullptr;
    creation_ticket = nullptr;
    Esys_TR_SetAuth(esys.ctx, persistent_parent, &empty_auth);
    rc = Esys_Create(esys.ctx,
                     persistent_parent,
                     ESYS_TR_PASSWORD,
                     ESYS_TR_NONE,
                     ESYS_TR_NONE,
                     &key_sensitive,
                     &key_public,
                     &outside_info,
                     &creation_pcr,
                     &key_private,
                     &key_out_public,
                     &creation_data,
                     &creation_hash,
                     &creation_ticket);
    secure_clear(key_sensitive.sensitive.userAuth.buffer,
                 sizeof(key_sensitive.sensitive.userAuth.buffer));
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_Create failed: 0x%x", rc);
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return (rc & 0xFFF) == TPM2_RC_KEY_SIZE ? RNP_ERROR_BAD_PARAMETERS :
                                                  RNP_ERROR_KEY_GENERATION;
    }
    Esys_Free(creation_data);
    Esys_Free(creation_hash);
    Esys_Free(creation_ticket);

    ESYS_TR key_tr = ESYS_TR_NONE;
    rc = Esys_Load(esys.ctx,
                   persistent_parent,
                   ESYS_TR_PASSWORD,
                   ESYS_TR_NONE,
                   ESYS_TR_NONE,
                   key_private,
                   key_out_public,
                   &key_tr);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_Load failed: 0x%x", rc);
        Esys_Free(key_private);
        Esys_Free(key_out_public);
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return RNP_ERROR_KEY_GENERATION;
    }

    /* Extract the public modulus and exponent. */
    if ((key_out_public->publicArea.type != TPM2_ALG_RSA) ||
        !key_out_public->publicArea.unique.rsa.size) {
        RNP_LOG("TPM returned an unexpected public area");
        Esys_Free(key_private);
        Esys_Free(key_out_public);
        Esys_FlushContext(esys.ctx, key_tr);
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return RNP_ERROR_KEY_GENERATION;
    }
    const uint8_t *mod = key_out_public->publicArea.unique.rsa.buffer;
    size_t         modlen = key_out_public->publicArea.unique.rsa.size;
    size_t         skip = 0;
    while ((skip + 1 < modlen) && !mod[skip]) {
        skip++;
    }
    pub.n.assign(mod + skip, mod + modlen);
    uint32_t exp = key_out_public->publicArea.parameters.rsaDetail.exponent;
    pub.e = exp ? exp : 65537U;
    Esys_Free(key_private);
    Esys_Free(key_out_public);

    ESYS_TR persistent_key = ESYS_TR_NONE;
    Esys_TR_SetAuth(esys.ctx, ESYS_TR_RH_OWNER, &empty_auth);
    rc = Esys_EvictControl(esys.ctx,
                           ESYS_TR_RH_OWNER,
                           key_tr,
                           ESYS_TR_PASSWORD,
                           ESYS_TR_NONE,
                           ESYS_TR_NONE,
                           key_handle,
                           &persistent_key);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_EvictControl (key) failed: 0x%x", rc);
        Esys_FlushContext(esys.ctx, key_tr);
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return RNP_ERROR_KEY_GENERATION;
    }
    /* The key object is persistent; release its transient object handle. */
    Esys_FlushContext(esys.ctx, key_tr);

    info.parent = parent_handle;
    info.handle = key_handle;
    return RNP_SUCCESS;
}

rnp_result_t
sign(const rnp::Key &               key,
     pgp_hash_alg_t                 halg,
     const std::vector<uint8_t> &   digest,
     const pgp_password_provider_t &password_provider,
     std::vector<uint8_t> &         raw_sig)
{
    raw_sig.clear();
    const auto alg = key.alg();
    if ((alg != PGP_PKA_RSA) && (alg != PGP_PKA_RSA_SIGN_ONLY)) {
        RNP_LOG("TPM signing is not supported for algorithm %d", (int) alg);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    bool ok = false;
    auto tpm_halg = tpm_hash_alg(halg, ok);
    if (!ok) {
        RNP_LOG("TPM signing does not support hash algorithm %d", (int) halg);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    KeyInfo info;
    if (!parse_stub(key.pkt(), info)) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    Esys esys;
    if (!open_esys(esys)) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    ESYS_TR      key_tr = ESYS_TR_NONE;
    rnp_result_t ret =
      load_key_handle(esys, info, PGP_OP_SIGN, key, password_provider, key_tr);
    if (ret) {
        return ret;
    }
    if (digest.size() > sizeof(TPMU_HA)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    TPM2B_DIGEST digest2b{};
    digest2b.size = static_cast<UINT16>(digest.size());
    memcpy(digest2b.buffer, digest.data(), digest.size());
    TPMT_SIG_SCHEME scheme{};
    scheme.scheme = TPM2_ALG_RSASSA;
    scheme.details.rsassa.hashAlg = tpm_halg;
    TPMT_TK_HASHCHECK validation{};
    validation.tag = TPM2_ST_HASHCHECK;
    validation.hierarchy = TPM2_RH_OWNER;
    TPMT_SIGNATURE *signature = nullptr;
    TSS2_RC         rc = Esys_Sign(esys.ctx,
                           key_tr,
                           ESYS_TR_PASSWORD,
                           ESYS_TR_NONE,
                           ESYS_TR_NONE,
                           &digest2b,
                           &scheme,
                           &validation,
                           &signature);
    if (rc != TSS2_RC_SUCCESS) {
        if (rc_auth_failure(rc)) {
            RNP_LOG("TPM signing authorization failed");
            return RNP_ERROR_BAD_PASSWORD;
        }
        if (rc_missing_object(rc)) {
            RNP_LOG("TPM key object is not available: 0x%x", rc);
            return RNP_ERROR_KEY_ON_TOKEN;
        }
        RNP_LOG("TPM2_Sign failed: 0x%x", rc);
        return RNP_ERROR_SIGNING_FAILED;
    }
    if (!signature || (signature->sigAlg != TPM2_ALG_RSASSA) ||
        !signature->signature.rsassa.sig.size) {
        if (signature) {
            Esys_Free(signature);
        }
        RNP_LOG("TPM returned an invalid signature");
        return RNP_ERROR_SIGNING_FAILED;
    }
    raw_sig.assign(signature->signature.rsassa.sig.buffer,
                   signature->signature.rsassa.sig.buffer +
                     signature->signature.rsassa.sig.size);
    Esys_Free(signature);
    return RNP_SUCCESS;
}

rnp_result_t
decrypt_session_key(const rnp::Key &               key,
                    const pgp_pk_sesskey_t &       sesskey,
                    const pgp::EncMaterial &       encmaterial,
                    const pgp_password_provider_t &password_provider,
                    rnp::secure_bytes &            out)
{
    if ((sesskey.alg != PGP_PKA_RSA) && (sesskey.alg != PGP_PKA_RSA_ENCRYPT_ONLY)) {
        RNP_LOG("TPM decryption is not supported for algorithm %d", (int) sesskey.alg);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    auto rsa = dynamic_cast<const pgp::RSAEncMaterial *>(&encmaterial);
    if (!rsa) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    KeyInfo info;
    if (!parse_stub(key.pkt(), info)) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    Esys esys;
    if (!open_esys(esys)) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    ESYS_TR      key_tr = ESYS_TR_NONE;
    rnp_result_t ret =
      load_key_handle(esys, info, PGP_OP_DECRYPT, key, password_provider, key_tr);
    if (ret) {
        return ret;
    }
    const size_t         modlen = (key.material()->bits() + 7) / 8;
    TPM2B_PUBLIC_KEY_RSA ciphertext{};
    if (!modlen || (modlen > sizeof(ciphertext.buffer)) || (rsa->enc.m.size() > modlen)) {
        RNP_LOG("unsupported RSA modulus length for TPM decryption: %zu bytes", modlen);
        return RNP_ERROR_DECRYPT_FAILED;
    }
    ciphertext.size = static_cast<UINT16>(modlen);
    memcpy(
      ciphertext.buffer + modlen - rsa->enc.m.size(), rsa->enc.m.data(), rsa->enc.m.size());
    TPMT_RSA_DECRYPT scheme{};
    scheme.scheme = TPM2_ALG_RSAES;
    TPM2B_DATA            label{};
    TPM2B_PUBLIC_KEY_RSA *message = nullptr;
    TSS2_RC               rc = Esys_RSA_Decrypt(esys.ctx,
                                  key_tr,
                                  ESYS_TR_PASSWORD,
                                  ESYS_TR_NONE,
                                  ESYS_TR_NONE,
                                  &ciphertext,
                                  &scheme,
                                  &label,
                                  &message);
    if (rc != TSS2_RC_SUCCESS) {
        if (rc_auth_failure(rc)) {
            RNP_LOG("TPM decryption authorization failed");
            return RNP_ERROR_BAD_PASSWORD;
        }
        if (rc_missing_object(rc)) {
            RNP_LOG("TPM key object is not available: 0x%x", rc);
            return RNP_ERROR_KEY_ON_TOKEN;
        }
        RNP_LOG("TPM2_RSA_Decrypt failed: 0x%x", rc);
        return RNP_ERROR_DECRYPT_FAILED;
    }
    if (!message || !message->size) {
        if (message) {
            Esys_Free(message);
        }
        RNP_LOG("TPM returned no decrypted data");
        return RNP_ERROR_DECRYPT_FAILED;
    }
    out.assign(message->buffer, message->buffer + message->size);
    Esys_Free(message);
    return RNP_SUCCESS;
}

rnp_result_t
signer_cb(void *         app_ctx,
          const uint8_t *fingerprint,
          size_t         fingerprint_len,
          uint8_t        key_alg,
          uint8_t        hash_alg,
          const uint8_t *hash,
          size_t         hash_len,
          uint8_t **     sig_out,
          size_t *       sig_len_out)
{
    (void) fingerprint;
    (void) fingerprint_len;
    (void) key_alg;
    auto *               ctx = static_cast<SignerContext *>(app_ctx);
    std::vector<uint8_t> digest(hash, hash + hash_len);
    std::vector<uint8_t> raw;
    auto                 ret = rnp::tpm::sign(
      *ctx->key, static_cast<pgp_hash_alg_t>(hash_alg), digest, *ctx->password_provider, raw);
    if (ret) {
        return ret;
    }
    if (raw.empty()) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    auto buf = static_cast<uint8_t *>(malloc(raw.size()));
    if (!buf) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    memcpy(buf, raw.data(), raw.size());
    *sig_out = buf;
    *sig_len_out = raw.size();
    return RNP_SUCCESS;
}

} // namespace tpm
} // namespace rnp
