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
#include <mutex>
#include <set>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>
#include <nlohmann/json.hpp>

#include "crypto/ec.h"
#include "crypto/ecdh.h"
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
 * secret key packet. Version 1 holds only the persistent handles. Version 2
 * appends the policy configuration as a length-prefixed UTF-8 JSON document. */
constexpr char    STUB_MAGIC[] = "RNPTPM";
constexpr size_t  STUB_MAGIC_SIZE = sizeof(STUB_MAGIC) - 1;
constexpr size_t  STUB_SIZE = STUB_MAGIC_SIZE + 1 + 4 + 4;
constexpr uint8_t STUB_VERSION = 1;
constexpr uint8_t STUB_VERSION_POLICY = 2;
constexpr size_t  STUB_POLICY_HEADER_SIZE = STUB_SIZE + 2;
constexpr size_t  TPM_AUTH_MAX = sizeof(TPMU_HA);
constexpr size_t  MAX_POLICY_STEPS = 16;
constexpr size_t  MAX_POLICY_JSON_SIZE = 1024;

std::string g_tcti;
std::mutex  g_tcti_mutex;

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

void
write_be16(uint8_t *dst, uint16_t val)
{
    dst[0] = static_cast<uint8_t>(val >> 8);
    dst[1] = static_cast<uint8_t>(val);
}

uint16_t
read_be16(const uint8_t *src)
{
    return static_cast<uint16_t>((static_cast<uint16_t>(src[0]) << 8) | src[1]);
}

/* Open an ESAPI context with the configured TCTI and make sure the TPM has
 * been started. Returns false if the TPM is unavailable. */
bool
open_esys(Esys &esys)
{
    TSS2_RC     rc = TSS2_RC_SUCCESS;
    std::string tcti;
    {
        std::lock_guard<std::mutex> lock(g_tcti_mutex);
        tcti = g_tcti;
    }
    if (tcti.empty()) {
        rc = Esys_Initialize(&esys.ctx, nullptr, nullptr);
    } else {
        rc = Tss2_TctiLdr_Initialize(tcti.c_str(), &esys.tcti);
        if (rc != TSS2_RC_SUCCESS) {
            RNP_LOG("failed to initialize TPM TCTI '%s': 0x%x", tcti.c_str(), rc);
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
           (fmt1 == TPM2_RC_POLICY_FAIL) || (fmt1 == TPM2_RC_POLICY_CC) ||
           (fmt1 == (TPM2_RC_POLICY & 0xBF));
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

/* Policy configuration for a TPM-backed key. The same steps are replayed in a
 * trial session to compute the object's authPolicy at creation time, and in a
 * policy session to authorize each private-key operation. */
struct PolicyStep {
    enum Type { AUTH_VALUE, PASSWORD, COMMAND_CODE, PCR } type{};
    TPM2_CC              command{TPM2_CC_FIRST};
    TPMI_ALG_HASH        pcr_hash{TPM2_ALG_SHA256};
    uint32_t             pcr_index{};
    std::vector<uint8_t> pcr_digest;
};

struct Policy {
    std::vector<PolicyStep> steps;

    bool
    requires_auth() const
    {
        for (const auto &step : steps) {
            if ((step.type == PolicyStep::AUTH_VALUE) || (step.type == PolicyStep::PASSWORD)) {
                return true;
            }
        }
        return false;
    }
};

bool
policy_only_keys(const nlohmann::ordered_json &      obj,
                 std::initializer_list<const char *> allowed)
{
    for (const auto &el : obj.items()) {
        bool ok = false;
        for (const char *key : allowed) {
            if (el.key() == key) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            RNP_LOG("unexpected TPM policy key '%s'", el.key().c_str());
            return false;
        }
    }
    return true;
}

rnp_result_t
policy_pcr_hash(const std::string &name, TPMI_ALG_HASH &alg, size_t &digest_size)
{
    if (name == "sha1") {
        alg = TPM2_ALG_SHA1;
        digest_size = 20;
    } else if (name == "sha256") {
        alg = TPM2_ALG_SHA256;
        digest_size = 32;
    } else if (name == "sha384") {
        alg = TPM2_ALG_SHA384;
        digest_size = 48;
    } else if (name == "sha512") {
        alg = TPM2_ALG_SHA512;
        digest_size = 64;
    } else {
        RNP_LOG("unsupported TPM policy PCR hash '%s'", name.c_str());
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}

rnp_result_t
parse_policy(const std::string &json, Policy &policy, std::string &canonical)
{
    policy = {};
    canonical.clear();
    if (json.empty()) {
        return RNP_SUCCESS;
    }
    if (json.size() > MAX_POLICY_JSON_SIZE) {
        RNP_LOG("TPM policy configuration is too large");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    nlohmann::ordered_json jso;
    try {
        jso = nlohmann::ordered_json::parse(json);
    } catch (const std::exception &e) {
        RNP_LOG("invalid TPM policy JSON: %s", e.what());
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!jso.is_object() || !policy_only_keys(jso, {"steps"})) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto steps = jso.find("steps");
    if ((steps == jso.end()) || !steps->is_array() || steps->empty() ||
        (steps->size() > MAX_POLICY_STEPS)) {
        RNP_LOG("TPM policy must be an object with a non-empty 'steps' array");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    for (const auto &item : *steps) {
        if (!item.is_object() || !item.contains("type") || !item.at("type").is_string()) {
            RNP_LOG("TPM policy step must be an object with a string 'type'");
            return RNP_ERROR_BAD_PARAMETERS;
        }
        const std::string type = item.at("type").get<std::string>();
        PolicyStep        step{};
        if (type == "auth-value") {
            if (!policy_only_keys(item, {"type"})) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            step.type = PolicyStep::AUTH_VALUE;
        } else if (type == "password") {
            if (!policy_only_keys(item, {"type"})) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            step.type = PolicyStep::PASSWORD;
        } else if (type == "command-code") {
            if (!policy_only_keys(item, {"type", "command"}) || !item.contains("command") ||
                !item.at("command").is_string()) {
                RNP_LOG("TPM policy command-code step requires a string 'command'");
                return RNP_ERROR_BAD_PARAMETERS;
            }
            const std::string command = item.at("command").get<std::string>();
            step.type = PolicyStep::COMMAND_CODE;
            if (command == "sign") {
                step.command = TPM2_CC_Sign;
            } else if (command == "rsa-decrypt") {
                step.command = TPM2_CC_RSA_Decrypt;
            } else if (command == "ecdh-zgen") {
                step.command = TPM2_CC_ECDH_ZGen;
            } else {
                RNP_LOG("unsupported TPM policy command '%s'", command.c_str());
                return RNP_ERROR_BAD_PARAMETERS;
            }
        } else if (type == "pcr") {
            if (!policy_only_keys(item, {"type", "hash", "pcr", "digest"}) ||
                !item.contains("pcr") || !item.at("pcr").is_number_integer()) {
                RNP_LOG("TPM policy pcr step requires an integer 'pcr'");
                return RNP_ERROR_BAD_PARAMETERS;
            }
            step.type = PolicyStep::PCR;
            std::string hash = "sha256";
            if (item.contains("hash")) {
                if (!item.at("hash").is_string()) {
                    return RNP_ERROR_BAD_PARAMETERS;
                }
                hash = item.at("hash").get<std::string>();
            }
            size_t digest_size = 0;
            if (policy_pcr_hash(hash, step.pcr_hash, digest_size)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            int64_t pcr = item.at("pcr").get<int64_t>();
            if ((pcr < 0) || (pcr >= 24)) {
                RNP_LOG("unsupported TPM policy PCR index: %" PRId64, pcr);
                return RNP_ERROR_BAD_PARAMETERS;
            }
            step.pcr_index = static_cast<uint32_t>(pcr);
            if (item.contains("digest")) {
                if (!item.at("digest").is_string()) {
                    return RNP_ERROR_BAD_PARAMETERS;
                }
                /* PolicyPCR compares pcrDigest with a digest computed using the
                 * policy session auth hash (SHA-256), not the selected PCR bank. */
                const std::string hex = item.at("digest").get<std::string>();
                if (hex.size() != 64) {
                    RNP_LOG("TPM policy PCR digest has an invalid length");
                    return RNP_ERROR_BAD_PARAMETERS;
                }
                step.pcr_digest.resize(32);
                if (rnp::hex_decode(hex.c_str(), step.pcr_digest.data(), 32) != 32) {
                    RNP_LOG("TPM policy PCR digest is not valid hex");
                    return RNP_ERROR_BAD_PARAMETERS;
                }
            }
        } else {
            RNP_LOG("unsupported TPM policy step type '%s'", type.c_str());
            return RNP_ERROR_BAD_PARAMETERS;
        }
        policy.steps.push_back(std::move(step));
    }
    canonical = jso.dump();
    return RNP_SUCCESS;
}

/* TPM session handle wrapper: a policy session must be flushed on every exit
 * path so failed authorizations do not consume TPM session slots. */
struct PolicySession {
    ESYS_CONTEXT *ctx{};
    ESYS_TR       handle{ESYS_TR_NONE};

    PolicySession() = default;
    ~PolicySession()
    {
        close();
    }
    PolicySession(const PolicySession &) = delete;
    PolicySession &operator=(const PolicySession &) = delete;

    void
    close()
    {
        if (ctx && (handle != ESYS_TR_NONE)) {
            Esys_FlushContext(ctx, handle);
            handle = ESYS_TR_NONE;
        }
    }
};

rnp_result_t
start_policy_session(Esys &esys, TPM2_SE type, ESYS_TR &session)
{
    TPMT_SYM_DEF symmetric{};
    symmetric.algorithm = TPM2_ALG_NULL;
    session = ESYS_TR_NONE;
    TSS2_RC rc = Esys_StartAuthSession(esys.ctx,
                                       ESYS_TR_NONE,
                                       ESYS_TR_NONE,
                                       ESYS_TR_NONE,
                                       ESYS_TR_NONE,
                                       ESYS_TR_NONE,
                                       NULL,
                                       type,
                                       &symmetric,
                                       TPM2_ALG_SHA256,
                                       &session);
    if ((rc != TSS2_RC_SUCCESS) || (session == ESYS_TR_NONE)) {
        RNP_LOG("failed to start TPM auth session: 0x%x", rc);
        session = ESYS_TR_NONE;
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    return RNP_SUCCESS;
}

rnp_result_t
policy_apply(Esys &esys, ESYS_TR session, const Policy &policy, bool trial)
{
    for (const auto &step : policy.steps) {
        TSS2_RC rc = TSS2_RC_SUCCESS;
        switch (step.type) {
        case PolicyStep::AUTH_VALUE:
            rc = Esys_PolicyAuthValue(
              esys.ctx, session, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE);
            break;
        case PolicyStep::PASSWORD:
            rc =
              Esys_PolicyPassword(esys.ctx, session, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE);
            break;
        case PolicyStep::COMMAND_CODE:
            rc = Esys_PolicyCommandCode(
              esys.ctx, session, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, step.command);
            break;
        case PolicyStep::PCR: {
            TPML_PCR_SELECTION selection{};
            selection.count = 1;
            selection.pcrSelections[0].hash = step.pcr_hash;
            selection.pcrSelections[0].sizeofSelect = 3;
            selection.pcrSelections[0].pcrSelect[step.pcr_index / 8] =
              static_cast<BYTE>(1U << (step.pcr_index % 8));
            TPM2B_DIGEST digest{};
            digest.size = static_cast<UINT16>(step.pcr_digest.size());
            if (!step.pcr_digest.empty()) {
                memcpy(digest.buffer, step.pcr_digest.data(), step.pcr_digest.size());
            }
            rc = Esys_PolicyPCR(esys.ctx,
                                session,
                                ESYS_TR_NONE,
                                ESYS_TR_NONE,
                                ESYS_TR_NONE,
                                &digest,
                                &selection);
            break;
        }
        }
        if (rc != TSS2_RC_SUCCESS) {
            RNP_LOG("TPM policy command failed: 0x%x", rc);
            if (trial) {
                TSS2_RC fmt1 = (rc & 0xFFF) & 0xBF;
                if ((fmt1 == TPM2_RC_HASH) || (fmt1 == TPM2_RC_VALUE) ||
                    (fmt1 == TPM2_RC_SCHEME)) {
                    return RNP_ERROR_NOT_SUPPORTED;
                }
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (rc_missing_object(rc)) {
                return RNP_ERROR_KEY_ON_TOKEN;
            }
            return RNP_ERROR_BAD_PASSWORD;
        }
    }
    return RNP_SUCCESS;
}

rnp_result_t
policy_digest(Esys &esys, const Policy &policy, TPM2B_DIGEST &digest)
{
    digest = {};
    PolicySession session;
    session.ctx = esys.ctx;
    rnp_result_t ret = start_policy_session(esys, TPM2_SE_TRIAL, session.handle);
    if (ret) {
        return ret;
    }
    ret = policy_apply(esys, session.handle, policy, true);
    if (ret) {
        return ret;
    }
    TPM2B_DIGEST *out = nullptr;
    TSS2_RC       rc = Esys_PolicyGetDigest(
      esys.ctx, session.handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &out);
    if ((rc != TSS2_RC_SUCCESS) || !out || (out->size > sizeof(digest.buffer))) {
        RNP_LOG("failed to compute TPM policy digest: 0x%x", rc);
        if (out) {
            Esys_Free(out);
        }
        return RNP_ERROR_BAD_PARAMETERS;
    }
    digest.size = out->size;
    memcpy(digest.buffer, out->buffer, out->size);
    Esys_Free(out);
    return RNP_SUCCESS;
}

/* Import the persistent key object and authorize it. For policy-authorized
 * keys a policy session is started and replayed in policy_session; its handle
 * is passed as the authorization session of the TPM command and the object
 * auth value (when the policy requires it) is set on the key object. */
rnp_result_t
load_key_handle(Esys &                         esys,
                const KeyInfo &                info,
                pgp_op_t                       op,
                const rnp::Key &               key,
                const pgp_password_provider_t &provider,
                ESYS_TR &                      key_tr,
                PolicySession &                policy_session,
                Policy &                       policy,
                bool &                         use_policy)
{
    use_policy = false;
    TSS2_RC rc = Esys_TR_FromTPMPublic(
      esys.ctx, info.handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &key_tr);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM key handle 0x%08x is not available: 0x%x", info.handle, rc);
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    std::string  auth;
    rnp_result_t ret = RNP_SUCCESS;
    if (!info.policy.empty()) {
        std::string canonical;
        ret = parse_policy(info.policy, policy, canonical);
        if (ret) {
            return ret;
        }
        policy_session.ctx = esys.ctx;
        ret = start_policy_session(esys, TPM2_SE_POLICY, policy_session.handle);
        if (ret) {
            return ret;
        }
        ret = policy_apply(esys, policy_session.handle, policy, false);
        if (ret) {
            return ret;
        }
        use_policy = true;
        if (policy.requires_auth()) {
            ret = auth_value(key, op, provider, auth);
            if (ret) {
                return ret;
            }
        }
    } else {
        ret = auth_value(key, op, provider, auth);
        if (ret) {
            return ret;
        }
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

/* Build the template for an ECDSA signing key (OpenPGP ECDSA primary key). */
TPM2B_PUBLIC
ecdsa_key_template(TPMI_ECC_CURVE curve)
{
    TPM2B_PUBLIC pub{};
    pub.publicArea.type = TPM2_ALG_ECC;
    pub.publicArea.nameAlg = TPM2_ALG_SHA256;
    pub.publicArea.objectAttributes =
      TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN |
      TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_SIGN_ENCRYPT | TPMA_OBJECT_NODA;
    pub.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_NULL;
    pub.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
    pub.publicArea.parameters.eccDetail.curveID = curve;
    pub.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
    return pub;
}

/* Build the template for an ECDH decryption key (OpenPGP ECDH subkey). */
TPM2B_PUBLIC
ecdh_key_template(TPMI_ECC_CURVE curve)
{
    TPM2B_PUBLIC pub{};
    pub.publicArea.type = TPM2_ALG_ECC;
    pub.publicArea.nameAlg = TPM2_ALG_SHA256;
    pub.publicArea.objectAttributes =
      TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN |
      TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_NODA;
    pub.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_NULL;
    pub.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
    pub.publicArea.parameters.eccDetail.curveID = curve;
    pub.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
    return pub;
}

/* Curve mapping for TPM-backed ECC keys: only the NIST P-256, P-384 and P-521
 * curves are supported by both TPM 2.0 and OpenPGP. */
bool
tpm_curve(pgp_curve_t curve, TPMI_ECC_CURVE &tpm, size_t &bytes)
{
    switch (curve) {
    case PGP_CURVE_NIST_P_256:
        tpm = TPM2_ECC_NIST_P256;
        bytes = 32;
        return true;
    case PGP_CURVE_NIST_P_384:
        tpm = TPM2_ECC_NIST_P384;
        bytes = 48;
        return true;
    case PGP_CURVE_NIST_P_521:
        tpm = TPM2_ECC_NIST_P521;
        bytes = 66;
        return true;
    default:
        return false;
    }
}

void
evict_persistent_handle(ESYS_CONTEXT *esys, uint32_t handle)
{
    ESYS_TR tr = ESYS_TR_NONE;
    TSS2_RC rc =
      Esys_TR_FromTPMPublic(esys, handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &tr);
    if (rc == TSS2_RC_SUCCESS) {
        evict_persistent(esys, tr, handle);
    }
}

/* Create the persistent ECC P-256 storage parent under the owner hierarchy. */
rnp_result_t
create_storage_parent(Esys &esys, ESYS_TR &persistent_parent, uint32_t &parent_handle)
{
    persistent_parent = ESYS_TR_NONE;
    parent_handle = 0;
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
    Esys_Free(out_public);
    Esys_Free(creation_data);
    Esys_Free(creation_hash);
    Esys_Free(creation_ticket);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_CreatePrimary failed: 0x%x", rc);
        return rc_missing_object(rc) ? RNP_ERROR_KEY_ON_TOKEN : RNP_ERROR_KEY_GENERATION;
    }
    std::set<uint32_t> used;
    rnp_result_t       ret = allocate_persistent(esys.ctx, used, parent_handle);
    if (ret) {
        Esys_FlushContext(esys.ctx, primary_tr);
        return ret;
    }
    Esys_TR_SetAuth(esys.ctx, ESYS_TR_RH_OWNER, &empty_auth);
    rc = Esys_EvictControl(esys.ctx,
                           ESYS_TR_RH_OWNER,
                           primary_tr,
                           ESYS_TR_PASSWORD,
                           ESYS_TR_NONE,
                           ESYS_TR_NONE,
                           parent_handle,
                           &persistent_parent);
    Esys_FlushContext(esys.ctx, primary_tr);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_EvictControl (parent) failed: 0x%x", rc);
        persistent_parent = ESYS_TR_NONE;
        return RNP_ERROR_KEY_GENERATION;
    }
    return RNP_SUCCESS;
}

struct CreatedObject {
    uint32_t     handle{};
    TPM2B_PUBLIC pub{};
};

/* Create, load and persist a key object under the persistent storage parent.
 * When policy is non-NULL the object's authPolicy is computed in a trial
 * session and userWithAuth is cleared. */
rnp_result_t
create_key_object(Esys &             esys,
                  ESYS_TR            persistent_parent,
                  uint32_t           parent_handle,
                  TPM2B_PUBLIC       key_public,
                  const std::string &auth,
                  const Policy *     policy,
                  CreatedObject &    out)
{
    out = {};
    if (policy && !policy->steps.empty()) {
        TPM2B_DIGEST digest{};
        rnp_result_t ret = policy_digest(esys, *policy, digest);
        if (ret) {
            return ret;
        }
        key_public.publicArea.authPolicy = digest;
        key_public.publicArea.objectAttributes &= ~TPMA_OBJECT_USERWITHAUTH;
    }
    std::set<uint32_t> used;
    used.insert(parent_handle);
    uint32_t     key_handle = 0;
    rnp_result_t ret = allocate_persistent(esys.ctx, used, key_handle);
    if (ret) {
        return ret;
    }
    TPM2B_SENSITIVE_CREATE key_sensitive{};
    key_sensitive.sensitive.userAuth.size = static_cast<UINT16>(auth.size());
    if (!auth.empty()) {
        memcpy(key_sensitive.sensitive.userAuth.buffer, auth.data(), auth.size());
    }
    TPM2B_DATA           outside_info{};
    TPML_PCR_SELECTION   creation_pcr{};
    TPM2B_PRIVATE *      key_private = nullptr;
    TPM2B_PUBLIC *       key_out_public = nullptr;
    TPM2B_CREATION_DATA *creation_data = nullptr;
    TPM2B_DIGEST *       creation_hash = nullptr;
    TPMT_TK_CREATION *   creation_ticket = nullptr;
    TPM2B_AUTH           empty_auth{};
    Esys_TR_SetAuth(esys.ctx, persistent_parent, &empty_auth);
    TSS2_RC rc = Esys_Create(esys.ctx,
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
    Esys_Free(creation_data);
    Esys_Free(creation_hash);
    Esys_Free(creation_ticket);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_Create failed: 0x%x", rc);
        Esys_Free(key_private);
        Esys_Free(key_out_public);
        return (rc & 0xFFF) == TPM2_RC_KEY_SIZE ? RNP_ERROR_BAD_PARAMETERS :
                                                  RNP_ERROR_KEY_GENERATION;
    }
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
        return RNP_ERROR_KEY_GENERATION;
    }
    out.pub = *key_out_public;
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
    Esys_FlushContext(esys.ctx, key_tr);
    if (rc != TSS2_RC_SUCCESS) {
        RNP_LOG("TPM2_EvictControl (key) failed: 0x%x", rc);
        return RNP_ERROR_KEY_GENERATION;
    }
    out.handle = key_handle;
    return RNP_SUCCESS;
}

rnp_result_t
rsa_public_key(const TPM2B_PUBLIC &key_pub, RsaPublicKey &pub)
{
    if ((key_pub.publicArea.type != TPM2_ALG_RSA) || !key_pub.publicArea.unique.rsa.size) {
        RNP_LOG("TPM returned an unexpected public area");
        return RNP_ERROR_KEY_GENERATION;
    }
    const uint8_t *mod = key_pub.publicArea.unique.rsa.buffer;
    size_t         modlen = key_pub.publicArea.unique.rsa.size;
    size_t         skip = 0;
    while ((skip + 1 < modlen) && !mod[skip]) {
        skip++;
    }
    pub.n.assign(mod + skip, mod + modlen);
    uint32_t exp = key_pub.publicArea.parameters.rsaDetail.exponent;
    pub.e = exp ? exp : 65537U;
    return RNP_SUCCESS;
}

rnp_result_t
ec_public_key(const TPM2B_PUBLIC &key_pub,
              pgp_curve_t         curve,
              TPMI_ECC_CURVE      tpm_curve_id,
              size_t              field,
              EcPublicKey &       pub)
{
    if (key_pub.publicArea.type != TPM2_ALG_ECC) {
        RNP_LOG("TPM returned a non-ECC public area");
        return RNP_ERROR_KEY_GENERATION;
    }
    if (key_pub.publicArea.parameters.eccDetail.curveID != tpm_curve_id) {
        RNP_LOG("TPM returned an unexpected ECC curve");
        return RNP_ERROR_KEY_GENERATION;
    }
    const auto &x = key_pub.publicArea.unique.ecc.x;
    const auto &y = key_pub.publicArea.unique.ecc.y;
    if (!x.size || !y.size || (x.size > field) || (y.size > field)) {
        RNP_LOG("TPM returned an invalid ECC public point");
        return RNP_ERROR_KEY_GENERATION;
    }
    pub.curve = curve;
    pub.point.assign(2 * field + 1, 0);
    pub.point[0] = 0x04;
    memcpy(pub.point.data() + 1 + field - x.size, x.buffer, x.size);
    memcpy(pub.point.data() + 1 + 2 * field - y.size, y.buffer, y.size);
    return RNP_SUCCESS;
}

} // namespace

bool
set_tcti(const char *tcti)
{
    {
        std::lock_guard<std::mutex> lock(g_tcti_mutex);
        g_tcti = tcti ? tcti : "";
    }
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

void
destroy_key(const KeyInfo &info)
{
    if (!info.handle && !info.parent) {
        return;
    }
    Esys esys;
    if (!open_esys(esys)) {
        RNP_LOG("cannot release TPM key handles: TPM is unavailable");
        return;
    }
    if (info.handle) {
        evict_persistent_handle(esys.ctx, info.handle);
    }
    if (info.parent) {
        evict_persistent_handle(esys.ctx, info.parent);
    }
}

bool
parse_stub(const pgp_key_pkt_t &pkt, KeyInfo &info)
{
    if (!is_secret_key_pkt(pkt.tag)) {
        return false;
    }
    const pgp_s2k_t &s2k = pkt.sec_protection.s2k;
    if ((s2k.usage != PGP_S2KU_ENCRYPTED) || (s2k.specifier != PGP_S2KS_EXPERIMENTAL) ||
        (s2k.gpg_ext_num != PGP_S2K_GPG_NONE) ||
        (s2k.experimental.size() < STUB_MAGIC_SIZE + 1) ||
        memcmp(s2k.experimental.data(), STUB_MAGIC, STUB_MAGIC_SIZE)) {
        return false;
    }
    const uint8_t *data = s2k.experimental.data();
    const uint8_t  version = data[STUB_MAGIC_SIZE];
    if (version == STUB_VERSION) {
        if (s2k.experimental.size() != STUB_SIZE) {
            return false;
        }
        info.policy.clear();
    } else if (version == STUB_VERSION_POLICY) {
        if ((s2k.experimental.size() < STUB_POLICY_HEADER_SIZE) ||
            (s2k.experimental.size() > STUB_POLICY_HEADER_SIZE + MAX_POLICY_JSON_SIZE)) {
            return false;
        }
        const uint16_t policy_len = read_be16(data + STUB_SIZE);
        if (!policy_len || (s2k.experimental.size() != STUB_POLICY_HEADER_SIZE + policy_len)) {
            return false;
        }
        info.policy.assign(reinterpret_cast<const char *>(data + STUB_POLICY_HEADER_SIZE),
                           policy_len);
    } else {
        return false;
    }
    const uint8_t *p = data + STUB_MAGIC_SIZE + 1;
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
    const bool   with_policy = !info.policy.empty();
    const size_t payload_size =
      with_policy ? STUB_POLICY_HEADER_SIZE + info.policy.size() : STUB_SIZE;
    std::vector<uint8_t> payload(payload_size, 0);
    memcpy(payload.data(), STUB_MAGIC, STUB_MAGIC_SIZE);
    payload[STUB_MAGIC_SIZE] = with_policy ? STUB_VERSION_POLICY : STUB_VERSION;
    write_be32(payload.data() + STUB_MAGIC_SIZE + 1, info.parent);
    write_be32(payload.data() + STUB_MAGIC_SIZE + 5, info.handle);
    if (with_policy) {
        write_be16(payload.data() + STUB_SIZE, static_cast<uint16_t>(info.policy.size()));
        memcpy(
          payload.data() + STUB_POLICY_HEADER_SIZE, info.policy.data(), info.policy.size());
    }
    pkt.sec_protection.s2k.experimental = std::move(payload);
    pkt.sec_data.clear();
    if (pkt.material) {
        pkt.material->clear_secret();
    }
}

rnp_result_t
create_rsa_key(uint32_t           bits,
               const std::string &auth,
               const std::string &policy,
               KeyInfo &          info,
               RsaPublicKey &     pub)
{
    if ((bits < 1024) || (bits > 4096) || (bits % 8)) {
        RNP_LOG("unsupported TPM RSA key size: %u", bits);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (auth.size() > TPM_AUTH_MAX) {
        RNP_LOG("TPM auth value is too long (%zu bytes, max %zu)", auth.size(), TPM_AUTH_MAX);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    Policy      parsed;
    std::string canonical;
    if (!policy.empty()) {
        rnp_result_t ret = parse_policy(policy, parsed, canonical);
        if (ret) {
            return ret;
        }
        if (canonical.size() > MAX_POLICY_JSON_SIZE) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    Esys esys;
    if (!open_esys(esys)) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    ESYS_TR      persistent_parent = ESYS_TR_NONE;
    uint32_t     parent_handle = 0;
    rnp_result_t ret = create_storage_parent(esys, persistent_parent, parent_handle);
    if (ret) {
        return ret;
    }
    CreatedObject object;
    ret = create_key_object(esys,
                            persistent_parent,
                            parent_handle,
                            rsa_key_template(bits),
                            auth,
                            policy.empty() ? nullptr : &parsed,
                            object);
    if (ret) {
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return ret;
    }
    ret = rsa_public_key(object.pub, pub);
    if (ret) {
        evict_persistent_handle(esys.ctx, object.handle);
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return ret;
    }
    info.parent = parent_handle;
    info.handle = object.handle;
    info.policy = canonical;
    return RNP_SUCCESS;
}

rnp_result_t
create_ec_key_pair(pgp_curve_t        curve,
                   const std::string &auth,
                   const std::string &policy,
                   KeyInfo &          primary_info,
                   EcPublicKey &      primary_pub,
                   KeyInfo &          sub_info,
                   EcPublicKey &      sub_pub)
{
    TPMI_ECC_CURVE tpm_curve_id = TPM2_ECC_NONE;
    size_t         field = 0;
    if (!tpm_curve(curve, tpm_curve_id, field)) {
        RNP_LOG("unsupported ECC curve for a TPM-backed key: %d", (int) curve);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    if (auth.size() > TPM_AUTH_MAX) {
        RNP_LOG("TPM auth value is too long (%zu bytes, max %zu)", auth.size(), TPM_AUTH_MAX);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    Policy      parsed;
    std::string canonical;
    if (!policy.empty()) {
        rnp_result_t ret = parse_policy(policy, parsed, canonical);
        if (ret) {
            return ret;
        }
        if (canonical.size() > MAX_POLICY_JSON_SIZE) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    Esys esys;
    if (!open_esys(esys)) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    ESYS_TR      persistent_parent = ESYS_TR_NONE;
    uint32_t     parent_handle = 0;
    rnp_result_t ret = create_storage_parent(esys, persistent_parent, parent_handle);
    if (ret) {
        return ret;
    }
    const Policy *pol = policy.empty() ? nullptr : &parsed;
    CreatedObject primary;
    ret = create_key_object(esys,
                            persistent_parent,
                            parent_handle,
                            ecdsa_key_template(tpm_curve_id),
                            auth,
                            pol,
                            primary);
    if (ret) {
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return ret;
    }
    ret = ec_public_key(primary.pub, curve, tpm_curve_id, field, primary_pub);
    if (ret) {
        evict_persistent_handle(esys.ctx, primary.handle);
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return ret;
    }
    CreatedObject sub;
    ret = create_key_object(
      esys, persistent_parent, parent_handle, ecdh_key_template(tpm_curve_id), auth, pol, sub);
    if (ret) {
        evict_persistent_handle(esys.ctx, primary.handle);
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return ret;
    }
    ret = ec_public_key(sub.pub, curve, tpm_curve_id, field, sub_pub);
    if (ret) {
        evict_persistent_handle(esys.ctx, sub.handle);
        evict_persistent_handle(esys.ctx, primary.handle);
        evict_persistent(esys.ctx, persistent_parent, parent_handle);
        return ret;
    }
    primary_info.parent = parent_handle;
    primary_info.handle = primary.handle;
    primary_info.policy = canonical;
    sub_info.parent = parent_handle;
    sub_info.handle = sub.handle;
    sub_info.policy = canonical;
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
    const bool is_rsa = (alg == PGP_PKA_RSA) || (alg == PGP_PKA_RSA_SIGN_ONLY);
    const bool is_ecdsa = (alg == PGP_PKA_ECDSA);
    if (!is_rsa && !is_ecdsa) {
        RNP_LOG("TPM signing is not supported for algorithm %d", (int) alg);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    TPMI_ECC_CURVE tpm_curve_id = TPM2_ECC_NONE;
    size_t         field = 0;
    if (is_ecdsa && !tpm_curve(key.curve(), tpm_curve_id, field)) {
        RNP_LOG("TPM signing does not support ECC curve %d", (int) key.curve());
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
    if (digest.size() > sizeof(TPMU_HA)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    Esys esys;
    if (!open_esys(esys)) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    PolicySession policy_session;
    Policy        policy;
    bool          use_policy = false;
    ESYS_TR       key_tr = ESYS_TR_NONE;
    rnp_result_t  ret = load_key_handle(esys,
                                       info,
                                       PGP_OP_SIGN,
                                       key,
                                       password_provider,
                                       key_tr,
                                       policy_session,
                                       policy,
                                       use_policy);
    if (ret) {
        return ret;
    }
    ESYS_TR      shandle = use_policy ? policy_session.handle : ESYS_TR_PASSWORD;
    TPM2B_DIGEST digest2b{};
    digest2b.size = static_cast<UINT16>(digest.size());
    if (!digest.empty()) {
        memcpy(digest2b.buffer, digest.data(), digest.size());
    }
    TPMT_SIG_SCHEME scheme{};
    if (is_rsa) {
        scheme.scheme = TPM2_ALG_RSASSA;
        scheme.details.rsassa.hashAlg = tpm_halg;
    } else {
        scheme.scheme = TPM2_ALG_ECDSA;
        scheme.details.ecdsa.hashAlg = tpm_halg;
    }
    TPMT_TK_HASHCHECK validation{};
    validation.tag = TPM2_ST_HASHCHECK;
    validation.hierarchy = TPM2_RH_OWNER;
    TPMT_SIGNATURE *signature = nullptr;
    TSS2_RC         rc = Esys_Sign(esys.ctx,
                           key_tr,
                           shandle,
                           ESYS_TR_NONE,
                           ESYS_TR_NONE,
                           &digest2b,
                           &scheme,
                           &validation,
                           &signature);
    if (rc != TSS2_RC_SUCCESS) {
        if (rc_auth_failure(rc)) {
            RNP_LOG("TPM signing authorization failed: 0x%x", rc);
            return RNP_ERROR_BAD_PASSWORD;
        }
        if (rc_missing_object(rc)) {
            RNP_LOG("TPM key object is not available: 0x%x", rc);
            return RNP_ERROR_KEY_ON_TOKEN;
        }
        RNP_LOG("TPM2_Sign failed: 0x%x", rc);
        return RNP_ERROR_SIGNING_FAILED;
    }
    if (!signature) {
        RNP_LOG("TPM returned no signature");
        return RNP_ERROR_SIGNING_FAILED;
    }
    if (is_rsa) {
        if ((signature->sigAlg != TPM2_ALG_RSASSA) || !signature->signature.rsassa.sig.size) {
            Esys_Free(signature);
            RNP_LOG("TPM returned an invalid RSA signature");
            return RNP_ERROR_SIGNING_FAILED;
        }
        raw_sig.assign(signature->signature.rsassa.sig.buffer,
                       signature->signature.rsassa.sig.buffer +
                         signature->signature.rsassa.sig.size);
    } else {
        if (signature->sigAlg != TPM2_ALG_ECDSA) {
            Esys_Free(signature);
            RNP_LOG("TPM returned an invalid ECDSA signature");
            return RNP_ERROR_SIGNING_FAILED;
        }
        const auto &r = signature->signature.ecdsa.signatureR;
        const auto &s = signature->signature.ecdsa.signatureS;
        if (!r.size || !s.size || (r.size > field) || (s.size > field)) {
            Esys_Free(signature);
            RNP_LOG("TPM returned an invalid ECDSA signature");
            return RNP_ERROR_SIGNING_FAILED;
        }
        raw_sig.assign(2 * field, 0);
        memcpy(raw_sig.data() + field - r.size, r.buffer, r.size);
        memcpy(raw_sig.data() + 2 * field - s.size, s.buffer, s.size);
    }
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
    if (sesskey.alg == PGP_PKA_ECDH) {
        auto ecdh_mat = dynamic_cast<const pgp::ECDHEncMaterial *>(&encmaterial);
        auto km = dynamic_cast<const pgp::ECDHKeyMaterial *>(key.material());
        if (!ecdh_mat || !km) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        TPMI_ECC_CURVE tpm_curve_id = TPM2_ECC_NONE;
        size_t         field = 0;
        if (!tpm_curve(km->curve(), tpm_curve_id, field)) {
            RNP_LOG("TPM decryption does not support ECC curve %d", (int) km->curve());
            return RNP_ERROR_NOT_SUPPORTED;
        }
        std::vector<uint8_t> point(ecdh_mat->enc.p.data(),
                                   ecdh_mat->enc.p.data() + ecdh_mat->enc.p.size());
        if ((point.size() != 2 * field + 1) || (point[0] != 0x04)) {
            RNP_LOG("invalid ECDH ephemeral point for TPM decryption");
            return RNP_ERROR_DECRYPT_FAILED;
        }
        KeyInfo info;
        if (!parse_stub(key.pkt(), info)) {
            return RNP_ERROR_NO_SUITABLE_KEY;
        }
        TPM2B_ECC_POINT in_point{};
        in_point.point.x.size = static_cast<UINT16>(field);
        memcpy(in_point.point.x.buffer, point.data() + 1, field);
        in_point.point.y.size = static_cast<UINT16>(field);
        memcpy(in_point.point.y.buffer, point.data() + 1 + field, field);
        Esys esys;
        if (!open_esys(esys)) {
            return RNP_ERROR_KEY_ON_TOKEN;
        }
        PolicySession policy_session;
        Policy        policy;
        bool          use_policy = false;
        ESYS_TR       key_tr = ESYS_TR_NONE;
        rnp_result_t  ret = load_key_handle(esys,
                                           info,
                                           PGP_OP_DECRYPT,
                                           key,
                                           password_provider,
                                           key_tr,
                                           policy_session,
                                           policy,
                                           use_policy);
        if (ret) {
            return ret;
        }
        ESYS_TR          shandle = use_policy ? policy_session.handle : ESYS_TR_PASSWORD;
        TPM2B_ECC_POINT *out_point = nullptr;
        TSS2_RC          rc = Esys_ECDH_ZGen(
          esys.ctx, key_tr, shandle, ESYS_TR_NONE, ESYS_TR_NONE, &in_point, &out_point);
        if (rc != TSS2_RC_SUCCESS) {
            if (rc_auth_failure(rc)) {
                RNP_LOG("TPM ECDH authorization failed: 0x%x", rc);
                return RNP_ERROR_BAD_PASSWORD;
            }
            if (rc_missing_object(rc)) {
                RNP_LOG("TPM key object is not available: 0x%x", rc);
                return RNP_ERROR_KEY_ON_TOKEN;
            }
            RNP_LOG("TPM2_ECDH_ZGen failed: 0x%x", rc);
            return RNP_ERROR_DECRYPT_FAILED;
        }
        if (!out_point || !out_point->point.x.size || (out_point->point.x.size > field)) {
            if (out_point) {
                Esys_Free(out_point);
            }
            RNP_LOG("TPM returned an invalid ECDH shared secret");
            return RNP_ERROR_DECRYPT_FAILED;
        }
        rnp::secure_bytes secret(field, 0);
        memcpy(secret.data() + field - out_point->point.x.size,
               out_point->point.x.buffer,
               out_point->point.x.size);
        Esys_Free(out_point);
        pgp::ec::Key eckey{};
        eckey.curve = km->curve();
        eckey.kdf_hash_alg = km->kdf_hash_alg();
        eckey.key_wrap_alg = km->key_wrap_alg();
        auto dret = pgp::ecdh::decrypt_pkcs5_with_secret(out, ecdh_mat->enc, eckey, secret);
        secure_clear(secret.data(), secret.size());
        return dret;
    }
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
    PolicySession policy_session;
    Policy        policy;
    bool          use_policy = false;
    ESYS_TR       key_tr = ESYS_TR_NONE;
    rnp_result_t  ret = load_key_handle(esys,
                                       info,
                                       PGP_OP_DECRYPT,
                                       key,
                                       password_provider,
                                       key_tr,
                                       policy_session,
                                       policy,
                                       use_policy);
    if (ret) {
        return ret;
    }
    ESYS_TR              shandle = use_policy ? policy_session.handle : ESYS_TR_PASSWORD;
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
                                  shandle,
                                  ESYS_TR_NONE,
                                  ESYS_TR_NONE,
                                  &ciphertext,
                                  &scheme,
                                  &label,
                                  &message);
    if (rc != TSS2_RC_SUCCESS) {
        if (rc_auth_failure(rc)) {
            RNP_LOG("TPM decryption authorization failed: 0x%x", rc);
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
