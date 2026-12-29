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

/* An in-tree PKCS#11 test module for the PKCS#11 tests. SoftHSM2 2.7 does not
 * implement CKK_EC_MONTGOMERY key objects, CKM_ECDH1_DERIVE on Montgomery
 * curves or the PKCS#11 3.2 post-quantum mechanisms, so this module implements
 * just enough of the Cryptoki interface for the client code to exercise:
 *
 *  - CKK_EC_MONTGOMERY private key objects with CKM_ECDH1_DERIVE (X25519 and
 *    X448, including CKA_DERIVE management and the RFC 7748 little-endian
 *    public value);
 *  - CKK_EC_EDWARDS private key objects with CKM_EDDSA (Ed25519 and Ed448)
 *    and CKK_EC objects with CKM_ECDSA;
 *  - ML-DSA (CKM_ML_DSA, CKK_ML_DSA, CKA_PARAMETER_SET) and ML-KEM
 *    (CKM_ML_KEM, CKK_ML_KEM, C_DecapsulateKey) key objects.
 *
 * The curve operations are computed with the crypto backend the module is
 * built against. The post-quantum operations are delegated to the host test
 * binary through rnp_test_p11_ops so the module does not duplicate the crypto
 * implementation of the test binary. Key objects are installed through the
 * rnp_test_* helpers below, which the tests reach with dlopen(). */

#include "pkcs11_test_module.h"
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#if defined(CRYPTO_BACKEND_BOTAN)
#include <botan/ffi.h>
#elif defined(CRYPTO_BACKEND_OPENSSL)
#include <openssl/evp.h>
#endif

/* Minimal PKCS#11 type and constant definitions, matching src/lib/pkcs11.cpp. */
typedef unsigned char ck_byte;
typedef unsigned long ck_ulong;
typedef ck_ulong      ck_rv;
typedef ck_ulong      ck_flags;
typedef ck_ulong      ck_slot_id;
typedef ck_ulong      ck_session_handle;
typedef ck_ulong      ck_object_handle;
typedef ck_ulong      ck_mechanism_type;
typedef ck_ulong      ck_attribute_type;
typedef ck_ulong      ck_user_type;
typedef void *        ck_void_ptr;

struct ck_version {
    ck_byte major;
    ck_byte minor;
};

struct ck_mechanism {
    ck_mechanism_type mechanism;
    ck_void_ptr       pParameter;
    ck_ulong          ulParameterLen;
};

struct ck_attribute {
    ck_attribute_type type;
    ck_void_ptr       pValue;
    ck_ulong          ulValueLen;
};

struct ck_ecdh1_derive_params {
    ck_ulong kdf;
    ck_ulong ul_shared_data_len;
    ck_byte *p_shared_data;
    ck_ulong ul_public_data_len;
    ck_byte *p_public_data;
};

struct ck_token_info {
    char       label[32];
    char       manufacturer_id[32];
    char       model[16];
    char       serial_number[16];
    ck_flags   flags;
    ck_ulong   ul_max_session_count;
    ck_ulong   ul_session_count;
    ck_ulong   ul_max_rw_session_count;
    ck_ulong   ul_rw_session_count;
    ck_ulong   ul_max_pin_len;
    ck_ulong   ul_min_pin_len;
    ck_ulong   ul_total_public_memory;
    ck_ulong   ul_free_public_memory;
    ck_ulong   ul_total_private_memory;
    ck_ulong   ul_free_private_memory;
    ck_version hardware_version;
    ck_version firmware_version;
    char       utc_time[16];
};

/* PKCS#11 function list. The v2.40 CK_FUNCTION_LIST ends after 68 function
 * pointers; v3.0 extends it to 92 and v3.2 to 104. */
struct ck_function_list {
    ck_version  version;
    ck_void_ptr fn[104];
};

struct ck_interface {
    const char *p_interface_name;
    ck_void_ptr p_function_list;
    ck_flags    flags;
};

enum fn_index : size_t {
    FN_INITIALIZE = 0,
    FN_FINALIZE = 1,
    FN_GET_FUNCTION_LIST = 3,
    FN_GET_SLOT_LIST = 4,
    FN_GET_TOKEN_INFO = 6,
    FN_OPEN_SESSION = 12,
    FN_CLOSE_SESSION = 13,
    FN_CLOSE_ALL_SESSIONS = 14,
    FN_LOGIN = 18,
    FN_DESTROY_OBJECT = 22,
    FN_GET_ATTRIBUTE_VALUE = 24,
    FN_SET_ATTRIBUTE_VALUE = 25,
    FN_FIND_OBJECTS_INIT = 26,
    FN_FIND_OBJECTS = 27,
    FN_FIND_OBJECTS_FINAL = 28,
    FN_SIGN_INIT = 42,
    FN_SIGN = 43,
    FN_DERIVE_KEY = 62,
    FN_GET_INTERFACE_LIST = 68,
    FN_GET_INTERFACE = 69,
    FN_DECAPSULATE_KEY = 93,
};

constexpr ck_rv CKR_OK = 0x00000000UL;
constexpr ck_rv CKR_SLOT_ID_INVALID = 0x00000003UL;
constexpr ck_rv CKR_GENERAL_ERROR = 0x00000005UL;
constexpr ck_rv CKR_FUNCTION_FAILED = 0x00000006UL;
constexpr ck_rv CKR_ARGUMENTS_BAD = 0x00000007UL;
constexpr ck_rv CKR_ATTRIBUTE_TYPE_INVALID = 0x00000012UL;
constexpr ck_rv CKR_ATTRIBUTE_VALUE_INVALID = 0x00000013UL;
constexpr ck_rv CKR_FUNCTION_NOT_SUPPORTED = 0x00000054UL;
constexpr ck_rv CKR_KEY_HANDLE_INVALID = 0x00000060UL;
constexpr ck_rv CKR_KEY_TYPE_INCONSISTENT = 0x00000063UL;
constexpr ck_rv CKR_MECHANISM_INVALID = 0x00000070UL;
constexpr ck_rv CKR_MECHANISM_PARAM_INVALID = 0x00000071UL;
constexpr ck_rv CKR_OBJECT_HANDLE_INVALID = 0x00000082UL;
constexpr ck_rv CKR_OPERATION_NOT_INITIALIZED = 0x00000091UL;
constexpr ck_rv CKR_PIN_INCORRECT = 0x000000A0UL;
constexpr ck_rv CKR_SESSION_HANDLE_INVALID = 0x000000B3UL;
constexpr ck_rv CKR_USER_ALREADY_LOGGED_IN = 0x00000100UL;
constexpr ck_rv CKR_USER_NOT_LOGGED_IN = 0x00000101UL;
constexpr ck_rv CKR_BUFFER_TOO_SMALL = 0x00000150UL;

constexpr ck_flags CKF_TOKEN_PRESENT = 0x00000001UL;
constexpr ck_flags CKF_LOGIN_REQUIRED = 0x00000004UL;

constexpr ck_ulong CKK_GENERIC_SECRET = 0x00000010UL;

constexpr ck_attribute_type CKA_CLASS = 0x00000000UL;
constexpr ck_attribute_type CKA_TOKEN = 0x00000001UL;
constexpr ck_attribute_type CKA_LABEL = 0x00000003UL;
constexpr ck_attribute_type CKA_VALUE = 0x00000011UL;
constexpr ck_attribute_type CKA_KEY_TYPE = 0x00000100UL;
constexpr ck_attribute_type CKA_ID = 0x00000102UL;
constexpr ck_attribute_type CKA_SENSITIVE = 0x00000103UL;
constexpr ck_attribute_type CKA_DERIVE = 0x0000010CUL;
constexpr ck_attribute_type CKA_VALUE_LEN = 0x00000161UL;
constexpr ck_attribute_type CKA_EXTRACTABLE = 0x00000162UL;
constexpr ck_attribute_type CKA_PARAMETER_SET = 0x0000061DUL;
constexpr ck_attribute_type CKA_DECAPSULATE = 0x00000634UL;

constexpr ck_byte      CK_FALSE = 0;
constexpr ck_byte      CK_TRUE = 1;
constexpr ck_ulong     CKD_NULL = 0x00000001UL;
constexpr ck_user_type CKU_USER = 1UL;

constexpr ck_ulong CK_UNAVAILABLE_INFORMATION = ~static_cast<ck_ulong>(0);

namespace {

/* Local curve crypto helpers, computed with the crypto backend rnp is built
 * against. */
bool
derive_shared(int                         kind,
              const std::vector<uint8_t> &priv,
              const ck_byte *             peer,
              size_t                      peer_len,
              std::vector<ck_byte> &      out)
{
#if defined(CRYPTO_BACKEND_BOTAN)
    botan_privkey_t key = nullptr;
    int             rc = 1;
    switch (kind) {
    case RNP_TEST_PKCS11_KEY_X25519:
        rc = botan_privkey_load_x25519(&key, priv.data());
        break;
#if defined(ENABLE_CRYPTO_REFRESH)
    case RNP_TEST_PKCS11_KEY_X448:
        rc = botan_privkey_load_x448(&key, priv.data());
        break;
#endif
    default:
        return false;
    }
    if (rc) {
        return false;
    }
    botan_pk_op_ka_t op = nullptr;
    if (botan_pk_op_key_agreement_create(&op, key, "Raw", 0)) {
        botan_privkey_destroy(key);
        return false;
    }
    size_t slen = 0;
    bool   ok = false;
    if (!botan_pk_op_key_agreement_size(op, &slen) && slen) {
        out.resize(slen);
        if (!botan_pk_op_key_agreement(op, out.data(), &slen, peer, peer_len, nullptr, 0)) {
            out.resize(slen);
            ok = true;
        }
    }
    botan_pk_op_key_agreement_destroy(op);
    botan_privkey_destroy(key);
    return ok;
#elif defined(CRYPTO_BACKEND_OPENSSL)
    int nid = 0;
    switch (kind) {
    case RNP_TEST_PKCS11_KEY_X25519:
        nid = EVP_PKEY_X25519;
        break;
#if defined(ENABLE_CRYPTO_REFRESH)
    case RNP_TEST_PKCS11_KEY_X448:
        nid = EVP_PKEY_X448;
        break;
#endif
    default:
        return false;
    }
    EVP_PKEY *    key = EVP_PKEY_new_raw_private_key(nid, nullptr, priv.data(), priv.size());
    EVP_PKEY *    other = EVP_PKEY_new_raw_public_key(nid, nullptr, peer, peer_len);
    EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new(key, nullptr) : nullptr;
    bool          ok = false;
    if (key && other && ctx && (EVP_PKEY_derive_init(ctx) > 0) &&
        (EVP_PKEY_derive_set_peer(ctx, other) > 0)) {
        size_t slen = 0;
        if ((EVP_PKEY_derive(ctx, nullptr, &slen) > 0) && slen) {
            out.resize(slen);
            if ((EVP_PKEY_derive(ctx, out.data(), &slen) > 0) && slen) {
                out.resize(slen);
                ok = true;
            }
        }
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(other);
    EVP_PKEY_free(key);
    return ok;
#else
    (void) kind;
    (void) priv;
    (void) peer;
    (void) peer_len;
    (void) out;
    return false;
#endif
}

bool
sign_message(int                         kind,
             const std::vector<uint8_t> &priv,
             const ck_byte *             data,
             size_t                      data_len,
             std::vector<ck_byte> &      sig)
{
#if defined(CRYPTO_BACKEND_BOTAN)
    botan_privkey_t key = nullptr;
    size_t          sig_len = 0;
    int             rc = 1;
    switch (kind) {
    case RNP_TEST_PKCS11_KEY_ED25519:
        rc = botan_privkey_load_ed25519(&key, priv.data());
        sig_len = 64;
        break;
#if defined(ENABLE_CRYPTO_REFRESH)
    case RNP_TEST_PKCS11_KEY_ED448:
        rc = botan_privkey_load_ed448(&key, priv.data());
        sig_len = 114;
        break;
#endif
    default:
        return false;
    }
    if (rc) {
        return false;
    }
    botan_rng_t rng = nullptr;
    if (botan_rng_init(&rng, nullptr)) {
        botan_privkey_destroy(key);
        return false;
    }
    botan_pk_op_sign_t op = nullptr;
    bool               ok = false;
    if (!botan_pk_op_sign_create(&op, key, "Pure", 0) &&
        !botan_pk_op_sign_update(op, data, data_len)) {
        sig.resize(sig_len);
        if (!botan_pk_op_sign_finish(op, rng, sig.data(), &sig_len)) {
            sig.resize(sig_len);
            ok = true;
        }
    }
    if (op) {
        botan_pk_op_sign_destroy(op);
    }
    botan_rng_destroy(rng);
    botan_privkey_destroy(key);
    return ok;
#elif defined(CRYPTO_BACKEND_OPENSSL)
    int nid = 0;
    switch (kind) {
    case RNP_TEST_PKCS11_KEY_ED25519:
        nid = EVP_PKEY_ED25519;
        break;
#if defined(ENABLE_CRYPTO_REFRESH)
    case RNP_TEST_PKCS11_KEY_ED448:
        nid = EVP_PKEY_ED448;
        break;
#endif
    default:
        return false;
    }
    EVP_PKEY *  key = EVP_PKEY_new_raw_private_key(nid, nullptr, priv.data(), priv.size());
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool        ok = false;
    if (key && ctx && (EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, key) > 0)) {
        size_t sig_len = (nid == EVP_PKEY_ED25519) ? 64 : 114;
        sig.resize(sig_len);
        if ((EVP_DigestSign(ctx, sig.data(), &sig_len, data, data_len) > 0) && sig_len) {
            sig.resize(sig_len);
            ok = true;
        }
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
#else
    (void) kind;
    (void) priv;
    (void) data;
    (void) data_len;
    (void) sig;
    return false;
#endif
}

struct Object {
    ck_object_handle     handle{};
    ck_ulong             cls{};
    ck_ulong             key_type{};
    ck_ulong             param_set{};
    int                  kind{};
    std::vector<ck_byte> id;
    std::string          label;
    std::vector<ck_byte> value;
    bool                 derive{};
    bool                 decapsulate{};
    bool                 sensitive{};
    bool                 extractable{};
    bool                 token{};
};

struct SessionState {
    ck_session_handle             handle{};
    bool                          logged_in{};
    bool                          find_active{};
    std::vector<ck_object_handle> find_results;
    size_t                        find_pos{};
    bool                          sign_active{};
    ck_mechanism_type             sign_mech{};
    ck_object_handle              sign_key{};
};

std::vector<Object>       g_objects;
std::vector<SessionState> g_sessions;
ck_session_handle         g_next_session = 1;
ck_object_handle          g_next_object = 1;
std::string               g_pin = "1234";
rnp_test_p11_ops          g_ops{};
void *                    g_ops_ctx = nullptr;

Object *
find_object_handle(ck_object_handle handle)
{
    for (auto &obj : g_objects) {
        if (obj.handle == handle) {
            return &obj;
        }
    }
    return nullptr;
}

SessionState *
find_session(ck_session_handle handle)
{
    for (auto &s : g_sessions) {
        if (s.handle == handle) {
            return &s;
        }
    }
    return nullptr;
}

bool
attr_ulong(const ck_attribute &attr, ck_ulong &out)
{
    if (!attr.pValue || (attr.ulValueLen != sizeof(out))) {
        return false;
    }
    memcpy(&out, attr.pValue, sizeof(out));
    return true;
}

ck_object_handle
push_object(Object obj)
{
    obj.handle = g_next_object++;
    g_objects.push_back(std::move(obj));
    return g_objects.back().handle;
}

ck_object_handle
add_object(ck_ulong       cls,
           ck_ulong       key_type,
           ck_ulong       param_set,
           const ck_byte *id,
           size_t         id_len,
           const char *   label,
           const ck_byte *value,
           size_t         value_len)
{
    Object obj;
    obj.cls = cls;
    obj.key_type = key_type;
    obj.param_set = param_set;
    if (id && id_len) {
        obj.id.assign(id, id + id_len);
    }
    if (label) {
        obj.label = label;
    }
    if (value && value_len) {
        obj.value.assign(value, value + value_len);
    }
    obj.derive = (cls == 3UL) && ((key_type == RNP_TEST_P11_CKK_EC_MONTGOMERY) ||
                                  (key_type == RNP_TEST_P11_CKK_EC));
    obj.decapsulate = (cls == 3UL) && (key_type == RNP_TEST_P11_CKK_ML_KEM);
    obj.sensitive = (cls == 3UL);
    obj.extractable = (cls != 3UL);
    obj.token = false;
    return push_object(std::move(obj));
}

ck_object_handle
add_secret_key(const std::vector<ck_byte> &value)
{
    return add_object(
      4UL, CKK_GENERIC_SECRET, 0, nullptr, 0, nullptr, value.data(), value.size());
}

bool
object_attribute(const Object &obj, ck_attribute_type type, std::vector<ck_byte> &out)
{
    out.clear();
    auto add_ulong = [&out](ck_ulong v) {
        out.resize(sizeof(v));
        memcpy(out.data(), &v, sizeof(v));
    };
    auto add_byte = [&out](ck_byte v) { out.assign(1, v); };
    switch (type) {
    case CKA_CLASS:
        add_ulong(obj.cls);
        return true;
    case CKA_KEY_TYPE:
        add_ulong(obj.key_type);
        return true;
    case CKA_PARAMETER_SET:
        if (!obj.param_set) {
            return false;
        }
        add_ulong(obj.param_set);
        return true;
    case CKA_LABEL:
        out.assign(obj.label.begin(), obj.label.end());
        return true;
    case CKA_ID:
        out.assign(obj.id.begin(), obj.id.end());
        return true;
    case CKA_VALUE:
        out.assign(obj.value.begin(), obj.value.end());
        return true;
    case CKA_SENSITIVE:
        add_byte(obj.sensitive ? CK_TRUE : CK_FALSE);
        return true;
    case CKA_EXTRACTABLE:
        add_byte(obj.extractable ? CK_TRUE : CK_FALSE);
        return true;
    case CKA_TOKEN:
        add_byte(obj.token ? CK_TRUE : CK_FALSE);
        return true;
    case CKA_DERIVE:
        add_byte(obj.derive ? CK_TRUE : CK_FALSE);
        return true;
    case CKA_DECAPSULATE:
        add_byte(obj.decapsulate ? CK_TRUE : CK_FALSE);
        return true;
    case CKA_VALUE_LEN:
        add_ulong(obj.value.size());
        return true;
    default:
        return false;
    }
}

ck_rv ck_initialize(ck_void_ptr)
{
    return CKR_OK;
}

ck_rv ck_finalize(ck_void_ptr)
{
    g_sessions.clear();
    return CKR_OK;
}

ck_rv
ck_get_slot_list(ck_byte token_present, ck_slot_id *slot_list, ck_ulong *count)
{
    (void) token_present;
    if (!count) {
        return CKR_ARGUMENTS_BAD;
    }
    if (!slot_list) {
        *count = 1;
        return CKR_OK;
    }
    if (*count < 1) {
        *count = 1;
        return CKR_BUFFER_TOO_SMALL;
    }
    slot_list[0] = 1;
    *count = 1;
    return CKR_OK;
}

ck_rv
ck_get_token_info(ck_slot_id slot, ck_token_info *info)
{
    if (!info) {
        return CKR_ARGUMENTS_BAD;
    }
    if (slot != 1) {
        return CKR_SLOT_ID_INVALID;
    }
    memset(info, 0, sizeof(*info));
    memset(info->label, ' ', sizeof(info->label));
    memcpy(info->label, "rnp-test-pqc", 12);
    memset(info->manufacturer_id, ' ', sizeof(info->manufacturer_id));
    memcpy(info->manufacturer_id, "rnp", 3);
    memset(info->model, ' ', sizeof(info->model));
    memcpy(info->model, "test-module", 11);
    memset(info->serial_number, ' ', sizeof(info->serial_number));
    memcpy(info->serial_number, "0000000000000001", 16);
    info->flags = CKF_TOKEN_PRESENT | CKF_LOGIN_REQUIRED;
    return CKR_OK;
}

ck_rv
ck_open_session(ck_slot_id         slot,
                ck_flags           flags,
                ck_void_ptr        application,
                ck_void_ptr        notify,
                ck_session_handle *session)
{
    (void) flags;
    (void) application;
    (void) notify;
    if (!session || (slot != 1)) {
        return CKR_ARGUMENTS_BAD;
    }
    SessionState state;
    state.handle = g_next_session++;
    g_sessions.push_back(state);
    *session = g_sessions.back().handle;
    return CKR_OK;
}

ck_rv
ck_close_session(ck_session_handle session)
{
    for (auto it = g_sessions.begin(); it != g_sessions.end(); ++it) {
        if (it->handle == session) {
            g_sessions.erase(it);
            return CKR_OK;
        }
    }
    return CKR_SESSION_HANDLE_INVALID;
}

ck_rv ck_close_all_sessions(ck_slot_id)
{
    g_sessions.clear();
    return CKR_OK;
}

ck_rv
ck_login(ck_session_handle session, ck_user_type user, ck_byte *pin, ck_ulong pin_len)
{
    if (user != CKU_USER) {
        return CKR_ARGUMENTS_BAD;
    }
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    std::string provided(pin ? reinterpret_cast<const char *>(pin) : "", pin_len);
    if (provided != g_pin) {
        return CKR_PIN_INCORRECT;
    }
    if (s->logged_in) {
        return CKR_USER_ALREADY_LOGGED_IN;
    }
    s->logged_in = true;
    return CKR_OK;
}

ck_rv
ck_find_objects_init(ck_session_handle session, ck_attribute *tmpl, ck_ulong count)
{
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (count && !tmpl) {
        return CKR_ARGUMENTS_BAD;
    }
    s->find_active = true;
    s->find_results.clear();
    s->find_pos = 0;
    for (const auto &obj : g_objects) {
        bool match = true;
        for (ck_ulong i = 0; i < count; i++) {
            const auto &a = tmpl[i];
            if (a.type == CKA_CLASS) {
                ck_ulong cls = 0;
                if (!attr_ulong(a, cls)) {
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                }
                match = match && (cls == obj.cls);
            } else if (a.type == CKA_ID) {
                std::vector<ck_byte> id;
                if (a.pValue && a.ulValueLen) {
                    id.assign(static_cast<ck_byte *>(a.pValue),
                              static_cast<ck_byte *>(a.pValue) + a.ulValueLen);
                }
                match = match && (id == obj.id);
            } else if (a.type == CKA_LABEL) {
                std::string label;
                if (a.pValue && a.ulValueLen) {
                    label.assign(static_cast<const char *>(a.pValue), a.ulValueLen);
                }
                match = match && (label == obj.label);
            }
            if (!match) {
                break;
            }
        }
        if (match) {
            s->find_results.push_back(obj.handle);
        }
    }
    return CKR_OK;
}

ck_rv
ck_find_objects(ck_session_handle session,
                ck_object_handle *objects,
                ck_ulong          max_count,
                ck_ulong *        found)
{
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!found || (!objects && max_count)) {
        return CKR_ARGUMENTS_BAD;
    }
    *found = 0;
    while (s->find_active && (*found < max_count) && (s->find_pos < s->find_results.size())) {
        const ck_object_handle handle = s->find_results[s->find_pos++];
        if (find_object_handle(handle)) {
            objects[(*found)++] = handle;
        }
    }
    return CKR_OK;
}

ck_rv
ck_find_objects_final(ck_session_handle session)
{
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    s->find_active = false;
    s->find_results.clear();
    s->find_pos = 0;
    return CKR_OK;
}

ck_rv
ck_get_attribute_value(ck_session_handle session,
                       ck_object_handle  object,
                       ck_attribute *    templ,
                       ck_ulong          count)
{
    if (!find_session(session)) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    auto *obj = find_object_handle(object);
    if (!obj) {
        return CKR_OBJECT_HANDLE_INVALID;
    }
    if (count && !templ) {
        return CKR_ARGUMENTS_BAD;
    }
    for (ck_ulong i = 0; i < count; i++) {
        auto &               a = templ[i];
        std::vector<ck_byte> value;
        if (!object_attribute(*obj, a.type, value)) {
            a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
            return CKR_ATTRIBUTE_TYPE_INVALID;
        }
        if (!a.pValue) {
            a.ulValueLen = value.size();
            continue;
        }
        if (a.ulValueLen < value.size()) {
            a.ulValueLen = value.size();
            return CKR_BUFFER_TOO_SMALL;
        }
        if (!value.empty()) {
            memcpy(a.pValue, value.data(), value.size());
        }
        a.ulValueLen = value.size();
    }
    return CKR_OK;
}

ck_rv
ck_set_attribute_value(ck_session_handle session,
                       ck_object_handle  object,
                       ck_attribute *    templ,
                       ck_ulong          count)
{
    if (!find_session(session)) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    auto *obj = find_object_handle(object);
    if (!obj) {
        return CKR_OBJECT_HANDLE_INVALID;
    }
    for (ck_ulong i = 0; i < count; i++) {
        if (templ[i].type != CKA_DERIVE) {
            return CKR_ATTRIBUTE_TYPE_INVALID;
        }
        if ((templ[i].ulValueLen != 1) || !templ[i].pValue) {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        obj->derive = *static_cast<ck_byte *>(templ[i].pValue) != 0;
    }
    return CKR_OK;
}

ck_rv
ck_destroy_object(ck_session_handle session, ck_object_handle object)
{
    if (!find_session(session)) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    for (auto it = g_objects.begin(); it != g_objects.end(); ++it) {
        if (it->handle == object) {
            g_objects.erase(it);
            return CKR_OK;
        }
    }
    return CKR_OBJECT_HANDLE_INVALID;
}

ck_rv
ck_sign_init(ck_session_handle session, ck_mechanism *mechanism, ck_object_handle key)
{
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!s->logged_in) {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if (!mechanism) {
        return CKR_ARGUMENTS_BAD;
    }
    auto *obj = find_object_handle(key);
    if (!obj || (obj->cls != 3UL)) {
        return CKR_KEY_HANDLE_INVALID;
    }
    ck_ulong expected_type = 0;
    switch (mechanism->mechanism) {
    case RNP_TEST_P11_CKM_ML_DSA:
        expected_type = RNP_TEST_P11_CKK_ML_DSA;
        break;
    case RNP_TEST_P11_CKM_EDDSA:
        expected_type = RNP_TEST_P11_CKK_EC_EDWARDS;
        break;
    case RNP_TEST_P11_CKM_ECDSA:
        expected_type = RNP_TEST_P11_CKK_EC;
        break;
    default:
        return CKR_MECHANISM_INVALID;
    }
    if (obj->key_type != expected_type) {
        return CKR_KEY_TYPE_INCONSISTENT;
    }
    if (mechanism->mechanism == RNP_TEST_P11_CKM_ML_DSA) {
        /* CKM_ML_DSA accepts an optional CK_SIGN_ADDITIONAL_CONTEXT; the
         * caller uses the defaults (no context, preferred hedging). */
        if (mechanism->pParameter &&
            (mechanism->ulParameterLen != 2 * sizeof(ck_ulong) + sizeof(void *))) {
            return CKR_MECHANISM_PARAM_INVALID;
        }
    }
    if (!obj->kind && !g_ops.sign) {
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    s->sign_active = true;
    s->sign_mech = mechanism->mechanism;
    s->sign_key = key;
    return CKR_OK;
}

ck_rv
ck_sign(ck_session_handle session,
        ck_byte *         data,
        ck_ulong          data_len,
        ck_byte *         signature,
        ck_ulong *        signature_len)
{
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!s->logged_in) {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if (!s->sign_active) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }
    if (!signature_len || (!data && data_len)) {
        return CKR_ARGUMENTS_BAD;
    }
    auto *obj = find_object_handle(s->sign_key);
    if (!obj) {
        s->sign_active = false;
        return CKR_KEY_HANDLE_INVALID;
    }
    if (obj->kind) {
        std::vector<ck_byte> sig;
        if (!sign_message(obj->kind, obj->value, data, data_len, sig)) {
            s->sign_active = false;
            return CKR_GENERAL_ERROR;
        }
        s->sign_active = false;
        const ck_ulong capacity = *signature_len;
        *signature_len = static_cast<ck_ulong>(sig.size());
        if (!signature || (capacity < sig.size())) {
            return CKR_BUFFER_TOO_SMALL;
        }
        memcpy(signature, sig.data(), sig.size());
        return CKR_OK;
    }
    if (!g_ops.sign) {
        s->sign_active = false;
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    size_t cap = *signature_len;
    size_t produced = cap;
    int    rc = g_ops.sign(g_ops_ctx,
                        obj->key_type,
                        obj->param_set,
                        obj->value.data(),
                        obj->value.size(),
                        s->sign_mech,
                        data,
                        data_len,
                        signature,
                        &produced);
    s->sign_active = false;
    if (rc) {
        if (produced > cap) {
            *signature_len = produced;
            return CKR_BUFFER_TOO_SMALL;
        }
        return CKR_FUNCTION_FAILED;
    }
    *signature_len = produced;
    return CKR_OK;
}

ck_rv
ck_derive_key(ck_session_handle session,
              ck_mechanism *    mechanism,
              ck_object_handle  priv,
              ck_attribute *    templ,
              ck_ulong          count,
              ck_object_handle *key)
{
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!s->logged_in) {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if (!mechanism || !key) {
        return CKR_ARGUMENTS_BAD;
    }
    if (mechanism->mechanism != RNP_TEST_P11_CKM_ECDH1_DERIVE) {
        return CKR_MECHANISM_INVALID;
    }
    if (!mechanism->pParameter ||
        (mechanism->ulParameterLen != sizeof(ck_ecdh1_derive_params))) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    auto *obj = find_object_handle(priv);
    if (!obj || (obj->cls != 3UL)) {
        return CKR_KEY_HANDLE_INVALID;
    }
    if ((obj->key_type != RNP_TEST_P11_CKK_EC_MONTGOMERY) &&
        (obj->key_type != RNP_TEST_P11_CKK_EC)) {
        return CKR_KEY_TYPE_INCONSISTENT;
    }
    auto *params = static_cast<ck_ecdh1_derive_params *>(mechanism->pParameter);
    if (obj->kind) {
        if ((params->kdf != CKD_NULL) || params->ul_shared_data_len || params->p_shared_data) {
            return CKR_MECHANISM_PARAM_INVALID;
        }
        size_t field = 0;
        switch (obj->kind) {
        case RNP_TEST_PKCS11_KEY_X25519:
            field = 32;
            break;
#if defined(ENABLE_CRYPTO_REFRESH)
        case RNP_TEST_PKCS11_KEY_X448:
            field = 56;
            break;
#endif
        default:
            return CKR_KEY_TYPE_INCONSISTENT;
        }
        if ((params->ul_public_data_len != field) || !params->p_public_data) {
            return CKR_MECHANISM_PARAM_INVALID;
        }
        ck_ulong cls = 4UL;
        ck_ulong key_type = CKK_GENERIC_SECRET;
        ck_ulong value_len = 0;
        bool     has_value_len = false;
        for (ck_ulong i = 0; i < count; i++) {
            const ck_attribute &attr = templ[i];
            if (attr.type == CKA_CLASS) {
                if (!attr_ulong(attr, cls)) {
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                }
            } else if (attr.type == CKA_KEY_TYPE) {
                if (!attr_ulong(attr, key_type)) {
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                }
            } else if (attr.type == CKA_VALUE_LEN) {
                if (!attr_ulong(attr, value_len)) {
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                }
                has_value_len = true;
            }
        }
        if ((cls != 4UL) || (key_type != CKK_GENERIC_SECRET)) {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        std::vector<ck_byte> secret;
        if (!derive_shared(obj->kind,
                           obj->value,
                           params->p_public_data,
                           params->ul_public_data_len,
                           secret)) {
            return CKR_GENERAL_ERROR;
        }
        if (has_value_len) {
            if (value_len > secret.size()) {
                return CKR_ATTRIBUTE_VALUE_INVALID;
            }
            if (value_len < secret.size()) {
                secret.erase(secret.begin(), secret.begin() + (secret.size() - value_len));
            }
        }
        *key = add_secret_key(secret);
        return CKR_OK;
    }
    if (!g_ops.derive) {
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    size_t cap = 512;
    for (ck_ulong i = 0; (i < count) && templ; i++) {
        ck_ulong value_len = 0;
        if ((templ[i].type == CKA_VALUE_LEN) && attr_ulong(templ[i], value_len) && value_len) {
            cap = value_len;
        }
    }
    std::vector<ck_byte> secret(cap);
    size_t               len = cap;
    int                  rc = g_ops.derive(g_ops_ctx,
                          obj->key_type,
                          obj->param_set,
                          obj->value.data(),
                          obj->value.size(),
                          params->p_public_data,
                          params->ul_public_data_len,
                          secret.data(),
                          &len);
    if (rc || (len > cap)) {
        return (len > cap) ? CKR_BUFFER_TOO_SMALL : CKR_FUNCTION_FAILED;
    }
    secret.resize(len);
    *key = add_secret_key(secret);
    memset(secret.data(), 0, secret.size());
    return CKR_OK;
}

ck_rv
ck_decapsulate_key(ck_session_handle session,
                   ck_mechanism *    mechanism,
                   ck_object_handle  priv,
                   ck_attribute *    templ,
                   ck_ulong          count,
                   ck_byte *         ciphertext,
                   ck_ulong          ciphertext_len,
                   ck_object_handle *key)
{
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!s->logged_in) {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if (!mechanism || !key) {
        return CKR_ARGUMENTS_BAD;
    }
    if (mechanism->mechanism != RNP_TEST_P11_CKM_ML_KEM) {
        return CKR_MECHANISM_INVALID;
    }
    if (mechanism->pParameter) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    auto *obj = find_object_handle(priv);
    if (!obj || (obj->cls != 3UL)) {
        return CKR_KEY_HANDLE_INVALID;
    }
    if (obj->key_type != RNP_TEST_P11_CKK_ML_KEM) {
        return CKR_KEY_TYPE_INCONSISTENT;
    }
    if (!obj->decapsulate) {
        return CKR_KEY_TYPE_INCONSISTENT;
    }
    if (!g_ops.decapsulate) {
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    size_t cap = 32;
    for (ck_ulong i = 0; (i < count) && templ; i++) {
        ck_ulong value_len = 0;
        if ((templ[i].type == CKA_VALUE_LEN) && attr_ulong(templ[i], value_len) && value_len) {
            cap = value_len;
        }
    }
    std::vector<ck_byte> secret(cap);
    size_t               len = cap;
    int                  rc = g_ops.decapsulate(g_ops_ctx,
                               obj->key_type,
                               obj->param_set,
                               obj->value.data(),
                               obj->value.size(),
                               ciphertext,
                               ciphertext_len,
                               secret.data(),
                               &len);
    if (rc || (len > cap)) {
        return (len > cap) ? CKR_BUFFER_TOO_SMALL : CKR_FUNCTION_FAILED;
    }
    secret.resize(len);
    *key = add_secret_key(secret);
    memset(secret.data(), 0, secret.size());
    return CKR_OK;
}

extern "C" ck_rv C_GetInterface(const char *, ck_version *, ck_interface **, ck_flags);
extern "C" ck_rv C_GetFunctionList(ck_function_list **);
ck_rv            C_GetInterfaceList(ck_interface *interfaces, ck_ulong *count);

ck_function_list *
function_list()
{
    static ck_function_list list{};
    if (list.version.major) {
        return &list;
    }
    list.version.major = 3;
    list.version.minor = 2;
    list.fn[FN_INITIALIZE] = reinterpret_cast<ck_void_ptr>(&ck_initialize);
    list.fn[FN_FINALIZE] = reinterpret_cast<ck_void_ptr>(&ck_finalize);
    list.fn[FN_GET_FUNCTION_LIST] = reinterpret_cast<ck_void_ptr>(&C_GetFunctionList);
    list.fn[FN_GET_SLOT_LIST] = reinterpret_cast<ck_void_ptr>(&ck_get_slot_list);
    list.fn[FN_GET_TOKEN_INFO] = reinterpret_cast<ck_void_ptr>(&ck_get_token_info);
    list.fn[FN_OPEN_SESSION] = reinterpret_cast<ck_void_ptr>(&ck_open_session);
    list.fn[FN_CLOSE_SESSION] = reinterpret_cast<ck_void_ptr>(&ck_close_session);
    list.fn[FN_CLOSE_ALL_SESSIONS] = reinterpret_cast<ck_void_ptr>(&ck_close_all_sessions);
    list.fn[FN_LOGIN] = reinterpret_cast<ck_void_ptr>(&ck_login);
    list.fn[FN_DESTROY_OBJECT] = reinterpret_cast<ck_void_ptr>(&ck_destroy_object);
    list.fn[FN_GET_ATTRIBUTE_VALUE] = reinterpret_cast<ck_void_ptr>(&ck_get_attribute_value);
    list.fn[FN_SET_ATTRIBUTE_VALUE] = reinterpret_cast<ck_void_ptr>(&ck_set_attribute_value);
    list.fn[FN_FIND_OBJECTS_INIT] = reinterpret_cast<ck_void_ptr>(&ck_find_objects_init);
    list.fn[FN_FIND_OBJECTS] = reinterpret_cast<ck_void_ptr>(&ck_find_objects);
    list.fn[FN_FIND_OBJECTS_FINAL] = reinterpret_cast<ck_void_ptr>(&ck_find_objects_final);
    list.fn[FN_SIGN_INIT] = reinterpret_cast<ck_void_ptr>(&ck_sign_init);
    list.fn[FN_SIGN] = reinterpret_cast<ck_void_ptr>(&ck_sign);
    list.fn[FN_DERIVE_KEY] = reinterpret_cast<ck_void_ptr>(&ck_derive_key);
    list.fn[FN_GET_INTERFACE_LIST] = reinterpret_cast<ck_void_ptr>(&C_GetInterfaceList);
    list.fn[FN_GET_INTERFACE] = reinterpret_cast<ck_void_ptr>(&C_GetInterface);
    list.fn[FN_DECAPSULATE_KEY] = reinterpret_cast<ck_void_ptr>(&ck_decapsulate_key);
    return &list;
}

ck_interface *
module_interface()
{
    static ck_interface iface{};
    iface.p_interface_name = "PKCS 11";
    iface.p_function_list = function_list();
    iface.flags = 0;
    return &iface;
}

ck_rv
C_GetInterfaceList(ck_interface *interfaces, ck_ulong *count)
{
    if (!count) {
        return CKR_ARGUMENTS_BAD;
    }
    if (!interfaces) {
        *count = 1;
        return CKR_OK;
    }
    if (*count < 1) {
        *count = 1;
        return CKR_BUFFER_TOO_SMALL;
    }
    interfaces[0] = *module_interface();
    *count = 1;
    return CKR_OK;
}

void
reset_state()
{
    g_objects.clear();
    g_sessions.clear();
    g_next_session = 1;
    g_next_object = 1;
    g_pin = "1234";
    g_ops = rnp_test_p11_ops{};
    g_ops_ctx = nullptr;
}

} // namespace

extern "C" {

ck_rv
C_GetInterface(const char *name, ck_version *version, ck_interface **iface, ck_flags flags)
{
    (void) flags;
    if (!iface) {
        return CKR_ARGUMENTS_BAD;
    }
    if (name && strcmp(name, "PKCS 11") != 0) {
        return CKR_ARGUMENTS_BAD;
    }
    if (version && ((version->major != 3) || (version->minor != 2))) {
        return CKR_ARGUMENTS_BAD;
    }
    *iface = module_interface();
    return CKR_OK;
}

ck_rv
C_GetFunctionList(ck_function_list **list)
{
    if (!list) {
        return CKR_ARGUMENTS_BAD;
    }
    *list = function_list();
    return CKR_OK;
}

void
rnp_test_p11_set_ops(const struct rnp_test_p11_ops *ops, void *ctx)
{
    if (ops) {
        g_ops = *ops;
    } else {
        g_ops = rnp_test_p11_ops{};
    }
    g_ops_ctx = ctx;
}

void
rnp_test_p11_set_pin(const char *pin)
{
    g_pin = pin ? pin : "";
}

void
rnp_test_p11_reset(void)
{
    reset_state();
}

int
rnp_test_p11_add_object(unsigned long        cls,
                        unsigned long        key_type,
                        unsigned long        param_set,
                        const unsigned char *id,
                        size_t               id_len,
                        const char *         label,
                        const unsigned char *value,
                        size_t               value_len)
{
    return (int) add_object(cls, key_type, param_set, id, id_len, label, value, value_len);
}

int
rnp_test_pkcs11_reset(void)
{
    reset_state();
    return 0;
}

int
rnp_test_pkcs11_add_key(const char *   label,
                        const uint8_t *id,
                        size_t         id_len,
                        int            kind,
                        const uint8_t *value,
                        size_t         value_len)
{
    if (!label || !id || !id_len || !value) {
        return -1;
    }
    ck_ulong key_type = 0;
    size_t   expected = 0;
    switch (kind) {
    case RNP_TEST_PKCS11_KEY_X25519:
        key_type = RNP_TEST_P11_CKK_EC_MONTGOMERY;
        expected = 32;
        break;
    case RNP_TEST_PKCS11_KEY_X448:
        key_type = RNP_TEST_P11_CKK_EC_MONTGOMERY;
        expected = 56;
        break;
    case RNP_TEST_PKCS11_KEY_ED25519:
        key_type = RNP_TEST_P11_CKK_EC_EDWARDS;
        expected = 32;
        break;
    case RNP_TEST_PKCS11_KEY_ED448:
        key_type = RNP_TEST_P11_CKK_EC_EDWARDS;
        expected = 57;
        break;
    default:
        return -1;
    }
    if (value_len != expected) {
        return -1;
    }
    Object obj;
    obj.cls = 3UL;
    obj.key_type = key_type;
    obj.kind = kind;
    obj.label = label;
    obj.id.assign(id, id + id_len);
    obj.value.assign(value, value + value_len);
    obj.derive = false;
    obj.decapsulate = false;
    obj.sensitive = true;
    obj.extractable = false;
    obj.token = true;
    push_object(std::move(obj));
    return 0;
}

} // extern "C"
