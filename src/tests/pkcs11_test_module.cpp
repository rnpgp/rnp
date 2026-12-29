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

/* An in-tree PKCS#11 module for the PKCS#11 post-quantum key tests. It
 * implements the Cryptoki entry points used by rnp with standard ML-DSA
 * (CKM_ML_DSA, CKK_ML_DSA, CKA_PARAMETER_SET) and ML-KEM (CKM_ML_KEM,
 * CKK_ML_KEM, C_DecapsulateKey) semantics. The cryptographic operations are
 * delegated to the host test binary through rnp_test_p11_ops so the test does
 * not duplicate any crypto implementation and works with both crypto
 * backends. */

#include "pkcs11_test_module.h"
#include <cstring>
#include <string>
#include <vector>

namespace {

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

struct ck_function_list {
    ck_version  version;
    ck_void_ptr fn[104];
};

struct ck_interface {
    const char *p_interface_name;
    ck_void_ptr p_function_list;
    ck_flags    flags;
};

constexpr ck_rv CKR_OK = 0x00000000UL;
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
constexpr ck_user_type CKU_USER = 1UL;

constexpr ck_ulong CKO_PRIVATE_KEY = 3UL;
constexpr ck_ulong CKO_SECRET_KEY = 4UL;
constexpr ck_ulong CKK_GENERIC_SECRET = 0x00000010UL;

struct Object {
    ck_object_handle     handle{};
    ck_ulong             cls{};
    ck_ulong             key_type{};
    ck_ulong             param_set{};
    std::vector<ck_byte> id;
    std::string          label;
    std::vector<ck_byte> value;
    bool                 derive{};
    bool                 decapsulate{};
};

struct SessionState {
    ck_session_handle             handle{};
    bool                          logged_in{};
    std::vector<ck_object_handle> find_results;
    size_t                        find_pos{};
    bool                          sign_active{};
    ck_mechanism_type             sign_mech{};
    ck_object_handle              sign_key{};
};

std::vector<Object>       g_objects;
std::vector<SessionState> g_sessions;
ck_ulong                  g_next_session = 1;
ck_ulong                  g_next_object = 1;
std::string               g_pin;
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
    obj.handle = g_next_object++;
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
    obj.derive = (cls == CKO_PRIVATE_KEY) && ((key_type == RNP_TEST_P11_CKK_EC_MONTGOMERY) ||
                                              (key_type == RNP_TEST_P11_CKK_EC));
    obj.decapsulate = (cls == CKO_PRIVATE_KEY) && (key_type == RNP_TEST_P11_CKK_ML_KEM);
    g_objects.push_back(std::move(obj));
    return g_objects.back().handle;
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
        add_byte((obj.cls == CKO_PRIVATE_KEY) ? CK_TRUE : CK_FALSE);
        return true;
    case CKA_EXTRACTABLE:
        add_byte((obj.cls == CKO_PRIVATE_KEY) ? CK_FALSE : CK_TRUE);
        return true;
    case CKA_TOKEN:
        add_byte(CK_FALSE);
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

ck_object_handle
add_secret_key(const std::vector<ck_byte> &value)
{
    return add_object(
      CKO_SECRET_KEY, CKK_GENERIC_SECRET, 0, nullptr, 0, nullptr, value.data(), value.size());
}

ck_rv C_Initialize(ck_void_ptr)
{
    return CKR_OK;
}

ck_rv C_Finalize(ck_void_ptr)
{
    return CKR_OK;
}

ck_rv
C_GetSlotList(ck_byte token_present, ck_slot_id *slot_list, ck_ulong *count)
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
C_GetTokenInfo(ck_slot_id slot_id, ck_token_info *info)
{
    if (!info) {
        return CKR_ARGUMENTS_BAD;
    }
    if (slot_id != 1) {
        return CKR_ARGUMENTS_BAD;
    }
    memset(info, 0, sizeof(*info));
    memset(info->label, ' ', sizeof(info->label));
    const char *label = "rnp-test-pqc";
    memcpy(info->label, label, strlen(label));
    const char *manuf = "rnp";
    memcpy(info->manufacturer_id, manuf, strlen(manuf));
    const char *model = "test-module";
    memcpy(info->model, model, strlen(model));
    const char *serial = "0000000000000001";
    memcpy(info->serial_number, serial, strlen(serial));
    return CKR_OK;
}

ck_rv
C_OpenSession(ck_slot_id         slot_id,
              ck_flags           flags,
              ck_void_ptr        application,
              ck_void_ptr        notify,
              ck_session_handle *session)
{
    (void) flags;
    (void) application;
    (void) notify;
    if (!session || slot_id != 1) {
        return CKR_ARGUMENTS_BAD;
    }
    SessionState state;
    state.handle = g_next_session++;
    g_sessions.push_back(state);
    *session = g_sessions.back().handle;
    return CKR_OK;
}

ck_rv
C_CloseSession(ck_session_handle session)
{
    for (auto it = g_sessions.begin(); it != g_sessions.end(); ++it) {
        if (it->handle == session) {
            g_sessions.erase(it);
            return CKR_OK;
        }
    }
    return CKR_SESSION_HANDLE_INVALID;
}

ck_rv C_CloseAllSessions(ck_slot_id)
{
    g_sessions.clear();
    return CKR_OK;
}

ck_rv
C_Login(ck_session_handle session, ck_user_type user_type, ck_byte *pin, ck_ulong pin_len)
{
    if (user_type != CKU_USER) {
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
C_FindObjectsInit(ck_session_handle session, ck_attribute *templ, ck_ulong count)
{
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (count && !templ) {
        return CKR_ARGUMENTS_BAD;
    }
    s->find_results.clear();
    s->find_pos = 0;
    for (const auto &obj : g_objects) {
        bool match = true;
        for (ck_ulong i = 0; i < count; i++) {
            const auto &a = templ[i];
            if (a.type == CKA_CLASS) {
                if ((a.ulValueLen != sizeof(ck_ulong)) || !a.pValue) {
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                }
                ck_ulong cls = 0;
                memcpy(&cls, a.pValue, sizeof(cls));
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
C_FindObjects(ck_session_handle session,
              ck_object_handle *objects,
              ck_ulong          max_count,
              ck_ulong *        found)
{
    auto *s = find_session(session);
    if (!s || !objects || !found) {
        return CKR_ARGUMENTS_BAD;
    }
    *found = 0;
    while ((*found < max_count) && (s->find_pos < s->find_results.size())) {
        objects[(*found)++] = s->find_results[s->find_pos++];
    }
    return CKR_OK;
}

ck_rv
C_FindObjectsFinal(ck_session_handle session)
{
    auto *s = find_session(session);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    s->find_results.clear();
    s->find_pos = 0;
    return CKR_OK;
}

ck_rv
C_GetAttributeValue(ck_session_handle session,
                    ck_object_handle  object,
                    ck_attribute *    templ,
                    ck_ulong          count)
{
    (void) session;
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
            a.ulValueLen = (ck_ulong) -1;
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
C_SetAttributeValue(ck_session_handle session,
                    ck_object_handle  object,
                    ck_attribute *    templ,
                    ck_ulong          count)
{
    (void) session;
    auto *obj = find_object_handle(object);
    if (!obj) {
        return CKR_OBJECT_HANDLE_INVALID;
    }
    for (ck_ulong i = 0; i < count; i++) {
        if (templ[i].type == CKA_DERIVE) {
            if ((templ[i].ulValueLen != 1) || !templ[i].pValue) {
                return CKR_ATTRIBUTE_VALUE_INVALID;
            }
            obj->derive = *static_cast<ck_byte *>(templ[i].pValue) != 0;
        }
    }
    return CKR_OK;
}

ck_rv
C_DestroyObject(ck_session_handle session, ck_object_handle object)
{
    (void) session;
    for (auto it = g_objects.begin(); it != g_objects.end(); ++it) {
        if (it->handle == object) {
            g_objects.erase(it);
            return CKR_OK;
        }
    }
    return CKR_OBJECT_HANDLE_INVALID;
}

ck_rv
C_SignInit(ck_session_handle session, ck_mechanism *mechanism, ck_object_handle key)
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
    if (!obj || (obj->cls != CKO_PRIVATE_KEY)) {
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
    if (!g_ops.sign) {
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    s->sign_active = true;
    s->sign_mech = mechanism->mechanism;
    s->sign_key = key;
    return CKR_OK;
}

ck_rv
C_Sign(
  ck_session_handle session, ck_byte *data, ck_ulong data_len, ck_byte *sig, ck_ulong *sig_len)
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
    if (!sig_len) {
        return CKR_ARGUMENTS_BAD;
    }
    auto *obj = find_object_handle(s->sign_key);
    if (!obj) {
        s->sign_active = false;
        return CKR_KEY_HANDLE_INVALID;
    }
    if (!g_ops.sign) {
        s->sign_active = false;
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    size_t cap = *sig_len;
    size_t produced = cap;
    int    rc = g_ops.sign(g_ops_ctx,
                        obj->key_type,
                        obj->param_set,
                        obj->value.data(),
                        obj->value.size(),
                        s->sign_mech,
                        data,
                        data_len,
                        sig,
                        &produced);
    s->sign_active = false;
    if (rc) {
        if (produced > cap) {
            *sig_len = produced;
            return CKR_BUFFER_TOO_SMALL;
        }
        return CKR_FUNCTION_FAILED;
    }
    *sig_len = produced;
    return CKR_OK;
}

ck_rv
C_DeriveKey(ck_session_handle session,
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
    if (!obj || (obj->cls != CKO_PRIVATE_KEY)) {
        return CKR_KEY_HANDLE_INVALID;
    }
    if ((obj->key_type != RNP_TEST_P11_CKK_EC_MONTGOMERY) &&
        (obj->key_type != RNP_TEST_P11_CKK_EC)) {
        return CKR_KEY_TYPE_INCONSISTENT;
    }
    if (!g_ops.derive) {
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    auto * params = static_cast<ck_ecdh1_derive_params *>(mechanism->pParameter);
    size_t cap = 512;
    for (ck_ulong i = 0; (i < count) && templ; i++) {
        if ((templ[i].type == CKA_VALUE_LEN) && (templ[i].ulValueLen == sizeof(ck_ulong)) &&
            templ[i].pValue) {
            ck_ulong vlen = 0;
            memcpy(&vlen, templ[i].pValue, sizeof(vlen));
            if (vlen) {
                cap = vlen;
            }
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
C_DecapsulateKey(ck_session_handle session,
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
    if (!obj || (obj->cls != CKO_PRIVATE_KEY)) {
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
        if ((templ[i].type == CKA_VALUE_LEN) && (templ[i].ulValueLen == sizeof(ck_ulong)) &&
            templ[i].pValue) {
            ck_ulong vlen = 0;
            memcpy(&vlen, templ[i].pValue, sizeof(vlen));
            if (vlen) {
                cap = vlen;
            }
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
    list.fn[0] = reinterpret_cast<ck_void_ptr>(&C_Initialize);
    list.fn[1] = reinterpret_cast<ck_void_ptr>(&C_Finalize);
    list.fn[4] = reinterpret_cast<ck_void_ptr>(&C_GetSlotList);
    list.fn[6] = reinterpret_cast<ck_void_ptr>(&C_GetTokenInfo);
    list.fn[12] = reinterpret_cast<ck_void_ptr>(&C_OpenSession);
    list.fn[13] = reinterpret_cast<ck_void_ptr>(&C_CloseSession);
    list.fn[14] = reinterpret_cast<ck_void_ptr>(&C_CloseAllSessions);
    list.fn[18] = reinterpret_cast<ck_void_ptr>(&C_Login);
    list.fn[22] = reinterpret_cast<ck_void_ptr>(&C_DestroyObject);
    list.fn[24] = reinterpret_cast<ck_void_ptr>(&C_GetAttributeValue);
    list.fn[25] = reinterpret_cast<ck_void_ptr>(&C_SetAttributeValue);
    list.fn[26] = reinterpret_cast<ck_void_ptr>(&C_FindObjectsInit);
    list.fn[27] = reinterpret_cast<ck_void_ptr>(&C_FindObjects);
    list.fn[28] = reinterpret_cast<ck_void_ptr>(&C_FindObjectsFinal);
    list.fn[42] = reinterpret_cast<ck_void_ptr>(&C_SignInit);
    list.fn[43] = reinterpret_cast<ck_void_ptr>(&C_Sign);
    list.fn[62] = reinterpret_cast<ck_void_ptr>(&C_DeriveKey);
    list.fn[68] = reinterpret_cast<ck_void_ptr>(&C_GetInterfaceList);
    list.fn[69] = reinterpret_cast<ck_void_ptr>(&C_GetInterface);
    list.fn[93] = reinterpret_cast<ck_void_ptr>(&C_DecapsulateKey);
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
    g_objects.clear();
    g_sessions.clear();
    g_next_session = 1;
    g_next_object = 1;
    g_pin.clear();
    g_ops = rnp_test_p11_ops{};
    g_ops_ctx = nullptr;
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

} // extern "C"
