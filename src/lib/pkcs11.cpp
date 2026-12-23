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

#include "pkcs11.hpp"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include "enc_material.hpp"
#include "key.hpp"
#include "key_material.hpp"
#include "librepgp/stream-packet.h"
#include "crypto/ec.h"
#include "crypto/ecdh.h"
#include "crypto/mem.h"
#include "logging.h"

namespace rnp {
namespace pkcs11 {
namespace {

/* Minimal PKCS#11 (Cryptoki) type and constant definitions. Only the parts used
 * by the key source are declared; the module is loaded at runtime, so there is
 * no build-time dependency on a PKCS#11 header. */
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

/* PKCS#11 v2.40 CK_FUNCTION_LIST: the version fields are followed by 68
 * function pointers. Only the slots listed in fn_index are dereferenced. */
struct ck_function_list {
    ck_version  version;
    ck_void_ptr fn[68];
};

enum fn_index : size_t {
    FN_INITIALIZE = 0,
    FN_GET_SLOT_LIST = 4,
    FN_GET_TOKEN_INFO = 6,
    FN_OPEN_SESSION = 12,
    FN_CLOSE_SESSION = 13,
    FN_LOGIN = 18,
    FN_DESTROY_OBJECT = 22,
    FN_GET_ATTRIBUTE_VALUE = 24,
    FN_SET_ATTRIBUTE_VALUE = 25,
    FN_FIND_OBJECTS_INIT = 26,
    FN_FIND_OBJECTS = 27,
    FN_FIND_OBJECTS_FINAL = 28,
    FN_DECRYPT_INIT = 33,
    FN_DECRYPT = 34,
    FN_SIGN_INIT = 42,
    FN_SIGN = 43,
    FN_DERIVE_KEY = 62,
};

constexpr ck_rv CKR_OK = 0x00000000UL;
constexpr ck_rv CKR_PIN_INCORRECT = 0x000000A0UL;
constexpr ck_rv CKR_PIN_INVALID = 0x000000A1UL;
constexpr ck_rv CKR_PIN_LEN_RANGE = 0x000000A2UL;
constexpr ck_rv CKR_PIN_EXPIRED = 0x000000A3UL;
constexpr ck_rv CKR_PIN_LOCKED = 0x000000A4UL;
constexpr ck_rv CKR_USER_ALREADY_LOGGED_IN = 0x00000100UL;
constexpr ck_rv CKR_CRYPTOKI_ALREADY_INITIALIZED = 0x00000191UL;

constexpr ck_flags CKF_RW_SESSION = 0x00000002UL;
constexpr ck_flags CKF_SERIAL_SESSION = 0x00000004UL;

constexpr ck_ulong CKO_PUBLIC_KEY = 2UL;
constexpr ck_ulong CKO_PRIVATE_KEY = 3UL;
constexpr ck_ulong CKO_SECRET_KEY = 4UL;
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

constexpr ck_byte  CK_FALSE = 0;
constexpr ck_byte  CK_TRUE = 1;
constexpr ck_ulong CKD_NULL = 0x00000001UL;

constexpr ck_mechanism_type CKM_RSA_PKCS = 0x00000001UL;
constexpr ck_mechanism_type CKM_ECDSA = 0x00001041UL;
constexpr ck_mechanism_type CKM_ECDH1_DERIVE = 0x00001050UL;
constexpr ck_mechanism_type CKM_EDDSA = 0x00001057UL;

constexpr ck_user_type CKU_USER = 1UL;

typedef ck_rv (*ck_get_function_list_fn)(ck_function_list **);
typedef ck_rv (*ck_initialize_fn)(ck_void_ptr);
typedef ck_rv (*ck_get_slot_list_fn)(ck_byte, ck_slot_id *, ck_ulong *);
typedef ck_rv (*ck_get_token_info_fn)(ck_slot_id, ck_token_info *);
typedef ck_rv (*ck_open_session_fn)(
  ck_slot_id, ck_flags, ck_void_ptr, ck_void_ptr /* CK_NOTIFY */, ck_session_handle *);
typedef ck_rv (*ck_close_session_fn)(ck_session_handle);
typedef ck_rv (*ck_login_fn)(ck_session_handle, ck_user_type, ck_byte *, ck_ulong);
typedef ck_rv (*ck_find_objects_init_fn)(ck_session_handle, ck_attribute *, ck_ulong);
typedef ck_rv (*ck_find_objects_fn)(ck_session_handle,
                                    ck_object_handle *,
                                    ck_ulong,
                                    ck_ulong *);
typedef ck_rv (*ck_find_objects_final_fn)(ck_session_handle);
typedef ck_rv (*ck_decrypt_init_fn)(ck_session_handle, ck_mechanism *, ck_object_handle);
typedef ck_rv (*ck_decrypt_fn)(ck_session_handle, ck_byte *, ck_ulong, ck_byte *, ck_ulong *);
typedef ck_rv (*ck_sign_init_fn)(ck_session_handle, ck_mechanism *, ck_object_handle);
typedef ck_rv (*ck_sign_fn)(ck_session_handle, ck_byte *, ck_ulong, ck_byte *, ck_ulong *);
typedef ck_rv (*ck_destroy_object_fn)(ck_session_handle, ck_object_handle);
typedef ck_rv (*ck_set_attribute_value_fn)(ck_session_handle,
                                           ck_object_handle,
                                           ck_attribute *,
                                           ck_ulong);
typedef ck_rv (*ck_get_attribute_value_fn)(ck_session_handle,
                                           ck_object_handle,
                                           ck_attribute *,
                                           ck_ulong);
typedef ck_rv (*ck_derive_key_fn)(ck_session_handle,
                                  ck_mechanism *,
                                  ck_object_handle,
                                  ck_attribute *,
                                  ck_ulong,
                                  ck_object_handle *);

template <typename Fn>
Fn
fn_at(const ck_function_list &list, fn_index index)
{
    return reinterpret_cast<Fn>(list.fn[static_cast<size_t>(index)]);
}

std::string       g_module_path;
void *            g_lib = nullptr;
ck_function_list *g_fl = nullptr;
bool              g_initialized = false;

bool
ensure_loaded()
{
    if (!g_fl) {
        if (g_module_path.empty()) {
            return false;
        }
#if defined(_WIN32)
        HMODULE lib = LoadLibraryA(g_module_path.c_str());
        if (!lib) {
            return false;
        }
        auto getlist =
          reinterpret_cast<ck_get_function_list_fn>(GetProcAddress(lib, "C_GetFunctionList"));
#else
        void *lib = dlopen(g_module_path.c_str(), RTLD_LAZY | RTLD_LOCAL);
        if (!lib) {
            return false;
        }
        auto getlist =
          reinterpret_cast<ck_get_function_list_fn>(dlsym(lib, "C_GetFunctionList"));
#endif
        ck_function_list *fl = nullptr;
        if (!getlist || (getlist(&fl) != CKR_OK) || !fl) {
            return false;
        }
        g_lib = lib;
        g_fl = fl;
    }
    if (!g_initialized) {
        auto init = fn_at<ck_initialize_fn>(*g_fl, FN_INITIALIZE);
        if (!init) {
            return false;
        }
        ck_rv rv = init(nullptr);
        if ((rv != CKR_OK) && (rv != CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
            return false;
        }
        g_initialized = true;
    }
    return true;
}

struct Session {
    ck_session_handle h{};
    bool              open{false};

    Session() = default;
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    ~Session()
    {
        close();
    }

    void
    close()
    {
        if (open && g_fl) {
            auto fn = fn_at<ck_close_session_fn>(*g_fl, FN_CLOSE_SESSION);
            if (fn) {
                fn(h);
            }
        }
        open = false;
        h = 0;
    }
};

ck_object_handle
find_object(ck_session_handle session, ck_ulong cls, const Uri &uri)
{
    auto find_init = fn_at<ck_find_objects_init_fn>(*g_fl, FN_FIND_OBJECTS_INIT);
    auto find = fn_at<ck_find_objects_fn>(*g_fl, FN_FIND_OBJECTS);
    auto find_final = fn_at<ck_find_objects_final_fn>(*g_fl, FN_FIND_OBJECTS_FINAL);
    if (!find_init || !find || !find_final) {
        return 0;
    }
    ck_attribute attrs[3];
    ck_ulong     count = 0;
    ck_ulong     class_value = cls;
    attrs[count].type = CKA_CLASS;
    attrs[count].pValue = &class_value;
    attrs[count].ulValueLen = sizeof(class_value);
    count++;
    if (uri.has_id) {
        attrs[count].type = CKA_ID;
        attrs[count].pValue = const_cast<uint8_t *>(uri.id.data());
        attrs[count].ulValueLen = uri.id.size();
        count++;
    }
    if (uri.has_object) {
        attrs[count].type = CKA_LABEL;
        attrs[count].pValue = const_cast<char *>(uri.object.data());
        attrs[count].ulValueLen = uri.object.size();
        count++;
    }
    if (find_init(session, attrs, count) != CKR_OK) {
        return 0;
    }
    ck_object_handle obj = 0;
    ck_ulong         found = 0;
    ck_rv            rv = find(session, &obj, 1, &found);
    find_final(session);
    return ((rv == CKR_OK) && found) ? obj : 0;
}

bool
get_pin(const rnp::Key &               key,
        pgp_op_t                       op,
        const pgp_password_provider_t &provider,
        std::string &                  pin)
{
    char               buf[MAX_PASSWORD_LENGTH] = {0};
    pgp_password_ctx_t pctx(op, &key);
    if (!pgp_request_password(&provider, &pctx, buf, sizeof(buf))) {
        secure_clear(buf, sizeof(buf));
        return false;
    }
    size_t len = 0;
    while ((len < sizeof(buf)) && buf[len]) {
        len++;
    }
    if (!len) {
        secure_clear(buf, sizeof(buf));
        return false;
    }
    pin.assign(buf, len);
    secure_clear(buf, sizeof(buf));
    return true;
}

bool
pin_error(ck_rv rv)
{
    return (rv == CKR_PIN_INCORRECT) || (rv == CKR_PIN_INVALID) || (rv == CKR_PIN_LEN_RANGE) ||
           (rv == CKR_PIN_EXPIRED) || (rv == CKR_PIN_LOCKED);
}

/* Open a session on the token holding the key object selected by the key's
 * PKCS#11 URI, log in with the PIN from the password provider, and return the
 * session and the private key object handle. */
rnp_result_t
open_key_session(const rnp::Key &               key,
                 pgp_op_t                       op,
                 const pgp_password_provider_t &provider,
                 Session &                      session,
                 ck_object_handle &             priv)
{
    if (!ensure_loaded()) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    Uri uri;
    if (!parse_uri(key.pkcs11_uri(), uri)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto get_slot_list = fn_at<ck_get_slot_list_fn>(*g_fl, FN_GET_SLOT_LIST);
    auto open_session = fn_at<ck_open_session_fn>(*g_fl, FN_OPEN_SESSION);
    auto login = fn_at<ck_login_fn>(*g_fl, FN_LOGIN);
    auto get_token_info = fn_at<ck_get_token_info_fn>(*g_fl, FN_GET_TOKEN_INFO);
    if (!get_slot_list || !open_session || !login) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    ck_ulong count = 0;
    if ((get_slot_list(1, nullptr, &count) != CKR_OK) || !count) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    std::vector<ck_slot_id> slots(count);
    if (get_slot_list(1, slots.data(), &count) != CKR_OK) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    for (ck_ulong i = 0; i < count; i++) {
        if (!uri.token.empty() && get_token_info) {
            ck_token_info ti;
            memset(&ti, 0, sizeof(ti));
            if (get_token_info(slots[i], &ti) != CKR_OK) {
                continue;
            }
            std::string label(ti.label, sizeof(ti.label));
            while (!label.empty() && (label.back() == ' ')) {
                label.pop_back();
            }
            if (label != uri.token) {
                continue;
            }
        }
        ck_session_handle sh = 0;
        if (open_session(
              slots[i], CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &sh) !=
            CKR_OK) {
            continue;
        }
        /* Without a token label the public key object identifies the slot without
         * a PIN; a matched token label is enough to proceed to login. */
        if (uri.token.empty() && !find_object(sh, CKO_PUBLIC_KEY, uri)) {
            auto close = fn_at<ck_close_session_fn>(*g_fl, FN_CLOSE_SESSION);
            if (close) {
                close(sh);
            }
            continue;
        }
        std::string pin;
        if (!get_pin(key, op, provider, pin)) {
            auto close = fn_at<ck_close_session_fn>(*g_fl, FN_CLOSE_SESSION);
            if (close) {
                close(sh);
            }
            return RNP_ERROR_BAD_PASSWORD;
        }
        ck_rv rv = login(sh, CKU_USER, reinterpret_cast<ck_byte *>(&pin[0]), pin.size());
        secure_clear(&pin[0], pin.size());
        if (rv == CKR_USER_ALREADY_LOGGED_IN) {
            rv = CKR_OK;
        }
        if (rv != CKR_OK) {
            auto close = fn_at<ck_close_session_fn>(*g_fl, FN_CLOSE_SESSION);
            if (close) {
                close(sh);
            }
            if (pin_error(rv)) {
                return RNP_ERROR_BAD_PASSWORD;
            }
            RNP_LOG("PKCS#11 login failed: 0x%lx", (unsigned long) rv);
            return RNP_ERROR_BAD_STATE;
        }
        ck_object_handle obj = find_object(sh, CKO_PRIVATE_KEY, uri);
        if (!obj) {
            auto close = fn_at<ck_close_session_fn>(*g_fl, FN_CLOSE_SESSION);
            if (close) {
                close(sh);
            }
            continue;
        }
        session.h = sh;
        session.open = true;
        priv = obj;
        return RNP_SUCCESS;
    }
    return RNP_ERROR_KEY_ON_TOKEN;
}

std::vector<uint8_t>
digest_info_prefix(pgp_hash_alg_t halg)
{
    switch (halg) {
    case PGP_HASH_SHA1:
        return rnp::hex_to_bin("3021300906052b0e03021a05000414");
    case PGP_HASH_RIPEMD:
        return rnp::hex_to_bin("3021300906052b2403020105000414");
    case PGP_HASH_SHA224:
        return rnp::hex_to_bin("302d300d06096086480165030402040500041c");
    case PGP_HASH_SHA256:
        return rnp::hex_to_bin("3031300d060960864801650304020105000420");
    case PGP_HASH_SHA384:
        return rnp::hex_to_bin("3041300d060960864801650304020205000430");
    case PGP_HASH_SHA512:
        return rnp::hex_to_bin("3051300d060960864801650304020305000440");
    default:
        return {};
    }
}

bool
hexval(char c, uint8_t &out)
{
    if ((c >= '0') && (c <= '9')) {
        out = static_cast<uint8_t>(c - '0');
        return true;
    }
    if ((c >= 'a') && (c <= 'f')) {
        out = static_cast<uint8_t>(c - 'a' + 10);
        return true;
    }
    if ((c >= 'A') && (c <= 'F')) {
        out = static_cast<uint8_t>(c - 'A' + 10);
        return true;
    }
    return false;
}

bool
percent_decode(const std::string &in, std::vector<uint8_t> &out)
{
    out.clear();
    for (size_t i = 0; i < in.size(); i++) {
        if (in[i] != '%') {
            out.push_back(static_cast<uint8_t>(in[i]));
            continue;
        }
        uint8_t hi = 0;
        uint8_t lo = 0;
        if ((i + 2 >= in.size()) || !hexval(in[i + 1], hi) || !hexval(in[i + 2], lo)) {
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
        i += 2;
    }
    return true;
}

} // namespace

bool
set_module(const char *module_path)
{
    g_module_path = module_path ? module_path : "";
    if (g_module_path.empty()) {
        return true;
    }
    return ensure_loaded();
}

bool
available()
{
    return ensure_loaded();
}

bool
parse_uri(const std::string &uri, Uri &out)
{
    out = Uri{};
    static const std::string prefix = "pkcs11:";
    if (uri.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    size_t pos = prefix.size();
    while (pos <= uri.size()) {
        size_t end = uri.find_first_of(";?#", pos);
        if (end == std::string::npos) {
            end = uri.size();
        }
        const std::string item = uri.substr(pos, end - pos);
        if (!item.empty()) {
            const size_t eq = item.find('=');
            if (eq == std::string::npos) {
                return false;
            }
            std::string name = item.substr(0, eq);
            for (size_t i = 0; i < name.size(); i++) {
                name[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(name[i])));
            }
            std::vector<uint8_t> value;
            if (!percent_decode(item.substr(eq + 1), value)) {
                return false;
            }
            if (name == "token") {
                out.token.assign(value.begin(), value.end());
            } else if (name == "object") {
                out.object.assign(value.begin(), value.end());
                out.has_object = true;
            } else if (name == "id") {
                out.id = std::move(value);
                out.has_id = true;
            }
        }
        if ((end == uri.size()) || (uri[end] != ';')) {
            break;
        }
        pos = end + 1;
    }
    return out.has_id || out.has_object;
}

rnp_result_t
sign(const rnp::Key &               key,
     pgp_hash_alg_t                 halg,
     const std::vector<uint8_t> &   digest,
     const pgp_password_provider_t &password_provider,
     std::vector<uint8_t> &         raw_sig)
{
    raw_sig.clear();
    Session          session;
    ck_object_handle priv = 0;
    rnp_result_t ret = open_key_session(key, PGP_OP_SIGN, password_provider, session, priv);
    if (ret) {
        return ret;
    }
    auto sign_init = fn_at<ck_sign_init_fn>(*g_fl, FN_SIGN_INIT);
    auto sign_fn = fn_at<ck_sign_fn>(*g_fl, FN_SIGN);
    if (!sign_init || !sign_fn) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    ck_mechanism         mech{};
    std::vector<uint8_t> input;
    const auto           alg = key.alg();
    if ((alg == PGP_PKA_RSA) || (alg == PGP_PKA_RSA_SIGN_ONLY)) {
        input = digest_info_prefix(halg);
        if (input.empty()) {
            RNP_LOG("PKCS#11 signing does not support hash algorithm %d", (int) halg);
            return RNP_ERROR_NOT_SUPPORTED;
        }
        input.insert(input.end(), digest.begin(), digest.end());
        mech.mechanism = CKM_RSA_PKCS;
    } else if (alg == PGP_PKA_ECDSA) {
        input = digest;
        mech.mechanism = CKM_ECDSA;
    } else if ((alg == PGP_PKA_EDDSA)
#if defined(ENABLE_CRYPTO_REFRESH)
               || (alg == PGP_PKA_ED25519) || (alg == PGP_PKA_ED448)
#endif
    ) {
        input = digest;
        mech.mechanism = CKM_EDDSA;
    } else {
        RNP_LOG("PKCS#11 signing is not supported for algorithm %d", (int) alg);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    if (sign_init(session.h, &mech, priv) != CKR_OK) {
        RNP_LOG("PKCS#11 C_SignInit failed");
        return RNP_ERROR_SIGNING_FAILED;
    }
    size_t maxlen = (key.material()->bits() + 7) / 8;
    if (mech.mechanism == CKM_ECDSA) {
        maxlen *= 2;
    } else if (mech.mechanism == CKM_EDDSA) {
#if defined(ENABLE_CRYPTO_REFRESH)
        maxlen = (alg == PGP_PKA_ED448) ? 114 : 64;
#else
        maxlen = 64;
#endif
    }
    if (!maxlen) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    raw_sig.resize(maxlen);
    ck_ulong siglen = raw_sig.size();
    ck_rv    rv = sign_fn(session.h, input.data(), input.size(), raw_sig.data(), &siglen);
    if (rv != CKR_OK) {
        raw_sig.clear();
        RNP_LOG("PKCS#11 C_Sign failed: 0x%lx", (unsigned long) rv);
        return RNP_ERROR_SIGNING_FAILED;
    }
    raw_sig.resize(siglen);
    return RNP_SUCCESS;
}

/* Derive an ECDH shared secret on the token with CKM_ECDH1_DERIVE/CKD_NULL. */
bool
derive_ecdh_secret(ck_session_handle           session,
                   ck_object_handle            priv,
                   const std::vector<uint8_t> &peer_point,
                   size_t                      field_size,
                   rnp::secure_bytes &         secret)
{
    auto derive_key = fn_at<ck_derive_key_fn>(*g_fl, FN_DERIVE_KEY);
    auto get_attr = fn_at<ck_get_attribute_value_fn>(*g_fl, FN_GET_ATTRIBUTE_VALUE);
    auto destroy = fn_at<ck_destroy_object_fn>(*g_fl, FN_DESTROY_OBJECT);
    auto set_attr = fn_at<ck_set_attribute_value_fn>(*g_fl, FN_SET_ATTRIBUTE_VALUE);
    if (!derive_key || !get_attr || !destroy || peer_point.empty() || !field_size) {
        return false;
    }
    /* Keys imported into a token often have CKA_DERIVE cleared; enable it for
     * this object when the token permits changing the attribute. */
    if (set_attr) {
        ck_byte      derive = CK_TRUE;
        ck_attribute da{};
        da.type = CKA_DERIVE;
        da.pValue = &derive;
        da.ulValueLen = sizeof(derive);
        set_attr(session, priv, &da, 1);
    }
    ck_ecdh1_derive_params params{};
    params.kdf = CKD_NULL;
    params.ul_public_data_len = peer_point.size();
    params.p_public_data = const_cast<uint8_t *>(peer_point.data());
    ck_mechanism mech{};
    mech.mechanism = CKM_ECDH1_DERIVE;
    mech.pParameter = &params;
    mech.ulParameterLen = sizeof(params);

    ck_ulong     class_value = CKO_SECRET_KEY;
    ck_ulong     key_type = CKK_GENERIC_SECRET;
    ck_ulong     value_len = field_size;
    ck_byte      sensitive = CK_FALSE;
    ck_byte      extractable = CK_TRUE;
    ck_byte      token = CK_FALSE;
    ck_attribute attrs[6];
    size_t       n = 0;
    attrs[n].type = CKA_CLASS;
    attrs[n].pValue = &class_value;
    attrs[n].ulValueLen = sizeof(class_value);
    n++;
    attrs[n].type = CKA_KEY_TYPE;
    attrs[n].pValue = &key_type;
    attrs[n].ulValueLen = sizeof(key_type);
    n++;
    attrs[n].type = CKA_VALUE_LEN;
    attrs[n].pValue = &value_len;
    attrs[n].ulValueLen = sizeof(value_len);
    n++;
    attrs[n].type = CKA_SENSITIVE;
    attrs[n].pValue = &sensitive;
    attrs[n].ulValueLen = sizeof(sensitive);
    n++;
    attrs[n].type = CKA_EXTRACTABLE;
    attrs[n].pValue = &extractable;
    attrs[n].ulValueLen = sizeof(extractable);
    n++;
    attrs[n].type = CKA_TOKEN;
    attrs[n].pValue = &token;
    attrs[n].ulValueLen = sizeof(token);
    n++;

    ck_object_handle derived = 0;
    if ((derive_key(session, &mech, priv, attrs, n, &derived) != CKR_OK) || !derived) {
        return false;
    }
    ck_attribute va{};
    va.type = CKA_VALUE;
    ck_rv rv = get_attr(session, derived, &va, 1);
    if ((rv != CKR_OK) || !va.ulValueLen) {
        destroy(session, derived);
        return false;
    }
    std::vector<uint8_t> value(va.ulValueLen);
    va.pValue = value.data();
    rv = get_attr(session, derived, &va, 1);
    destroy(session, derived);
    if (rv != CKR_OK) {
        secure_clear(value.data(), value.size());
        return false;
    }
    value.resize(va.ulValueLen);
    secret.assign(value.begin(), value.end());
    secure_clear(value.data(), value.size());
    return true;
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
        Session          session;
        ck_object_handle priv = 0;
        rnp_result_t     ret =
          open_key_session(key, PGP_OP_DECRYPT, password_provider, session, priv);
        if (ret) {
            return ret;
        }
        pgp::ec::Key eckey{};
        eckey.curve = key.curve();
        eckey.kdf_hash_alg = km->kdf_hash_alg();
        eckey.key_wrap_alg = km->key_wrap_alg();
        auto curve = pgp::ec::Curve::get(eckey.curve);
        if (!curve) {
            return RNP_ERROR_NOT_SUPPORTED;
        }
        const size_t field = curve->bytes();
        if (!field) {
            return RNP_ERROR_NOT_SUPPORTED;
        }
        std::vector<uint8_t> point(ecdh_mat->enc.p.data(),
                                   ecdh_mat->enc.p.data() + ecdh_mat->enc.p.size());
        if (eckey.curve == PGP_CURVE_25519) {
            if ((point.size() == 33) && (point[0] == 0x40)) {
                point.erase(point.begin());
            }
            if (point.size() < field) {
                point.insert(point.begin(), field - point.size(), 0x00);
            }
            if (point.size() != field) {
                return RNP_ERROR_DECRYPT_FAILED;
            }
        } else if ((point.size() != field * 2 + 1) || (point[0] != 0x04)) {
            return RNP_ERROR_DECRYPT_FAILED;
        }
        rnp::secure_bytes secret;
        if (!derive_ecdh_secret(session.h, priv, point, field, secret)) {
            RNP_LOG("PKCS#11 ECDH derivation failed");
            return RNP_ERROR_DECRYPT_FAILED;
        }
        if (secret.size() > field) {
            secure_clear(secret.data(), secret.size());
            return RNP_ERROR_DECRYPT_FAILED;
        }
        if (secret.size() < field) {
            secret.insert(secret.begin(), field - secret.size(), 0x00);
        }
        auto dret = pgp::ecdh::decrypt_pkcs5_with_secret(out, ecdh_mat->enc, eckey, secret);
        secure_clear(secret.data(), secret.size());
        return dret;
    }
    if ((sesskey.alg != PGP_PKA_RSA) && (sesskey.alg != PGP_PKA_RSA_ENCRYPT_ONLY)) {
        RNP_LOG("PKCS#11 decryption is not supported for algorithm %d", (int) sesskey.alg);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    auto rsa = dynamic_cast<const pgp::RSAEncMaterial *>(&encmaterial);
    if (!rsa) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    Session          session;
    ck_object_handle priv = 0;
    rnp_result_t ret = open_key_session(key, PGP_OP_DECRYPT, password_provider, session, priv);
    if (ret) {
        return ret;
    }
    auto decrypt_init = fn_at<ck_decrypt_init_fn>(*g_fl, FN_DECRYPT_INIT);
    auto decrypt_fn = fn_at<ck_decrypt_fn>(*g_fl, FN_DECRYPT);
    if (!decrypt_init || !decrypt_fn) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    const size_t modlen = (key.material()->bits() + 7) / 8;
    if (!modlen || (rsa->enc.m.size() > modlen)) {
        return RNP_ERROR_DECRYPT_FAILED;
    }
    std::vector<ck_byte> ciphertext(modlen, 0);
    memcpy(
      ciphertext.data() + modlen - rsa->enc.m.size(), rsa->enc.m.data(), rsa->enc.m.size());
    ck_mechanism mech{};
    mech.mechanism = CKM_RSA_PKCS;
    if (decrypt_init(session.h, &mech, priv) != CKR_OK) {
        RNP_LOG("PKCS#11 C_DecryptInit failed");
        return RNP_ERROR_DECRYPT_FAILED;
    }
    std::vector<uint8_t> plain(modlen);
    ck_ulong             plainlen = plain.size();
    ck_rv                rv =
      decrypt_fn(session.h, ciphertext.data(), ciphertext.size(), plain.data(), &plainlen);
    if (rv != CKR_OK) {
        secure_clear(plain.data(), plain.size());
        RNP_LOG("PKCS#11 C_Decrypt failed: 0x%lx", (unsigned long) rv);
        return RNP_ERROR_DECRYPT_FAILED;
    }
    plain.resize(plainlen);
    out.assign(plain.begin(), plain.end());
    secure_clear(plain.data(), plain.size());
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
    auto                 ret = rnp::pkcs11::sign(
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

} // namespace pkcs11
} // namespace rnp
