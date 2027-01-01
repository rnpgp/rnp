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
#include "pkcs11_abi.h"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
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
#if defined(ENABLE_CRYPTO_REFRESH)
#include "crypto/x25519_x448.h"
#endif
#include "logging.h"
#if defined(ENABLE_PQC)
#include "crypto/kyber_common.h"
#include "crypto/kyber_ecdh_composite.h"
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
#include "crypto/dilithium_common.h"
#include "crypto/dilithium_exdsa_composite.h"
#endif

namespace rnp {
namespace pkcs11 {
namespace {

enum fn_index : size_t {
    FN_INITIALIZE = 0,
    FN_FINALIZE = 1,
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
    FN_DECAPSULATE_KEY = 93,
};

constexpr ck_rv CKR_OK = 0x00000000UL;
constexpr ck_rv CKR_FUNCTION_NOT_SUPPORTED = 0x00000054UL;
constexpr ck_rv CKR_KEY_HANDLE_INVALID = 0x00000060UL;
constexpr ck_rv CKR_KEY_TYPE_INCONSISTENT = 0x00000063UL;
constexpr ck_rv CKR_KEY_FUNCTION_NOT_PERMITTED = 0x00000068UL;
constexpr ck_rv CKR_MECHANISM_INVALID = 0x00000070UL;
constexpr ck_rv CKR_MECHANISM_PARAM_INVALID = 0x00000071UL;
constexpr ck_rv CKR_OBJECT_HANDLE_INVALID = 0x00000082UL;
constexpr ck_rv CKR_PIN_INCORRECT = 0x000000A0UL;
constexpr ck_rv CKR_PIN_INVALID = 0x000000A1UL;
constexpr ck_rv CKR_PIN_LEN_RANGE = 0x000000A2UL;
constexpr ck_rv CKR_PIN_EXPIRED = 0x000000A3UL;
constexpr ck_rv CKR_PIN_LOCKED = 0x000000A4UL;
constexpr ck_rv CKR_USER_ALREADY_LOGGED_IN = 0x00000100UL;
constexpr ck_rv CKR_USER_NOT_LOGGED_IN = 0x00000101UL;
constexpr ck_rv CKR_CRYPTOKI_ALREADY_INITIALIZED = 0x00000191UL;

constexpr ck_flags CKF_RW_SESSION = 0x00000002UL;
constexpr ck_flags CKF_SERIAL_SESSION = 0x00000004UL;

constexpr ck_ulong CKO_PUBLIC_KEY = 2UL;
constexpr ck_ulong CKO_PRIVATE_KEY = 3UL;
constexpr ck_ulong CKO_SECRET_KEY = 4UL;
constexpr ck_ulong CKK_GENERIC_SECRET = 0x00000010UL;
#if defined(ENABLE_PQC)
constexpr ck_ulong CKK_ML_KEM = 0x00000049UL;
constexpr ck_ulong CKP_ML_KEM_768 = 0x00000002UL;
constexpr ck_ulong CKP_ML_KEM_1024 = 0x00000003UL;
constexpr size_t   ML_KEM_SHARED_SECRET_SIZE = 32;
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
constexpr ck_ulong CKK_ML_DSA = 0x0000004AUL;
constexpr ck_ulong CKP_ML_DSA_65 = 0x00000002UL;
constexpr ck_ulong CKP_ML_DSA_87 = 0x00000003UL;
#endif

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
#if defined(ENABLE_PQC)
constexpr ck_attribute_type CKA_PARAMETER_SET = 0x0000061DUL;
#endif

constexpr ck_byte  CK_FALSE = 0;
constexpr ck_byte  CK_TRUE = 1;
constexpr ck_ulong CKD_NULL = 0x00000001UL;

constexpr ck_mechanism_type CKM_RSA_PKCS = 0x00000001UL;
#if defined(ENABLE_PQC)
constexpr ck_mechanism_type CKM_ML_KEM = 0x00000017UL;
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
constexpr ck_mechanism_type CKM_ML_DSA = 0x0000001DUL;
#endif
constexpr ck_mechanism_type CKM_ECDSA = 0x00001041UL;
constexpr ck_mechanism_type CKM_ECDH1_DERIVE = 0x00001050UL;
constexpr ck_mechanism_type CKM_EDDSA = 0x00001057UL;

constexpr ck_user_type CKU_USER = 1UL;

typedef ck_rv (*ck_get_function_list_fn)(ck_function_list **);
typedef ck_rv (*ck_get_interface_fn)(const char *, ck_version *, ck_interface **, ck_flags);
typedef ck_rv (*ck_initialize_fn)(ck_void_ptr);
typedef ck_rv (*ck_finalize_fn)(ck_void_ptr);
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
typedef ck_rv (*ck_decapsulate_key_fn)(ck_session_handle,
                                       ck_mechanism *,
                                       ck_object_handle,
                                       ck_attribute *,
                                       ck_ulong,
                                       ck_byte *,
                                       ck_ulong,
                                       ck_object_handle *);

std::string       g_module_path;
void *            g_lib = nullptr;
ck_function_list *g_fl = nullptr;
bool              g_initialized = false;
ck_version        g_fl_version{};
size_t            g_fn_count = 0;
std::mutex        g_module_mutex;
size_t            g_active_uses = 0;

template <typename Fn>
Fn
fn_at(const ck_function_list &list, fn_index index)
{
    if (static_cast<size_t>(index) >= g_fn_count) {
        return nullptr;
    }
    return reinterpret_cast<Fn>(list.fn[static_cast<size_t>(index)]);
}

size_t
function_list_size(ck_version version)
{
    if ((version.major > 3) || ((version.major == 3) && (version.minor >= 2))) {
        return 104;
    }
    if (version.major == 3) {
        return 92;
    }
    return 68;
}

void
unload_module_locked()
{
    if (g_fl && g_initialized) {
        auto finalize = fn_at<ck_finalize_fn>(*g_fl, FN_FINALIZE);
        if (finalize) {
            finalize(nullptr);
        }
    }
    g_initialized = false;
    g_fl = nullptr;
    g_fl_version = {};
    g_fn_count = 0;
    if (g_lib) {
#if defined(_WIN32)
        FreeLibrary(static_cast<HMODULE>(g_lib));
#else
        dlclose(g_lib);
#endif
        g_lib = nullptr;
    }
}

bool
ensure_loaded_locked()
{
    if (!g_fl) {
        if (g_module_path.empty()) {
            return false;
        }
#if defined(_WIN32)
        HMODULE handle = LoadLibraryA(g_module_path.c_str());
        if (!handle) {
            return false;
        }
        void *lib = static_cast<void *>(handle);
        void *getif = reinterpret_cast<void *>(GetProcAddress(handle, "C_GetInterface"));
        void *getlist = reinterpret_cast<void *>(GetProcAddress(handle, "C_GetFunctionList"));
#else
        /* g_module_path is operator configuration set through
         * rnp_ffi_set_pkcs11_module(); loading the configured module is the
         * purpose of the API, not untrusted input. */
        // codeql[cpp/uncontrolled-process-operation]
        void *lib = dlopen(g_module_path.c_str(), RTLD_LAZY | RTLD_LOCAL);
        if (!lib) {
            return false;
        }
        void *getif = dlsym(lib, "C_GetInterface");
        void *getlist = dlsym(lib, "C_GetFunctionList");
#endif
        ck_function_list *fl = nullptr;
        if (getif) {
            auto          get_interface = reinterpret_cast<ck_get_interface_fn>(getif);
            ck_interface *iface = nullptr;
            ck_version    version{3, 2};
            ck_rv         rv = get_interface("PKCS 11", &version, &iface, 0);
            if ((rv != CKR_OK) || !iface || !iface->p_function_list) {
                iface = nullptr;
                rv = get_interface("PKCS 11", nullptr, &iface, 0);
            }
            if ((rv == CKR_OK) && iface && iface->p_function_list) {
                fl = static_cast<ck_function_list *>(iface->p_function_list);
            }
        }
        if (!fl) {
            auto get_function_list = reinterpret_cast<ck_get_function_list_fn>(getlist);
            if (!get_function_list || (get_function_list(&fl) != CKR_OK)) {
                fl = nullptr;
            }
        }
        if (!fl) {
#if defined(_WIN32)
            FreeLibrary(handle);
#else
            dlclose(lib);
#endif
            return false;
        }
        g_lib = lib;
        g_fl = fl;
        g_fl_version = fl->version;
        g_fn_count = function_list_size(g_fl_version);
    }
    if (!g_initialized) {
        auto init = fn_at<ck_initialize_fn>(*g_fl, FN_INITIALIZE);
        if (!init) {
            unload_module_locked();
            return false;
        }
        ck_rv rv = init(nullptr);
        if ((rv != CKR_OK) && (rv != CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
            unload_module_locked();
            return false;
        }
        g_initialized = true;
    }
    return true;
}

/* Hold a module reference for the whole operation so that the module cannot
 * be unloaded (C_Finalize + dlclose) while a call or session is in flight. */
struct ModuleUse {
    bool active{false};

    ModuleUse()
    {
        std::lock_guard<std::mutex> lock(g_module_mutex);
        if (ensure_loaded_locked()) {
            ++g_active_uses;
            active = true;
        }
    }

    ~ModuleUse()
    {
        if (!active) {
            return;
        }
        std::lock_guard<std::mutex> lock(g_module_mutex);
        --g_active_uses;
    }

    ModuleUse(const ModuleUse &) = delete;
    ModuleUse &operator=(const ModuleUse &) = delete;

    explicit operator bool() const noexcept
    {
        return active;
    }
};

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

/* Map PKCS#11 return values to rnp errors: PIN and user-login failures become
 * RNP_ERROR_BAD_PASSWORD, unsupported mechanisms RNP_ERROR_NOT_SUPPORTED and
 * missing/mismatched key objects RNP_ERROR_NO_SUITABLE_KEY. */
rnp_result_t
result_for_rv(ck_rv rv, rnp_result_t fallback)
{
    if (pin_error(rv) || (rv == CKR_USER_NOT_LOGGED_IN)) {
        return RNP_ERROR_BAD_PASSWORD;
    }
    switch (rv) {
    case CKR_MECHANISM_INVALID:
    case CKR_MECHANISM_PARAM_INVALID:
    case CKR_FUNCTION_NOT_SUPPORTED:
    case CKR_KEY_FUNCTION_NOT_PERMITTED:
        return RNP_ERROR_NOT_SUPPORTED;
    case CKR_KEY_HANDLE_INVALID:
    case CKR_OBJECT_HANDLE_INVALID:
    case CKR_KEY_TYPE_INCONSISTENT:
        return RNP_ERROR_NO_SUITABLE_KEY;
    default:
        return fallback;
    }
}

/* The PIN is requested once per operation and reused for the sessions opened
 * for the components of a composite key. */
struct PinCache {
    std::string value;
    bool        loaded{false};

    ~PinCache()
    {
        clear();
    }

    void
    clear()
    {
        if (!value.empty()) {
            secure_clear(&value[0], value.size());
        }
        value.clear();
        loaded = false;
    }

    bool
    get(const rnp::Key &key, pgp_op_t op, const pgp_password_provider_t &provider)
    {
        if (!loaded) {
            if (!get_pin(key, op, provider, value)) {
                return false;
            }
            loaded = true;
        }
        return true;
    }
};

/* Open a session on the token holding the key object selected by one PKCS#11
 * URI, log in with the PIN from the password provider, and return the session
 * and the private key object handle. */
rnp_result_t
open_uri_session(const rnp::Key &               key,
                 const Uri &                    uri,
                 pgp_op_t                       op,
                 const pgp_password_provider_t &provider,
                 PinCache &                     pin,
                 Session &                      session,
                 ck_object_handle &             priv)
{
    /* Callers hold a ModuleUse reference, so the function list cannot be
     * unloaded while this session is open. */
    if (!g_fl) {
        return RNP_ERROR_NOT_SUPPORTED;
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
        if (!pin.get(key, op, provider)) {
            auto close = fn_at<ck_close_session_fn>(*g_fl, FN_CLOSE_SESSION);
            if (close) {
                close(sh);
            }
            return RNP_ERROR_BAD_PASSWORD;
        }
        ck_rv rv =
          login(sh, CKU_USER, reinterpret_cast<ck_byte *>(&pin.value[0]), pin.value.size());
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

rnp_result_t
open_key_session(const rnp::Key &               key,
                 pgp_op_t                       op,
                 const pgp_password_provider_t &provider,
                 Session &                      session,
                 ck_object_handle &             priv)
{
    Uri uri;
    if (!parse_uri(key.pkcs11_uri(), uri)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    PinCache pin;
    return open_uri_session(key, uri, op, provider, pin, session, priv);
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
    std::string                 path = module_path ? module_path : "";
    std::lock_guard<std::mutex> lock(g_module_mutex);
    if (path == g_module_path) {
        return path.empty() ? true : ensure_loaded_locked();
    }
    if (g_active_uses) {
        RNP_LOG("PKCS#11 module is in use; cannot reconfigure");
        return false;
    }
    unload_module_locked();
    g_module_path = path;
    if (g_module_path.empty()) {
        return true;
    }
    return ensure_loaded_locked();
}

bool
available()
{
    std::lock_guard<std::mutex> lock(g_module_mutex);
    return ensure_loaded_locked();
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

bool
is_composite_alg(pgp_pubkey_alg_t alg)
{
#if defined(ENABLE_PQC)
    switch (alg) {
    case PGP_PKA_KYBER768_X25519:
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_KYBER1024_X448:
    case PGP_PKA_KYBER768_P384:
    case PGP_PKA_KYBER1024_P521:
    case PGP_PKA_KYBER768_BP384:
    case PGP_PKA_KYBER1024_BP512:
#endif
        return true;
    default:
        break;
    }
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    switch (alg) {
    case PGP_PKA_DILITHIUM3_ED25519:
    case PGP_PKA_DILITHIUM5_ED448:
    case PGP_PKA_DILITHIUM3_P384:
    case PGP_PKA_DILITHIUM5_P521:
    case PGP_PKA_DILITHIUM3_BP384:
    case PGP_PKA_DILITHIUM5_BP512:
        return true;
    default:
        break;
    }
#endif
    return false;
}

bool
parse_binding(const std::string &uri, pgp_pubkey_alg_t alg, Binding &out)
{
    out = Binding{};
    if (!is_composite_alg(alg)) {
        if (std::any_of(uri.begin(), uri.end(), [](char c) {
                return std::isspace(static_cast<unsigned char>(c)) != 0;
            })) {
            return false;
        }
        if (!parse_uri(uri, out.classical)) {
            return false;
        }
        out.classical_uri = uri;
        return true;
    }
    out.composite = true;
    std::vector<std::string> parts;
    size_t                   pos = 0;
    while (pos < uri.size()) {
        while ((pos < uri.size()) && std::isspace(static_cast<unsigned char>(uri[pos]))) {
            pos++;
        }
        if (pos >= uri.size()) {
            break;
        }
        size_t end = pos;
        while ((end < uri.size()) && !std::isspace(static_cast<unsigned char>(uri[end]))) {
            end++;
        }
        parts.push_back(uri.substr(pos, end - pos));
        pos = end;
    }
    if (parts.size() != 2) {
        return false;
    }
    auto parse_component =
      [](const std::string &part, bool &software, Uri &parsed, std::string &raw) {
          if (part == "software") {
              software = true;
              raw.clear();
              return true;
          }
          if (!parse_uri(part, parsed)) {
              return false;
          }
          software = false;
          raw = part;
          return true;
      };
    if (!parse_component(parts[0], out.classical_software, out.classical, out.classical_uri) ||
        !parse_component(parts[1], out.pq_software, out.pq, out.pq_uri)) {
        return false;
    }
    /* at least one half must be backed by a token object */
    return !(out.classical_software && out.pq_software);
}

namespace {

#if defined(ENABLE_PQC)
bool
get_attribute_bytes(ck_session_handle     session,
                    ck_object_handle      obj,
                    ck_attribute_type     type,
                    std::vector<uint8_t> &value)
{
    auto get_attr = fn_at<ck_get_attribute_value_fn>(*g_fl, FN_GET_ATTRIBUTE_VALUE);
    if (!get_attr) {
        return false;
    }
    ck_attribute attr{};
    attr.type = type;
    if (get_attr(session, obj, &attr, 1) != CKR_OK) {
        return false;
    }
    value.resize(attr.ulValueLen);
    if (!attr.ulValueLen) {
        return true;
    }
    attr.pValue = value.data();
    if (get_attr(session, obj, &attr, 1) != CKR_OK) {
        value.clear();
        return false;
    }
    value.resize(attr.ulValueLen);
    return true;
}

bool
get_attribute_ulong(ck_session_handle session,
                    ck_object_handle  obj,
                    ck_attribute_type type,
                    ck_ulong &        value)
{
    auto get_attr = fn_at<ck_get_attribute_value_fn>(*g_fl, FN_GET_ATTRIBUTE_VALUE);
    if (!get_attr) {
        return false;
    }
    ck_attribute attr{};
    attr.type = type;
    attr.pValue = &value;
    attr.ulValueLen = sizeof(value);
    return (get_attr(session, obj, &attr, 1) == CKR_OK) && (attr.ulValueLen == sizeof(value));
}

/* Verify that the token object is an ML-DSA or ML-KEM key of the expected
 * parameter set. */
rnp_result_t
check_key_object(ck_session_handle session,
                 ck_object_handle  obj,
                 ck_ulong          expected_type,
                 ck_ulong          expected_param_set)
{
    ck_ulong key_type = 0;
    if (!get_attribute_ulong(session, obj, CKA_KEY_TYPE, key_type)) {
        RNP_LOG("PKCS#11 token object does not expose a usable CKA_KEY_TYPE");
        return RNP_ERROR_NOT_SUPPORTED;
    }
    if (key_type != expected_type) {
        RNP_LOG("PKCS#11 token object key type %lu does not match expected %lu",
                (unsigned long) key_type,
                (unsigned long) expected_type);
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    ck_ulong param_set = 0;
    if (!get_attribute_ulong(session, obj, CKA_PARAMETER_SET, param_set)) {
        RNP_LOG("PKCS#11 token object does not expose a usable CKA_PARAMETER_SET");
        return RNP_ERROR_NOT_SUPPORTED;
    }
    if (param_set != expected_param_set) {
        RNP_LOG("PKCS#11 token object parameter set %lu does not match expected %lu",
                (unsigned long) param_set,
                (unsigned long) expected_param_set);
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    return RNP_SUCCESS;
}
#endif

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
rnp_result_t
sign_classical_on_token(ck_session_handle           session,
                        ck_object_handle            priv,
                        pgp_curve_t                 curve,
                        const std::vector<uint8_t> &digest,
                        std::vector<uint8_t> &      sig)
{
    auto sign_init = fn_at<ck_sign_init_fn>(*g_fl, FN_SIGN_INIT);
    auto sign_fn = fn_at<ck_sign_fn>(*g_fl, FN_SIGN);
    if (!sign_init || !sign_fn) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    ck_mechanism mech{};
#if defined(ENABLE_CRYPTO_REFRESH)
    ck_eddsa_params eddsa_params{};
#endif
    if ((curve == PGP_CURVE_ED25519)
#if defined(ENABLE_CRYPTO_REFRESH)
        || (curve == PGP_CURVE_ED448)
#endif
    ) {
        mech.mechanism = CKM_EDDSA;
#if defined(ENABLE_CRYPTO_REFRESH)
        if (curve == PGP_CURVE_ED448) {
            /* RFC 8032 Ed448 takes the mechanism parameters with phFlag false
             * (pure Ed448). */
            eddsa_params.ph_flag = CK_FALSE;
            mech.pParameter = &eddsa_params;
            mech.ulParameterLen = sizeof(eddsa_params);
        }
#endif
    } else {
        mech.mechanism = CKM_ECDSA;
    }
    const size_t expected =
      pgp_dilithium_exdsa_composite_key_t::exdsa_curve_signature_size(curve);
    if (!expected) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    ck_rv rv = sign_init(session, &mech, priv);
    if (rv != CKR_OK) {
        RNP_LOG("PKCS#11 C_SignInit failed for the classical composite half: 0x%lx",
                (unsigned long) rv);
        return result_for_rv(rv, RNP_ERROR_SIGNING_FAILED);
    }
    sig.resize(expected);
    ck_ulong siglen = sig.size();
    rv = sign_fn(
      session, const_cast<uint8_t *>(digest.data()), digest.size(), sig.data(), &siglen);
    if (rv != CKR_OK) {
        sig.clear();
        RNP_LOG("PKCS#11 C_Sign failed for the classical composite half: 0x%lx",
                (unsigned long) rv);
        return result_for_rv(rv, RNP_ERROR_SIGNING_FAILED);
    }
    if (siglen != expected) {
        RNP_LOG("PKCS#11 classical composite signature has unexpected size %lu (expected %zu)",
                (unsigned long) siglen,
                expected);
        sig.clear();
        return RNP_ERROR_SIGNING_FAILED;
    }
    sig.resize(siglen);
    return RNP_SUCCESS;
}

rnp_result_t
sign_ml_dsa_on_token(ck_session_handle           session,
                     ck_object_handle            priv,
                     dilithium_parameter_e       param,
                     const std::vector<uint8_t> &digest,
                     std::vector<uint8_t> &      sig)
{
    auto sign_init = fn_at<ck_sign_init_fn>(*g_fl, FN_SIGN_INIT);
    auto sign_fn = fn_at<ck_sign_fn>(*g_fl, FN_SIGN);
    if (!sign_init || !sign_fn) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    ck_ulong expected_param = (param == dilithium_L3) ? CKP_ML_DSA_65 : CKP_ML_DSA_87;
    auto     ret = check_key_object(session, priv, CKK_ML_DSA, expected_param);
    if (ret) {
        return ret;
    }
    ck_mechanism mech{};
    mech.mechanism = CKM_ML_DSA;
    ck_rv rv = sign_init(session, &mech, priv);
    if (rv != CKR_OK) {
        RNP_LOG("PKCS#11 C_SignInit failed for CKM_ML_DSA: 0x%lx", (unsigned long) rv);
        return result_for_rv(rv, RNP_ERROR_SIGNING_FAILED);
    }
    const size_t expected = dilithium_signature_size(param);
    sig.resize(expected);
    ck_ulong siglen = sig.size();
    rv = sign_fn(
      session, const_cast<uint8_t *>(digest.data()), digest.size(), sig.data(), &siglen);
    if (rv != CKR_OK) {
        sig.clear();
        RNP_LOG("PKCS#11 C_Sign failed for CKM_ML_DSA: 0x%lx", (unsigned long) rv);
        return result_for_rv(rv, RNP_ERROR_SIGNING_FAILED);
    }
    if (siglen != expected) {
        RNP_LOG("PKCS#11 ML-DSA signature has unexpected size %lu (expected %zu)",
                (unsigned long) siglen,
                expected);
        sig.clear();
        return RNP_ERROR_SIGNING_FAILED;
    }
    sig.resize(siglen);
    return RNP_SUCCESS;
}

rnp_result_t
sign_composite(const rnp::Key &               key,
               pgp_hash_alg_t                 halg,
               const std::vector<uint8_t> &   digest,
               const pgp_password_provider_t &password_provider,
               std::vector<uint8_t> &         raw_sig)
{
    Binding binding;
    if (!parse_binding(key.pkcs11_uri(), key.alg(), binding) || !binding.composite) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *mat = dynamic_cast<const pgp::DilithiumEccKeyMaterial *>(key.material());
    if (!mat) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const pgp_curve_t curve =
      pgp_dilithium_exdsa_composite_key_t::pk_alg_to_curve_id(key.alg());
    const dilithium_parameter_e dparam =
      pgp_dilithium_exdsa_composite_key_t::pk_alg_to_dilithium_id(key.alg());
    const size_t classical_size =
      pgp_dilithium_exdsa_composite_key_t::exdsa_curve_signature_size(curve);
    const size_t ml_dsa_size = dilithium_signature_size(dparam);

    std::vector<uint8_t> classical_sig;
    std::vector<uint8_t> ml_dsa_sig;
    PinCache             pin;

    if (!binding.classical_software) {
        Session          session;
        ck_object_handle priv = 0;
        auto             ret = open_uri_session(
          key, binding.classical, PGP_OP_SIGN, password_provider, pin, session, priv);
        if (ret) {
            return ret;
        }
        ret = sign_classical_on_token(session.h, priv, curve, digest, classical_sig);
        if (ret) {
            return ret;
        }
    } else {
        if (!mat->priv().is_initialized()) {
            RNP_LOG("Composite signing key has no local classical secret material");
            return RNP_ERROR_NO_SUITABLE_KEY;
        }
        rnp::RNG rng;
        auto     ret =
          mat->priv().sign_exdsa(&rng, classical_sig, halg, digest.data(), digest.size());
        if (ret) {
            return ret;
        }
    }
    if (classical_sig.size() != classical_size) {
        RNP_LOG("Composite classical signature size mismatch");
        return RNP_ERROR_SIGNING_FAILED;
    }

    if (!binding.pq_software) {
        Session          session;
        ck_object_handle priv = 0;
        auto             ret = open_uri_session(
          key, binding.pq, PGP_OP_SIGN, password_provider, pin, session, priv);
        if (ret) {
            return ret;
        }
        ret = sign_ml_dsa_on_token(session.h, priv, dparam, digest, ml_dsa_sig);
        if (ret) {
            return ret;
        }
    } else {
        if (!mat->priv().is_initialized()) {
            RNP_LOG("Composite signing key has no local ML-DSA secret material");
            return RNP_ERROR_NO_SUITABLE_KEY;
        }
        rnp::RNG rng;
        auto     ret = mat->priv().sign_ml_dsa(&rng, ml_dsa_sig, digest.data(), digest.size());
        if (ret) {
            return ret;
        }
    }
    if (ml_dsa_sig.size() != ml_dsa_size) {
        RNP_LOG("Composite ML-DSA signature size mismatch");
        return RNP_ERROR_SIGNING_FAILED;
    }
    raw_sig.clear();
    raw_sig.reserve(classical_sig.size() + ml_dsa_sig.size());
    raw_sig.insert(raw_sig.end(), classical_sig.begin(), classical_sig.end());
    raw_sig.insert(raw_sig.end(), ml_dsa_sig.begin(), ml_dsa_sig.end());
    if (raw_sig.size() !=
        pgp_dilithium_exdsa_signature_t::composite_signature_size(key.alg())) {
        raw_sig.clear();
        return RNP_ERROR_SIGNING_FAILED;
    }
    return RNP_SUCCESS;
}
#endif

} // namespace

rnp_result_t
sign(const rnp::Key &               key,
     pgp_hash_alg_t                 halg,
     const std::vector<uint8_t> &   digest,
     const pgp_password_provider_t &password_provider,
     std::vector<uint8_t> &         raw_sig)
{
    raw_sig.clear();
    ModuleUse module;
    if (!module) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    switch (key.alg()) {
    case PGP_PKA_DILITHIUM3_ED25519:
    case PGP_PKA_DILITHIUM5_ED448:
    case PGP_PKA_DILITHIUM3_P384:
    case PGP_PKA_DILITHIUM5_P521:
    case PGP_PKA_DILITHIUM3_BP384:
    case PGP_PKA_DILITHIUM5_BP512: {
        auto ret = sign_composite(key, halg, digest, password_provider, raw_sig);
        if (ret) {
            raw_sig.clear();
        }
        return ret;
    }
    default:
        break;
    }
#endif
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
    ck_mechanism mech{};
#if defined(ENABLE_CRYPTO_REFRESH)
    ck_eddsa_params eddsa_params{};
#endif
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
#if defined(ENABLE_CRYPTO_REFRESH)
        if (alg == PGP_PKA_ED448) {
            /* RFC 8032 Ed448 takes the mechanism parameters with phFlag false
             * (pure Ed448). Ed25519 selects pure Ed25519 by passing no
             * parameter at all. */
            eddsa_params.ph_flag = CK_FALSE;
            mech.pParameter = &eddsa_params;
            mech.ulParameterLen = sizeof(eddsa_params);
        }
#endif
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

/* Normalise a Montgomery-curve public value to the RFC 7748 little-endian octet
 * string expected by CKM_ECDH1_DERIVE. The legacy OpenPGP ECDH Curve25519
 * encoding prefixes the 32-byte value with 0x40; accept both forms. */
bool
montgomery_public_value(const std::vector<uint8_t> &in,
                        size_t                      field,
                        std::vector<uint8_t> &      out)
{
    out = in;
    if ((out.size() == field + 1) && (out[0] == 0x40)) {
        out.erase(out.begin());
    }
    if (out.empty() || (out.size() > field)) {
        return false;
    }
    if (out.size() < field) {
        /* The value is little-endian, so a short encoding is padded with
         * zero octets at the high-order end. */
        out.resize(field, 0);
    }
    return true;
}

/* Montgomery shared secrets are little-endian and must stay full length. */
bool
is_montgomery_curve(pgp_curve_t curve)
{
    return (curve == PGP_CURVE_25519)
#if defined(ENABLE_CRYPTO_REFRESH)
           || (curve == PGP_CURVE_448)
#endif
      ;
}

bool
is_all_zero(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (data[i]) {
            return false;
        }
    }
    return len > 0;
}

#if defined(ENABLE_PQC)
namespace {

void
wipe_vector(std::vector<uint8_t> &vec)
{
    if (!vec.empty()) {
        secure_clear(vec.data(), vec.size());
        vec.clear();
    }
}

bool
prepare_ecdh_point(pgp_curve_t                 curve,
                   const std::vector<uint8_t> &ciphertext,
                   std::vector<uint8_t> &      point,
                   size_t &                    field)
{
    auto curve_desc = pgp::ec::Curve::get(curve);
    if (!curve_desc || !curve_desc->bytes()) {
        return false;
    }
    field = curve_desc->bytes();
    if (is_montgomery_curve(curve)) {
        return montgomery_public_value(ciphertext, field, point);
    }
    point = ciphertext;
    return (point.size() == field * 2 + 1) && (point[0] == 0x04);
}

rnp_result_t
decapsulate_ml_kem_on_token(ck_session_handle           session,
                            ck_object_handle            priv,
                            kyber_parameter_e           param,
                            const std::vector<uint8_t> &ciphertext,
                            std::vector<uint8_t> &      keyshare)
{
    auto decapsulate = fn_at<ck_decapsulate_key_fn>(*g_fl, FN_DECAPSULATE_KEY);
    if (!decapsulate) {
        RNP_LOG("PKCS#11 module does not provide C_DecapsulateKey");
        return RNP_ERROR_NOT_SUPPORTED;
    }
    ck_ulong expected_param = (param == kyber_768) ? CKP_ML_KEM_768 : CKP_ML_KEM_1024;
    auto     ret = check_key_object(session, priv, CKK_ML_KEM, expected_param);
    if (ret) {
        return ret;
    }
    ck_mechanism mech{};
    mech.mechanism = CKM_ML_KEM;

    ck_ulong     class_value = CKO_SECRET_KEY;
    ck_ulong     key_type = CKK_GENERIC_SECRET;
    ck_ulong     value_len = ML_KEM_SHARED_SECRET_SIZE;
    ck_byte      sensitive = CK_FALSE;
    ck_byte      extractable = CK_TRUE;
    ck_byte      token_flag = CK_FALSE;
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
    attrs[n].pValue = &token_flag;
    attrs[n].ulValueLen = sizeof(token_flag);
    n++;

    ck_object_handle derived = 0;
    ck_rv            rv = decapsulate(session,
                           &mech,
                           priv,
                           attrs,
                           n,
                           const_cast<ck_byte *>(ciphertext.data()),
                           ciphertext.size(),
                           &derived);
    if ((rv != CKR_OK) || !derived) {
        RNP_LOG("PKCS#11 C_DecapsulateKey failed: 0x%lx", (unsigned long) rv);
        return result_for_rv(rv, RNP_ERROR_DECRYPT_FAILED);
    }
    std::vector<uint8_t> value;
    bool                 ok = get_attribute_bytes(session, derived, CKA_VALUE, value);
    auto                 destroy = fn_at<ck_destroy_object_fn>(*g_fl, FN_DESTROY_OBJECT);
    if (destroy) {
        destroy(session, derived);
    }
    if (!ok || (value.size() != ML_KEM_SHARED_SECRET_SIZE)) {
        wipe_vector(value);
        RNP_LOG("PKCS#11 C_DecapsulateKey did not expose the ML-KEM shared secret");
        return RNP_ERROR_DECRYPT_FAILED;
    }
    keyshare.assign(value.begin(), value.end());
    wipe_vector(value);
    return RNP_SUCCESS;
}

rnp_result_t
decrypt_composite(const rnp::Key &               key,
                  const pgp_pk_sesskey_t &       sesskey,
                  const pgp::EncMaterial &       encmaterial,
                  const pgp_password_provider_t &password_provider,
                  rnp::secure_bytes &            out)
{
    auto *mat = dynamic_cast<const pgp::MlkemEcdhEncMaterial *>(&encmaterial);
    auto *km = dynamic_cast<const pgp::MlkemEcdhKeyMaterial *>(key.material());
    if (!mat || !km) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const pgp_pubkey_alg_t alg = sesskey.alg;
    if (key.alg() != alg) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    Binding binding;
    if (!parse_binding(key.pkcs11_uri(), alg, binding) || !binding.composite) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const pgp_curve_t       curve = pgp_kyber_ecdh_composite_key_t::pk_alg_to_curve_id(alg);
    const kyber_parameter_e kparam = pgp_kyber_ecdh_composite_key_t::pk_alg_to_kyber_id(alg);
    const size_t ecc_ct_len = pgp_kyber_ecdh_composite_key_t::ecdh_curve_ephemeral_size(curve);
    const size_t mlkem_ct_len = kyber_ciphertext_size(kparam);
    if (mat->enc.composite_ciphertext.size() != ecc_ct_len + mlkem_ct_len) {
        RNP_LOG("invalid ML-KEM composite ciphertext length");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const std::vector<uint8_t> ecdh_ct(mat->enc.composite_ciphertext.begin(),
                                       mat->enc.composite_ciphertext.begin() + ecc_ct_len);
    const std::vector<uint8_t> mlkem_ct(mat->enc.composite_ciphertext.begin() + ecc_ct_len,
                                        mat->enc.composite_ciphertext.end());

    PinCache             pin;
    std::vector<uint8_t> ecc_keyshare;
    std::vector<uint8_t> mlkem_keyshare;

    if (!binding.classical_software) {
        Session          session;
        ck_object_handle priv = 0;
        auto             ret = open_uri_session(
          key, binding.classical, PGP_OP_DECRYPT, password_provider, pin, session, priv);
        if (ret) {
            return ret;
        }
        std::vector<uint8_t> point;
        size_t               field = 0;
        if (!prepare_ecdh_point(curve, ecdh_ct, point, field)) {
            RNP_LOG("invalid ECDH ciphertext in composite PKESK");
            return RNP_ERROR_DECRYPT_FAILED;
        }
        rnp::secure_bytes secret;
        if (!derive_ecdh_secret(session.h, priv, point, field, secret)) {
            RNP_LOG("PKCS#11 ECDH derivation failed for composite key");
            return RNP_ERROR_DECRYPT_FAILED;
        }
        const bool montgomery = is_montgomery_curve(curve);
        if (secret.size() > field) {
            secure_clear(secret.data(), secret.size());
            return RNP_ERROR_DECRYPT_FAILED;
        }
        if (secret.size() < field) {
            if (montgomery) {
                secret.resize(field, 0);
            } else {
                secret.insert(secret.begin(), field - secret.size(), 0x00);
            }
        }
        if (montgomery && is_all_zero(secret.data(), secret.size())) {
            secure_clear(secret.data(), secret.size());
            RNP_LOG("PKCS#11 ECDH derivation returned an all-zero shared secret");
            return RNP_ERROR_DECRYPT_FAILED;
        }
        ecc_keyshare.assign(secret.begin(), secret.end());
        secure_clear(secret.data(), secret.size());
    } else {
        if (!km->priv().is_initialized()) {
            RNP_LOG("Composite decryption key has no local ECDH secret material");
            return RNP_ERROR_NO_SUITABLE_KEY;
        }
        rnp::RNG rng;
        auto     ret = km->priv().decapsulate_ecdh(&rng, ecdh_ct, ecc_keyshare);
        if (ret) {
            return ret;
        }
        if (is_montgomery_curve(curve) &&
            is_all_zero(ecc_keyshare.data(), ecc_keyshare.size())) {
            wipe_vector(ecc_keyshare);
            RNP_LOG("ECDH decapsulation returned an all-zero shared secret");
            return RNP_ERROR_DECRYPT_FAILED;
        }
    }

    if (!binding.pq_software) {
        Session          session;
        ck_object_handle priv = 0;
        auto             ret = open_uri_session(
          key, binding.pq, PGP_OP_DECRYPT, password_provider, pin, session, priv);
        if (ret) {
            wipe_vector(ecc_keyshare);
            return ret;
        }
        ret = decapsulate_ml_kem_on_token(session.h, priv, kparam, mlkem_ct, mlkem_keyshare);
        if (ret) {
            wipe_vector(ecc_keyshare);
            return ret;
        }
    } else {
        if (!km->priv().is_initialized()) {
            wipe_vector(ecc_keyshare);
            RNP_LOG("Composite decryption key has no local ML-KEM secret material");
            return RNP_ERROR_NO_SUITABLE_KEY;
        }
        rnp::RNG rng;
        auto     ret = km->priv().decapsulate_ml_kem(
          &rng, mlkem_ct.data(), mlkem_ct.size(), mlkem_keyshare);
        if (ret) {
            wipe_vector(ecc_keyshare);
            return ret;
        }
    }

    auto ret = pgp_kyber_ecdh_composite_private_key_t::combine_and_unwrap(
      mat->enc, km->pub().get_ecdh_encoded(), alg, mlkem_keyshare, ecc_keyshare, out);
    wipe_vector(ecc_keyshare);
    wipe_vector(mlkem_keyshare);
    return ret;
}

} // namespace
#endif

#if defined(ENABLE_CRYPTO_REFRESH)
/* Decrypt an RFC 9580 X25519 or X448 PKESK through CKM_ECDH1_DERIVE. The token
 * derives the raw shared secret (RFC 7748 little-endian octets); the RFC 9580
 * HKDF and AES key unwrap are then performed by rnp. */
rnp_result_t
decrypt_x25519_x448_session_key(const rnp::Key &               key,
                                const pgp_pk_sesskey_t &       sesskey,
                                const pgp::EncMaterial &       encmaterial,
                                const pgp_password_provider_t &password_provider,
                                rnp::secure_bytes &            out)
{
    const bool                    is_x448 = sesskey.alg == PGP_PKA_X448;
    const size_t                  field = is_x448 ? X448_KEY_LEN : X25519_KEY_LEN;
    const pgp_x25519_encrypted_t *material = nullptr;
    const std::vector<uint8_t> *  pubkey = nullptr;
    if (is_x448) {
        auto mat = dynamic_cast<const pgp::X448EncMaterial *>(&encmaterial);
        auto km = dynamic_cast<const pgp::X448KeyMaterial *>(key.material());
        if (!mat || !km) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        material = &mat->enc;
        pubkey = &km->pub();
    } else {
        auto mat = dynamic_cast<const pgp::X25519EncMaterial *>(&encmaterial);
        auto km = dynamic_cast<const pgp::X25519KeyMaterial *>(key.material());
        if (!mat || !km) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        material = &mat->enc;
        pubkey = &km->pub();
    }
    if ((material->eph_key.size() != field) || (pubkey->size() != field)) {
        return RNP_ERROR_DECRYPT_FAILED;
    }
    Session          session;
    ck_object_handle priv = 0;
    rnp_result_t ret = open_key_session(key, PGP_OP_DECRYPT, password_provider, session, priv);
    if (ret) {
        return ret;
    }
    rnp::secure_bytes secret;
    if (!derive_ecdh_secret(session.h, priv, material->eph_key, field, secret)) {
        RNP_LOG("PKCS#11 ECDH derivation failed");
        return RNP_ERROR_DECRYPT_FAILED;
    }
    if (secret.size() > field) {
        secure_clear(secret.data(), secret.size());
        return RNP_ERROR_DECRYPT_FAILED;
    }
    if (secret.size() < field) {
        /* Montgomery shared secrets are little-endian. */
        secret.resize(field, 0);
    }
    if (is_all_zero(secret.data(), secret.size())) {
        secure_clear(secret.data(), secret.size());
        RNP_LOG("PKCS#11 X25519/X448 ECDH derivation returned an all-zero shared secret");
        return RNP_ERROR_DECRYPT_FAILED;
    }
    if (is_x448) {
        ret = x448_decrypt_with_secret(out, *pubkey, *material, secret.data(), secret.size());
    } else {
        ret =
          x25519_decrypt_with_secret(out, *pubkey, *material, secret.data(), secret.size());
    }
    secure_clear(secret.data(), secret.size());
    return ret;
}
#endif

rnp_result_t
decrypt_session_key(const rnp::Key &               key,
                    const pgp_pk_sesskey_t &       sesskey,
                    const pgp::EncMaterial &       encmaterial,
                    const pgp_password_provider_t &password_provider,
                    rnp::secure_bytes &            out)
{
    ModuleUse module;
    if (!module) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
#if defined(ENABLE_PQC)
    switch (sesskey.alg) {
    case PGP_PKA_KYBER768_X25519:
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_KYBER1024_X448:
    case PGP_PKA_KYBER768_P384:
    case PGP_PKA_KYBER1024_P521:
    case PGP_PKA_KYBER768_BP384:
    case PGP_PKA_KYBER1024_BP512:
#endif
        return decrypt_composite(key, sesskey, encmaterial, password_provider, out);
    default:
        break;
    }
#endif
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
        const bool montgomery = (eckey.curve == PGP_CURVE_25519)
#if defined(ENABLE_CRYPTO_REFRESH)
                                || (eckey.curve == PGP_CURVE_448)
#endif
          ;
        std::vector<uint8_t> point(ecdh_mat->enc.p.data(),
                                   ecdh_mat->enc.p.data() + ecdh_mat->enc.p.size());
        if (montgomery) {
            if (!montgomery_public_value(point, field, point)) {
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
            if (montgomery) {
                /* Montgomery shared secrets are little-endian. */
                secret.resize(field, 0);
            } else {
                secret.insert(secret.begin(), field - secret.size(), 0x00);
            }
        }
        if (montgomery && is_all_zero(secret.data(), secret.size())) {
            secure_clear(secret.data(), secret.size());
            RNP_LOG("PKCS#11 ECDH derivation returned an all-zero shared secret");
            return RNP_ERROR_DECRYPT_FAILED;
        }
        auto dret = pgp::ecdh::decrypt_pkcs5_with_secret(out, ecdh_mat->enc, eckey, secret);
        secure_clear(secret.data(), secret.size());
        return dret;
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    if ((sesskey.alg == PGP_PKA_X25519) || (sesskey.alg == PGP_PKA_X448)) {
        return decrypt_x25519_x448_session_key(
          key, sesskey, encmaterial, password_provider, out);
    }
#endif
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
