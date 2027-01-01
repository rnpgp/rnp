/*-
 * Copyright (c) 2017-2023, Ribose Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
 * CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "crypto/common.h"
#include "crypto/ec.h"
#include "crypto/ecdh.h"
#include "crypto/backend_version.h"
#include "key.hpp"
#include "smartcard.hpp"
#include "userid.hpp"
#include "smartcard.hpp"
#include "entropy_encoding.hpp"
#include "defaults.h"
#include "pkcs11.hpp"
#include "tpm.hpp"
#include "keygen.hpp"
#include "key_material.hpp"
#include "crypto/rsa.h"
#include <assert.h>
#include <algorithm>
#include <nlohmann/json.hpp>
#include <librepgp/stream-ctx.h>
#include <librepgp/stream-common.h>
#include <librepgp/stream-armor.h>
#include <librepgp/stream-parse.h>
#include <librepgp/stream-write.h>
#include <librepgp/stream-sig.h>
#include <librepgp/stream-packet.h>
#include <librepgp/stream-key.h>
#include <librepgp/stream-dump.h>
#include "rekey/rnp_key_store.h"
#include <rnp/rnp.h>
#include <stdarg.h>
#include <stdlib.h>
#ifdef _MSC_VER
#include "uniwin.h"
#else
#include <unistd.h>
#endif
#ifndef __STDC_FORMAT_MACROS
#define __STDC_FORMAT_MACROS
#endif
#include <cinttypes>
#include <string.h>
#include <sys/stat.h>
#include <stdexcept>
#include "utils.h"
#include "types.h"
#include "crypto/alg_registry.h"
#include "str-utils.h"
#include "json-utils.h"
#include "packet_metadata.hpp"
#include "passphrase_split.hpp"
#include "version.h"
#include "ffi-priv-types.h"
#include "file-utils.h"
#include "sec_policy.hpp"
#include "sec_strength.hpp"
#include "librekey/key_store_cache.h"

using rnp::ffi::extract_flag;
using rnp::ffi::flags_to_key_type;
using rnp::ffi::ks_format_supported;
using rnp::ffi::parse_ks_format;

#define FFI_LOG(ffi, ...)                       \
    do {                                        \
        if (ffi && ffi->errs) {                 \
            RNP_LOG_FD(ffi->errs, __VA_ARGS__); \
        } else {                                \
            RNP_LOG(__VA_ARGS__);               \
        }                                       \
    } while (0)

#if defined(RNP_CRYPTO_REFRESH) != defined(ENABLE_CRYPTO_REFRESH)
#error "Invalid defines combination."
#endif
#if defined(RNP_PQC) != defined(ENABLE_PQC)
#error "Invalid defines combination."
#endif

static rnp::Key *get_key_require_public(rnp_key_handle_t handle);
static rnp::Key *get_key_prefer_public(rnp_key_handle_t handle);
static rnp::Key *get_key_require_secret(rnp_key_handle_t handle);
static void      ensure_key_validated(rnp_ffi_t ffi, rnp::Key *key);
static void      ensure_key_validated(rnp_key_handle_t handle, rnp::Key *key);

static bool rnp_password_cb_bounce(const pgp_password_ctx_t *ctx,
                                   char *                    password,
                                   size_t                    password_size,
                                   void *                    userdata_void);

static rnp_result_t rnp_dump_src_to_json(pgp_source_t &src,
                                         uint32_t      flags,
                                         char **       result,
                                         rnp_ffi_t     ffi);

static bool
call_key_callback(rnp_ffi_t ffi, const rnp::KeySearch &search, bool secret)
{
    if (!ffi->getkeycb) {
        return false;
    }
    ffi->getkeycb(
      ffi, ffi->getkeycb_ctx, search.name().c_str(), search.value().c_str(), secret);
    return true;
}

static rnp::Key *
find_key(rnp_ffi_t             ffi,
         const rnp::KeySearch &search,
         bool                  secret,
         bool                  try_key_provider,
         rnp::Key *            after = nullptr)
{
    auto      ks = secret ? ffi->secring : ffi->pubring;
    rnp::Key *key = ks->search(search, after);
    if (!key && try_key_provider && call_key_callback(ffi, search, secret)) {
        // recurse and try the store search above once more
        return find_key(ffi, search, secret, false, after);
    }
    return key;
}

static rnp::Key *
ffi_key_provider(const pgp_key_request_ctx_t *ctx, void *userdata)
{
    rnp_ffi_t ffi = (rnp_ffi_t) userdata;
    rnp::Key *key = find_key(ffi, ctx->search, ctx->secret, true);
    ensure_key_validated(ffi, key);
    return key;
}

static const id_str_pair sig_type_map[] = {{PGP_SIG_BINARY, "binary"},
                                           {PGP_SIG_TEXT, "text"},
                                           {PGP_SIG_STANDALONE, "standalone"},
                                           {PGP_CERT_GENERIC, "certification (generic)"},
                                           {PGP_CERT_PERSONA, "certification (persona)"},
                                           {PGP_CERT_CASUAL, "certification (casual)"},
                                           {PGP_CERT_POSITIVE, "certification (positive)"},
                                           {PGP_SIG_SUBKEY, "subkey binding"},
                                           {PGP_SIG_PRIMARY, "primary key binding"},
                                           {PGP_SIG_DIRECT, "direct"},
                                           {PGP_SIG_REV_KEY, "key revocation"},
                                           {PGP_SIG_REV_SUBKEY, "subkey revocation"},
                                           {PGP_SIG_REV_CERT, "certification revocation"},
                                           {PGP_SIG_TIMESTAMP, "timestamp"},
                                           {PGP_SIG_3RD_PARTY, "third-party"},
                                           {0, NULL}};

static const id_str_pair cert_type_map[] = {{PGP_CERT_GENERIC, RNP_CERTIFICATION_GENERIC},
                                            {PGP_CERT_PERSONA, RNP_CERTIFICATION_PERSONA},
                                            {PGP_CERT_CASUAL, RNP_CERTIFICATION_CASUAL},
                                            {PGP_CERT_POSITIVE, RNP_CERTIFICATION_POSITIVE},
                                            {0, NULL}};

static const id_str_pair cipher_mode_map[] = {{PGP_CIPHER_MODE_CFB, "CFB"},
                                              {PGP_CIPHER_MODE_CBC, "CBC"},
                                              {PGP_CIPHER_MODE_OCB, "OCB"},
                                              {0, NULL}};

static const id_str_pair compress_alg_map[] = {{PGP_C_NONE, "Uncompressed"},
                                               {PGP_C_ZIP, "ZIP"},
                                               {PGP_C_ZLIB, "ZLIB"},
                                               {PGP_C_BZIP2, "BZip2"},
                                               {0, NULL}};

static const id_str_pair s2k_type_map[] = {
  {PGP_S2KS_SIMPLE, "Simple"},
  {PGP_S2KS_SALTED, "Salted"},
  {PGP_S2KS_ITERATED_AND_SALTED, "Iterated and salted"},
#if defined(ENABLE_CRYPTO_REFRESH)
  {PGP_S2KS_ARGON2, "Argon2"},
#endif
  {0, NULL}};

static const id_str_pair key_usage_map[] = {
  {PGP_KF_SIGN, "sign"},
  {PGP_KF_CERTIFY, "certify"},
  {PGP_KF_ENCRYPT, "encrypt"},
  {PGP_KF_AUTH, "authenticate"},
  {PGP_KF_ADSK, "adsk"},
  {PGP_KF_TIMESTAMPING, "timestamping"},
  {0, NULL},
};

static const id_str_pair key_flags_map[] = {
  {PGP_KF_SPLIT, "split"},
  {PGP_KF_SHARED, "shared"},
  {PGP_KF_ADSK, "adsk"},
  {PGP_KF_TIMESTAMPING, "timestamping"},
  {0, NULL},
};

static const id_str_pair key_server_prefs_map[] = {{PGP_KEY_SERVER_NO_MODIFY, "no-modify"},
                                                   {0, NULL}};

static const id_str_pair armor_type_map[] = {{PGP_ARMORED_MESSAGE, "message"},
                                             {PGP_ARMORED_PUBLIC_KEY, "public key"},
                                             {PGP_ARMORED_SECRET_KEY, "secret key"},
                                             {PGP_ARMORED_SIGNATURE, "signature"},
                                             {PGP_ARMORED_CLEARTEXT, "cleartext"},
                                             {0, NULL}};

static const id_str_pair key_import_status_map[] = {
  {PGP_KEY_IMPORT_STATUS_UNKNOWN, "unknown"},
  {PGP_KEY_IMPORT_STATUS_UNCHANGED, "unchanged"},
  {PGP_KEY_IMPORT_STATUS_UPDATED, "updated"},
  {PGP_KEY_IMPORT_STATUS_NEW, "new"},
  {0, NULL}};

static const id_str_pair sig_import_status_map[] = {
  {PGP_SIG_IMPORT_STATUS_UNKNOWN, "unknown"},
  {PGP_SIG_IMPORT_STATUS_UNKNOWN_KEY, "unknown key"},
  {PGP_SIG_IMPORT_STATUS_UNCHANGED, "unchanged"},
  {PGP_SIG_IMPORT_STATUS_NEW, "new"},
  {0, NULL}};

static const id_str_pair revocation_code_map[] = {
  {PGP_REVOCATION_NO_REASON, "no"},
  {PGP_REVOCATION_SUPERSEDED, "superseded"},
  {PGP_REVOCATION_COMPROMISED, "compromised"},
  {PGP_REVOCATION_RETIRED, "retired"},
  {PGP_REVOCATION_NO_LONGER_VALID, "no longer valid"},
  {0, NULL}};

static const char *
alg_name_by_id(rnp::registry::AlgType type, int id)
{
    return rnp::registry::name_by_id(type, static_cast<unsigned>(id));
}

static const char *
pk_alg_name_by_id(int id)
{
    return rnp::registry::pk_name_by_id(static_cast<unsigned>(id));
}

static int
alg_id_by_name(rnp::registry::AlgType type, const char *name)
{
    const rnp::registry::AlgInfo *info = rnp::registry::find_by_name(type, name);
    return info ? static_cast<int>(rnp::registry::primary_id(*info)) : -1;
}

static int
pk_alg_id_by_name(const char *name)
{
    const rnp::registry::AlgInfo *info = rnp::registry::find_pk_by_name(name);
    return info ? static_cast<int>(rnp::registry::primary_id(*info)) : -1;
}

static bool
symm_alg_supported(int alg)
{
    return rnp::registry::is_available_id(rnp::registry::AlgType::SymmetricCipher,
                                          static_cast<unsigned>(alg)) &&
           pgp_is_sa_supported(alg, true);
}

static bool
hash_alg_supported(int alg)
{
    return rnp::registry::is_available_id(rnp::registry::AlgType::Hash,
                                          static_cast<unsigned>(alg));
}

static bool
aead_alg_supported(int alg)
{
    return rnp::registry::is_available_id(rnp::registry::AlgType::Aead,
                                          static_cast<unsigned>(alg));
}

static bool
pub_alg_supported(int alg)
{
    const rnp::registry::AlgInfo *info =
      rnp::registry::find_pk_by_id(static_cast<unsigned>(alg));
    return info && rnp::registry::is_available(*info);
}

static bool
z_alg_supported(int alg)
{
    switch (alg) {
    case PGP_C_NONE:
    case PGP_C_ZIP:
    case PGP_C_ZLIB:
        return true;
#ifdef HAVE_BZLIB_H
    case PGP_C_BZIP2:
        return true;
#endif
    default:
        return false;
    }
}

static bool
curve_str_to_type(const char *str, pgp_curve_t *value)
{
    *value = pgp::ec::Curve::by_name(str);
    return pgp::ec::Curve::is_supported(*value);
}

static bool
curve_type_to_str(pgp_curve_t type, const char **str)
{
    auto desc = pgp::ec::Curve::get(type);
    if (!desc) {
        return false;
    }
    *str = desc->pgp_name;
    return true;
}

static bool
str_to_cipher(const char *str, pgp_symm_alg_t *cipher)
{
    int alg = alg_id_by_name(rnp::registry::AlgType::SymmetricCipher, str);
    if ((alg < 0) || !symm_alg_supported(alg)) {
        return false;
    }
    *cipher = static_cast<pgp_symm_alg_t>(alg);
    return true;
}

static bool
str_to_hash_alg(const char *str, pgp_hash_alg_t *hash_alg)
{
    int alg = alg_id_by_name(rnp::registry::AlgType::Hash, str);
    if ((alg < 0) || !hash_alg_supported(alg)) {
        return false;
    }
    *hash_alg = static_cast<pgp_hash_alg_t>(alg);
    return true;
}

static bool
str_to_aead_alg(const char *str, pgp_aead_alg_t *aead_alg)
{
    int alg = alg_id_by_name(rnp::registry::AlgType::Aead, str);
    if ((alg < 0) || !aead_alg_supported(alg)) {
        return false;
    }
    *aead_alg = static_cast<pgp_aead_alg_t>(alg);
    return true;
}

static bool
str_to_compression_alg(const char *str, pgp_compression_type_t *zalg)
{
    auto alg = id_str_pair::lookup(compress_alg_map, str, PGP_C_UNKNOWN);
    if (!z_alg_supported(alg)) {
        return false;
    }
    *zalg = static_cast<pgp_compression_type_t>(alg);
    return true;
}

static bool
str_to_revocation_type(const char *str, pgp_revocation_type_t *code)
{
    pgp_revocation_type_t rev = static_cast<pgp_revocation_type_t>(
      id_str_pair::lookup(revocation_code_map, str, PGP_REVOCATION_NO_REASON));
    if ((rev == PGP_REVOCATION_NO_REASON) && !rnp::str_case_eq(str, "no")) {
        return false;
    }
    *code = rev;
    return true;
}

static bool
str_to_cipher_mode(const char *str, pgp_cipher_mode_t *mode)
{
    pgp_cipher_mode_t c_mode = static_cast<pgp_cipher_mode_t>(
      id_str_pair::lookup(cipher_mode_map, str, PGP_CIPHER_MODE_NONE));
    if (c_mode == PGP_CIPHER_MODE_NONE) {
        return false;
    }

    *mode = c_mode;
    return true;
}

static bool
str_to_pubkey_alg(const char *str, pgp_pubkey_alg_t *pub_alg)
{
    int alg = pk_alg_id_by_name(str);
    if ((alg < 0) || !pub_alg_supported(alg)) {
        return false;
    }
    *pub_alg = static_cast<pgp_pubkey_alg_t>(alg);
    return true;
}

static bool
str_to_key_flag(const char *str, uint32_t *flag)
{
    uint32_t _flag = id_str_pair::lookup(key_usage_map, str);
    if (!_flag) {
        return false;
    }
    *flag = _flag;
    return true;
}

static rnp_result_t
hex_encode_value(const uint8_t *value, size_t len, char **res)
{
    size_t hex_len = len * 2 + 1;
    *res = (char *) malloc(hex_len);
    if (!*res) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    if (!rnp::hex_encode(value, len, *res, hex_len, rnp::HexFormat::Uppercase)) {
        /* LCOV_EXCL_START */
        free(*res);
        *res = NULL;
        return RNP_ERROR_GENERIC;
        /* LCOV_EXCL_END */
    }
    return RNP_SUCCESS;
}

static rnp_result_t
ret_str_value(const char *str, char **res)
{
    if (!str) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    char *strcp = strdup(str);
    if (!strcp) {
        *res = NULL;                    // LCOV_EXCL_LINE
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    *res = strcp;
    return RNP_SUCCESS;
}

static rnp_result_t
ret_vec_value(const std::vector<uint8_t> &vec, uint8_t **buf, size_t *buf_len)
{
    *buf = (uint8_t *) calloc(1, vec.size());
    if (!*buf) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    memcpy(*buf, vec.data(), vec.size());
    *buf_len = vec.size();
    return RNP_SUCCESS;
}

static rnp_result_t
get_map_value(const id_str_pair *map, int val, char **res)
{
    return ret_str_value(id_str_pair::lookup(map, val, NULL), res);
}

static rnp_result_t
get_alg_value(rnp::registry::AlgType type, int val, char **res)
{
    return ret_str_value(alg_name_by_id(type, val), res);
}

static rnp_result_t
get_pk_alg_value(int val, char **res)
{
    return ret_str_value(pk_alg_name_by_id(val), res);
}

static rnp_result_t
ret_fingerprint(const pgp::Fingerprint &fp, char **res)
{
    return hex_encode_value(fp.data(), fp.size(), res);
}

static rnp_result_t
ret_keyid(const pgp::KeyID &keyid, char **res)
{
    return hex_encode_value(keyid.data(), keyid.size(), res);
}

static rnp_result_t
ret_grip(const pgp::KeyGrip &grip, char **res)
{
    return hex_encode_value(grip.data(), grip.size(), res);
}

static uint32_t
ffi_exception(FILE *fp, const char *func, const char *msg, uint32_t ret = RNP_ERROR_GENERIC)
{
    if (!rnp_log_switch()) {
        return ret;
    }
    if (fp) {
        fprintf(
          fp, "[%s()] Error 0x%08X (%s): %s\n", func, ret, rnp_result_to_string(ret), msg);
    } else {
        rnp::log_write_plain(
          "[%s()] Error 0x%08X (%s): %s", func, ret, rnp_result_to_string(ret), msg);
    }
    return ret;
}

#define FFI_GUARD_FP(fp)                                                            \
    catch (rnp::rnp_exception & e)                                                  \
    {                                                                               \
        return ffi_exception((fp), __func__, e.what(), e.code());                   \
    }                                                                               \
    catch (std::bad_alloc &)                                                        \
    {                                                                               \
        return ffi_exception((fp), __func__, "bad_alloc", RNP_ERROR_OUT_OF_MEMORY); \
    }                                                                               \
    catch (std::exception & e)                                                      \
    {                                                                               \
        return ffi_exception((fp), __func__, e.what());                             \
    }                                                                               \
    catch (...)                                                                     \
    {                                                                               \
        return ffi_exception((fp), __func__, "unknown exception");                  \
    }

#define FFI_GUARD FFI_GUARD_FP(nullptr)

rnp_ffi_st::rnp_ffi_st(rnp::KeyFormat pub_fmt, rnp::KeyFormat sec_fmt)
{
    errs = NULL;
    pubring = new rnp::KeyStore("", context, pub_fmt);
    secring = new rnp::KeyStore("", context, sec_fmt);
    getkeycb = NULL;
    getkeycb_ctx = NULL;
    getpasscb = NULL;
    getpasscb_ctx = NULL;
    external_signer_cb = NULL;
    external_signer_ctx = NULL;
    external_decryptor_cb = NULL;
    external_decryptor_ctx = NULL;
    key_provider.callback = ffi_key_provider;
    key_provider.userdata = this;
    pass_provider.callback = rnp_password_cb_bounce;
    pass_provider.userdata = this;
    max_threads = rnp::default_max_threads();
}

rnp::RNG &
rnp_ffi_st::rng() noexcept
{
    return context.rng;
}

rnp::SecurityProfile &
rnp_ffi_st::profile() noexcept
{
    return context.profile;
}

rnp_result_t
rnp_ffi_create(rnp_ffi_t *ffi, const char *pub_format, const char *sec_format)
try {
    // checks
    if (!ffi || !pub_format || !sec_format) {
        return RNP_ERROR_NULL_POINTER;
    }

    auto pub_ks_format = rnp::KeyFormat::Unknown;
    auto sec_ks_format = rnp::KeyFormat::Unknown;
    if (!parse_ks_format(&pub_ks_format, pub_format, true, true) ||
        !parse_ks_format(&sec_ks_format, sec_format, false, true)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    struct rnp_ffi_st *ob = new rnp_ffi_st(pub_ks_format, sec_ks_format);
    *ffi = ob;
    return RNP_SUCCESS;
}
FFI_GUARD

static bool
is_std_file(FILE *fp)
{
    return fp == stdout || fp == stderr;
}

static void
close_io_file(FILE **fp)
{
    if (*fp && !is_std_file(*fp)) {
        fclose(*fp);
    }
    *fp = NULL;
}

rnp_ffi_st::~rnp_ffi_st()
{
    close_io_file(&errs);
    delete pubring;
    delete secring;
}

rnp_result_t
rnp_ffi_destroy(rnp_ffi_t ffi)
try {
    if (ffi) {
        delete ffi;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_max_threads(rnp_ffi_t ffi, size_t max_threads)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    ffi->max_threads = rnp::normalize_max_threads(max_threads);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_get_max_threads(rnp_ffi_t ffi, size_t *max_threads)
try {
    if (!ffi || !max_threads) {
        return RNP_ERROR_NULL_POINTER;
    }
    *max_threads = ffi->max_threads;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_log_fd(rnp_ffi_t ffi, int fd)
try {
    // checks
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }

    // open
    FILE *errs = rnp_fdopen(fd, "a");
    if (!errs) {
        return RNP_ERROR_ACCESS;
    }
    // close previous streams and replace them
    close_io_file(&ffi->errs);
    ffi->errs = errs;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_log_set_fd(int fd)
try {
    return rnp::log_set_fd(fd) ? RNP_SUCCESS : RNP_ERROR_ACCESS;
}
FFI_GUARD

rnp_result_t
rnp_log_set_callback(rnp_log_cb cb, void *userdata)
try {
    rnp::log_set_callback(cb, userdata);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_key_provider(rnp_ffi_t ffi, rnp_get_key_cb getkeycb, void *getkeycb_ctx)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    ffi->getkeycb = getkeycb;
    ffi->getkeycb_ctx = getkeycb_ctx;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_pass_provider(rnp_ffi_t ffi, rnp_password_cb getpasscb, void *getpasscb_ctx)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    ffi->getpasscb = getpasscb;
    ffi->getpasscb_ctx = getpasscb_ctx;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_password_tries(rnp_ffi_t ffi, int max_tries)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    if ((max_tries < 0) && (max_tries != INFINITE_ATTEMPTS)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ffi->pass_provider.max_tries = max_tries;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_external_signer(rnp_ffi_t ffi, rnp_external_signer_cb cb, void *app_ctx)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    ffi->external_signer_cb = cb;
    ffi->external_signer_ctx = app_ctx;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_external_decryptor(rnp_ffi_t ffi, rnp_external_decryptor_cb cb, void *app_ctx)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    ffi->external_decryptor_cb = cb;
    /* the application owns app_ctx for the lifetime of the ffi object */
    // codeql[cpp/stack-address-escape]
    ffi->external_decryptor_ctx = app_ctx;
    return RNP_SUCCESS;
}
FFI_GUARD

static const char *
operation_description(uint8_t op)
{
    switch (op) {
    case PGP_OP_ADD_SUBKEY:
        return "add subkey";
    case PGP_OP_ADD_USERID:
        return "add userid";
    case PGP_OP_SIGN:
        return "sign";
    case PGP_OP_DECRYPT:
        return "decrypt";
    case PGP_OP_UNLOCK:
        return "unlock";
    case PGP_OP_PROTECT:
        return "protect";
    case PGP_OP_UNPROTECT:
        return "unprotect";
    case PGP_OP_DECRYPT_SYM:
        return "decrypt (symmetric)";
    case PGP_OP_ENCRYPT_SYM:
        return "encrypt (symmetric)";
    default:
        return "unknown";
    }
}

static bool
rnp_password_cb_bounce(const pgp_password_ctx_t *ctx,
                       char *                    password,
                       size_t                    password_size,
                       void *                    userdata_void)
{
    rnp_ffi_t ffi = (rnp_ffi_t) userdata_void;

    if (!ffi || !ffi->getpasscb) {
        return false;
    }

    rnp_key_handle_st key(ffi, nullptr, (rnp::Key *) ctx->key);
    return ffi->getpasscb(ffi,
                          ffi->getpasscb_ctx,
                          ctx->key ? &key : NULL,
                          operation_description(ctx->op),
                          password,
                          password_size);
}

const char *
rnp_result_to_string(rnp_result_t result)
{
    switch (result) {
    case RNP_SUCCESS:
        return "Success";

    case RNP_ERROR_GENERIC:
        return "Unknown error";
    case RNP_ERROR_BAD_FORMAT:
        return "Bad format";
    case RNP_ERROR_BAD_PARAMETERS:
        return "Bad parameters";
    case RNP_ERROR_NOT_IMPLEMENTED:
        return "Not implemented";
    case RNP_ERROR_NOT_SUPPORTED:
        return "Not supported";
    case RNP_ERROR_OUT_OF_MEMORY:
        return "Out of memory";
    case RNP_ERROR_SHORT_BUFFER:
        return "Buffer too short";
    case RNP_ERROR_NULL_POINTER:
        return "Null pointer";
    case RNP_ERROR_NOT_FOUND:
        return "Not found";

    case RNP_ERROR_ACCESS:
        return "Error accessing file";
    case RNP_ERROR_READ:
        return "Error reading file";
    case RNP_ERROR_WRITE:
        return "Error writing file";

    case RNP_ERROR_BAD_STATE:
        return "Bad state";
    case RNP_ERROR_MAC_INVALID:
        return "Invalid MAC";
    case RNP_ERROR_SIGNATURE_INVALID:
        return "Invalid signature";
    case RNP_ERROR_KEY_GENERATION:
        return "Error during key generation";
    case RNP_ERROR_BAD_PASSWORD:
        return "Bad password";
    case RNP_ERROR_KEY_NOT_FOUND:
        return "Key not found";
    case RNP_ERROR_NO_SUITABLE_KEY:
        return "No suitable key";
    case RNP_ERROR_DECRYPT_FAILED:
        return "Decryption failed";
    case RNP_ERROR_ENCRYPT_FAILED:
        return "Encryption failed";
    case RNP_ERROR_RNG:
        return "Failure of random number generator";
    case RNP_ERROR_SIGNING_FAILED:
        return "Signing failed";
    case RNP_ERROR_NO_SIGNATURES_FOUND:
        return "No signatures found cannot verify";

    case RNP_ERROR_SIGNATURE_EXPIRED:
        return "Expired signature";
    case RNP_ERROR_VERIFICATION_FAILED:
        return "Signature verification failed cannot verify";
    case RNP_ERROR_SIGNATURE_UNKNOWN:
        return "Unknown signature";

    case RNP_ERROR_NOT_ENOUGH_DATA:
        return "Not enough data";
    case RNP_ERROR_UNKNOWN_TAG:
        return "Unknown tag";
    case RNP_ERROR_PACKET_NOT_CONSUMED:
        return "Packet not consumed";
    case RNP_ERROR_NO_USERID:
        return "No userid";
    case RNP_ERROR_EOF:
        return "EOF detected";

    case RNP_ERROR_SIG_ERROR:
        return "Signature error";
    case RNP_ERROR_SIG_PARSE_ERROR:
        return "Signature parse error";
    case RNP_ERROR_SIG_SIGNER_UNTRUSTED:
        return "Signer key is not trusted";
    case RNP_ERROR_SIG_PUB_ALG_MISMATCH:
        return "Public key algorithm mismatch";
    case RNP_ERROR_SIG_WEAK_HASH:
        return "Signature uses a weak hash algorithm";
    case RNP_ERROR_SIG_HASH_ALG_MISMATCH:
        return "Hash algorithm mismatch";
    case RNP_ERROR_SIG_LBITS_MISMATCH:
        return "Hash left 16 bits mismatch";
    case RNP_ERROR_SIG_FROM_FUTURE:
        return "Signature was created in the future";
    case RNP_ERROR_SIG_EXPIRED:
        return "Signature has expired";
    case RNP_ERROR_SIG_OLDER_KEY:
        return "Signature is older than the signing key";
    case RNP_ERROR_SIG_EXPIRED_KEY:
        return "Signature made after key expiration";
    case RNP_ERROR_SIG_FP_MISMATCH:
        return "Issuer fingerprint mismatch";
    case RNP_ERROR_SIG_UNKNOWN_NOTATION:
        return "Unknown critical notation";
    case RNP_ERROR_SIG_NOT_DOCUMENT:
        return "Not a document signature";
    case RNP_ERROR_SIG_NO_SIGNER_ID:
        return "Signature has no signer key id";
    case RNP_ERROR_SIG_NO_SIGNER_KEY:
        return "Signature refers to no signer key";
    case RNP_ERROR_SIG_NO_HASH_CTX:
        return "Failed to get hash context";
    case RNP_ERROR_SIG_WRONG_KEY_SIG:
        return "Wrong key signature type";
    case RNP_ERROR_SIG_UID_MISSING:
        return "Userid not found";
    case RNP_ERROR_SIG_WRONG_BINDING:
        return "Wrong binding signature";
    case RNP_ERROR_SIG_WRONG_DIRECT:
        return "Wrong direct key signature";
    case RNP_ERROR_SIG_WRONG_REV:
        return "Wrong revocation signature";
    case RNP_ERROR_SIG_UNSUPPORTED:
        return "Unsupported key signature type";
    case RNP_ERROR_SIG_NO_PRIMARY_BINDING:
        return "No primary key binding signature";
    case RNP_ERROR_SIG_BINDING_PARSE:
        return "Embedded binding signature parse error";
    case RNP_ERROR_SIG_WRONG_BIND_TYPE:
        return "Wrong primary key binding signature type";
    case RNP_ERROR_SIG_INVALID_BINDING:
        return "Invalid primary key binding signature";
    case RNP_ERROR_SIG_UNUSABLE_KEY:
        return "Signer key is not usable for verification";
    case RNP_ERROR_SIG_UNHANDLED_CRITICAL:
        return "Unhandled critical signature subpacket";
    case RNP_ERROR_SIG_WRONG_SIGNER:
        return "Signature is issued by another key";
    case RNP_ERROR_SIG_NOT_TIMESTAMP:
        return "Not a timestamp signature";
    case RNP_ERROR_DEPRECATED_ALGORITHM:
        return "Algorithm is deprecated by the security profile";
    case RNP_ERROR_KEY_ON_TOKEN:
        return "Key is stored on a hardware token";
    case RNP_ERROR_AUTHENTICATION_FAILED:
        return "Authentication of the encrypted data failed";
    case RNP_ERROR_OUTPUT_LIMIT_EXCEEDED:
        return "Decrypted output exceeds the configured limit";
    case RNP_ERROR_RESOURCE_LIMIT:
        return "Resource limit exceeded";
    }

    return "Unsupported error code";
}

const char *
rnp_version_string()
{
    return RNP_VERSION_STRING;
}

const char *
rnp_version_string_full()
{
    return RNP_VERSION_STRING_FULL;
}

uint32_t
rnp_version()
{
    return RNP_VERSION_CODE;
}

uint32_t
rnp_version_for(uint32_t major, uint32_t minor, uint32_t patch)
{
    if (major > RNP_VERSION_COMPONENT_MASK || minor > RNP_VERSION_COMPONENT_MASK ||
        patch > RNP_VERSION_COMPONENT_MASK) {
        RNP_LOG("invalid version, out of range: %d.%d.%d", major, minor, patch);
        return 0;
    }
    return RNP_VERSION_CODE_FOR(major, minor, patch);
}

uint32_t
rnp_version_major(uint32_t version)
{
    return (version >> RNP_VERSION_MAJOR_SHIFT) & RNP_VERSION_COMPONENT_MASK;
}

uint32_t
rnp_version_minor(uint32_t version)
{
    return (version >> RNP_VERSION_MINOR_SHIFT) & RNP_VERSION_COMPONENT_MASK;
}

uint32_t
rnp_version_patch(uint32_t version)
{
    return (version >> RNP_VERSION_PATCH_SHIFT) & RNP_VERSION_COMPONENT_MASK;
}

uint64_t
rnp_version_commit_timestamp()
{
    return RNP_VERSION_COMMIT_TIMESTAMP;
}

#ifndef RNP_NO_DEPRECATED
/* LCOV_EXCL_START */
rnp_result_t
rnp_enable_debug(const char *file)
try {
    return RNP_SUCCESS;
}
FFI_GUARD
/* LCOV_EXCL_END */
#endif

#ifndef RNP_NO_DEPRECATED
/* LCOV_EXCL_START */
rnp_result_t
rnp_disable_debug()
try {
    return RNP_SUCCESS;
}
FFI_GUARD
/* LCOV_EXCL_END */
#endif

rnp_result_t
rnp_get_default_homedir(char **homedir)
try {
    // checks
    if (!homedir) {
        return RNP_ERROR_NULL_POINTER;
    }

    // get the users home dir
    auto home = rnp::path::HOME(".rnp");
    if (home.empty()) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    return ret_str_value(home.c_str(), homedir);
}
FFI_GUARD

rnp_result_t
rnp_detect_homedir_info(
  const char *homedir, char **pub_format, char **pub_path, char **sec_format, char **sec_path)
try {
    // checks
    if (!homedir || !pub_format || !pub_path || !sec_format || !sec_path) {
        return RNP_ERROR_NULL_POINTER;
    }

    // we only support the common cases of GPG+GPG or GPG+G10, we don't
    // support unused combinations like KBX+KBX

    *pub_format = NULL;
    *pub_path = NULL;
    *sec_format = NULL;
    *sec_path = NULL;

    // check for pubring.kbx file and for private-keys-v1.d dir
    std::string pub = rnp::path::append(homedir, "pubring.kbx");
    std::string sec = rnp::path::append(homedir, "private-keys-v1.d");
    if (rnp::path::exists(pub) && rnp::path::exists(sec, true)) {
        *pub_format = strdup("KBX");
        *sec_format = strdup("G10");
    } else {
        // check for pubring.gpg and secring.gpg
        pub = rnp::path::append(homedir, "pubring.gpg");
        sec = rnp::path::append(homedir, "secring.gpg");
        if (rnp::path::exists(pub) && rnp::path::exists(sec)) {
            *pub_format = strdup("GPG");
            *sec_format = strdup("GPG");
        } else {
            // we leave the *formats as NULL if we were not able to determine the format
            // (but no error occurred)
            return RNP_SUCCESS;
        }
    }

    // set paths
    *pub_path = strdup(pub.c_str());
    *sec_path = strdup(sec.c_str());

    // check for allocation failures
    if (*pub_format && *pub_path && *sec_format && *sec_path) {
        return RNP_SUCCESS;
    }

    /* LCOV_EXCL_START */
    free(*pub_format);
    *pub_format = NULL;
    free(*pub_path);
    *pub_path = NULL;
    free(*sec_format);
    *sec_format = NULL;
    free(*sec_path);
    *sec_path = NULL;
    return RNP_ERROR_OUT_OF_MEMORY;
    /* LCOV_EXCL_END */
}
FFI_GUARD

rnp_result_t
rnp_detect_key_format(const uint8_t buf[], size_t buf_len, char **format)
try {
    // checks
    if (!buf || !format) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!buf_len) {
        return RNP_ERROR_SHORT_BUFFER;
    }

    // ordered from most reliable detection to least
    if (buf_len >= 12 && memcmp(buf + 8, "KBXf", 4) == 0) {
        // KBX has a magic KBXf marker
        return ret_str_value("KBX", format);
    } else if (buf_len >= 5 && memcmp(buf, "-----", 5) == 0) {
        // likely armored GPG
        return ret_str_value("GPG", format);
    } else if (buf[0] == '(') {
        // G10 is s-exprs and should start end end with parentheses
        return ret_str_value("G10", format);
    } else if (buf[0] & PGP_PTAG_ALWAYS_SET) {
        // this is harder to reliably determine, but could likely be improved
        return ret_str_value("GPG", format);
    }
    *format = NULL;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_calculate_iterations(const char *hash, size_t msec, size_t *iterations)
try {
    if (!hash || !iterations) {
        return RNP_ERROR_NULL_POINTER;
    }
    pgp_hash_alg_t halg = PGP_HASH_UNKNOWN;
    if (!str_to_hash_alg(hash, &halg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    *iterations = pgp_s2k_compute_iters(halg, msec, 0);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_supports_feature(const char *type, const char *name, bool *supported)
try {
    if (!type || !name || !supported) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (rnp::str_case_eq(type, RNP_FEATURE_SYMM_ALG)) {
        pgp_symm_alg_t alg = PGP_SA_UNKNOWN;
        *supported = str_to_cipher(name, &alg);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_AEAD_ALG)) {
        pgp_aead_alg_t alg = PGP_AEAD_UNKNOWN;
        *supported = str_to_aead_alg(name, &alg);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_PROT_MODE)) {
        // for now we support only CFB for key encryption
        *supported = rnp::str_case_eq(name, "CFB");
    } else if (rnp::str_case_eq(type, RNP_FEATURE_PK_ALG)) {
        pgp_pubkey_alg_t alg = PGP_PKA_NOTHING;
        *supported = str_to_pubkey_alg(name, &alg);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_HASH_ALG)) {
        pgp_hash_alg_t alg = PGP_HASH_UNKNOWN;
        *supported = str_to_hash_alg(name, &alg);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_COMP_ALG)) {
        pgp_compression_type_t alg = PGP_C_UNKNOWN;
        *supported = str_to_compression_alg(name, &alg);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_CURVE)) {
        pgp_curve_t curve = PGP_CURVE_UNKNOWN;
        *supported = curve_str_to_type(name, &curve);
    } else {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

static rnp_result_t
json_array_add_id_str(nlohmann::ordered_json &arr, const id_str_pair *map, bool (*check)(int))
{
    while (map->str) {
        if (check(map->id) && !rnp::json::array_add(arr, map->str)) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
        map++;
    }
    return RNP_SUCCESS;
}

static rnp_result_t
json_array_add_alg_names(nlohmann::ordered_json &arr,
                         rnp::registry::AlgType  type,
                         bool (*check)(int),
                         bool include_kem = false)
{
    size_t                        count = 0;
    const rnp::registry::AlgInfo *algs = rnp::registry::algorithms(&count);
    for (size_t i = 0; i < count; i++) {
        if ((algs[i].type != type) &&
            !(include_kem && algs[i].type == rnp::registry::AlgType::Kem)) {
            continue;
        }
        if (!check(static_cast<int>(rnp::registry::primary_id(algs[i])))) {
            continue;
        }
        if (!rnp::json::array_add(arr, algs[i].name)) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    }
    return RNP_SUCCESS;
}

rnp_result_t
rnp_supported_features(const char *type, char **result)
try {
    if (!type || !result) {
        return RNP_ERROR_NULL_POINTER;
    }

    nlohmann::ordered_json features = nlohmann::ordered_json::array();
    rnp_result_t           ret = RNP_ERROR_BAD_PARAMETERS;

    if (rnp::str_case_eq(type, RNP_FEATURE_SYMM_ALG)) {
        ret = json_array_add_alg_names(
          features, rnp::registry::AlgType::SymmetricCipher, symm_alg_supported);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_AEAD_ALG)) {
        ret =
          json_array_add_alg_names(features, rnp::registry::AlgType::Aead, aead_alg_supported);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_PROT_MODE)) {
        ret = json_array_add_id_str(
          features, cipher_mode_map, [](int alg) { return alg == PGP_CIPHER_MODE_CFB; });
    } else if (rnp::str_case_eq(type, RNP_FEATURE_PK_ALG)) {
        ret = json_array_add_alg_names(
          features, rnp::registry::AlgType::PublicKey, pub_alg_supported, true);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_HASH_ALG)) {
        ret =
          json_array_add_alg_names(features, rnp::registry::AlgType::Hash, hash_alg_supported);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_COMP_ALG)) {
        ret = json_array_add_id_str(features, compress_alg_map, z_alg_supported);
    } else if (rnp::str_case_eq(type, RNP_FEATURE_CURVE)) {
        for (pgp_curve_t curve = PGP_CURVE_NIST_P_256; curve < PGP_CURVE_MAX;
             curve = (pgp_curve_t)(curve + 1)) {
            auto desc = pgp::ec::Curve::get(curve);
            if (!desc) {
                return RNP_ERROR_BAD_STATE; // LCOV_EXCL_LINE
            }
            if (!desc->supported) {
                continue;
            }
            if (!rnp::json::array_add(features, desc->pgp_name)) {
                return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
            }
        }
        ret = RNP_SUCCESS;
    }

    if (ret) {
        return ret;
    }
    /* Match the indent used by the prior json-c JSON_C_TO_STRING_PRETTY
     * (4 spaces). Tests parse the JSON and assert on values, not bytes,
     * so other format deltas (slash escaping, Unicode) are accepted. */
    return ret_str_value(rnp::json::dump_pretty(features).c_str(), result);
}
FFI_GUARD

static bool
get_feature_sec_value(
  rnp_ffi_t ffi, const char *stype, const char *sname, rnp::FeatureType &type, int &value)
{
    /* Resolve by name only, without the backend-availability checks used by
     * str_to_*_alg(): security rules must be queryable (and removable) for
     * algorithms the current backend cannot use at all, e.g. everything the
     * FIPS provider prohibits. */
    /* check type */
    if (rnp::str_case_eq(stype, RNP_FEATURE_HASH_ALG)) {
        type = rnp::FeatureType::Hash;
        if (!sname) {
            value = PGP_HASH_UNKNOWN;
            return true;
        }
        int alg = alg_id_by_name(rnp::registry::AlgType::Hash, sname);
        if (alg < 0) {
            FFI_LOG(ffi, "Unknown hash algorithm: %s", sname);
            return false;
        }
        value = alg;
        return true;
    }

    if (rnp::str_case_eq(stype, RNP_FEATURE_SYMM_ALG)) {
        type = rnp::FeatureType::Cipher;
        if (!sname) {
            value = PGP_SA_UNKNOWN;
            return true;
        }
        int alg = alg_id_by_name(rnp::registry::AlgType::SymmetricCipher, sname);
        if (alg < 0) {
            FFI_LOG(ffi, "Unknown cipher: %s", sname);
            return false;
        }
        value = alg;
        return true;
    }

    if (rnp::str_case_eq(stype, RNP_FEATURE_PK_ALG)) {
        type = rnp::FeatureType::PublicKey;
        if (!sname) {
            value = PGP_PKA_NOTHING;
            return true;
        }
        int alg = pk_alg_id_by_name(sname);
        if (alg < 0) {
            FFI_LOG(ffi, "Unknown public key algorithm: %s", sname);
            return false;
        }
        value = alg;
        return true;
    }

    FFI_LOG(ffi, "Unsupported feature type: %s", stype);
    return false;
}

static bool
get_feature_sec_level(rnp_ffi_t ffi, uint32_t flevel, rnp::SecurityLevel &level)
{
    switch (flevel) {
    case RNP_SECURITY_PROHIBITED:
        level = rnp::SecurityLevel::Disabled;
        break;
    case RNP_SECURITY_INSECURE:
        level = rnp::SecurityLevel::Insecure;
        break;
    case RNP_SECURITY_DEFAULT:
        level = rnp::SecurityLevel::Default;
        break;
    default:
        FFI_LOG(ffi, "Invalid security level : %" PRIu32, flevel);
        return false;
    }
    return true;
}

static bool
get_runtime_security_origin(uint32_t value, rnp::RuleOrigin &origin)
{
    switch (value) {
    case RNP_SECURITY_ORIGIN_ENVIRONMENT:
        origin = rnp::RuleOrigin::Environment;
        return true;
    case RNP_SECURITY_ORIGIN_ADMIN_SET:
        origin = rnp::RuleOrigin::AdminSet;
        return true;
    case RNP_SECURITY_ORIGIN_POLICY_FILE:
        origin = rnp::RuleOrigin::PolicyFile;
        return true;
    case RNP_SECURITY_ORIGIN_SYSTEM:
        origin = rnp::RuleOrigin::System;
        return true;
    default:
        return false;
    }
}

static rnp_result_t
add_security_rule_internal(rnp_ffi_t       ffi,
                           const char *    type,
                           const char *    name,
                           uint32_t        flags,
                           uint64_t        from,
                           uint32_t        level,
                           rnp::RuleOrigin origin,
                           const char *    source)
{
    if (!ffi || !type || !name) {
        return RNP_ERROR_NULL_POINTER;
    }
    /* convert values */
    rnp::FeatureType   ftype;
    int                fvalue;
    rnp::SecurityLevel sec_level;
    if (!get_feature_sec_value(ffi, type, name, ftype, fvalue) ||
        !get_feature_sec_level(ffi, level, sec_level)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* check flags */
    bool rule_override = extract_flag(flags, RNP_SECURITY_OVERRIDE);
    std::vector<rnp::SecurityAction> actions;
    if (extract_flag(flags, RNP_SECURITY_VERIFY_KEY)) {
        actions.push_back(rnp::SecurityAction::VerifyKey);
    }
    if (extract_flag(flags, RNP_SECURITY_VERIFY_DATA)) {
        actions.push_back(rnp::SecurityAction::VerifyData);
    }
    if (extract_flag(flags, RNP_SECURITY_SIGN_KEY)) {
        actions.push_back(rnp::SecurityAction::SignKey);
    }
    if (extract_flag(flags, RNP_SECURITY_SIGN_DATA)) {
        actions.push_back(rnp::SecurityAction::SignData);
    }
    if (extract_flag(flags, RNP_SECURITY_ENCRYPT)) {
        actions.push_back(rnp::SecurityAction::Encrypt);
    }
    if (extract_flag(flags, RNP_SECURITY_DECRYPT)) {
        actions.push_back(rnp::SecurityAction::Decrypt);
    }
    if (extract_flag(flags, RNP_SECURITY_GENERATE_KEY)) {
        actions.push_back(rnp::SecurityAction::GenerateKey);
    }
    if (flags) {
        FFI_LOG(ffi, "Unknown flags: %" PRIu32, flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* add rule */
    rnp::SecurityRule newrule(ftype, fvalue, sec_level, from);
    newrule.override = rule_override;
    newrule.origin = origin;
    if (source) {
        newrule.source = source;
    }
    /* Add rule for any action */
    if (actions.empty()) {
        ffi->profile().add_rule(newrule);
        return RNP_SUCCESS;
    }
    /* Add rule for each specified action */
    for (auto action : actions) {
        newrule.action = action;
        ffi->profile().add_rule(newrule);
    }
    return RNP_SUCCESS;
}

rnp_result_t
rnp_add_security_rule(rnp_ffi_t   ffi,
                      const char *type,
                      const char *name,
                      uint32_t    flags,
                      uint64_t    from,
                      uint32_t    level)
try {
    return add_security_rule_internal(
      ffi, type, name, flags, from, level, rnp::RuleOrigin::AdminSet, "rnp_add_security_rule");
}
FFI_GUARD

rnp_result_t
rnp_add_security_rule_with_origin(rnp_ffi_t   ffi,
                                  const char *type,
                                  const char *name,
                                  uint32_t    flags,
                                  uint64_t    from,
                                  uint32_t    level,
                                  uint32_t    origin,
                                  const char *source)
try {
    if (!ffi || !type || !name) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::RuleOrigin rule_origin;
    if (!get_runtime_security_origin(origin, rule_origin)) {
        FFI_LOG(ffi, "Invalid security rule origin: %" PRIu32, origin);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return add_security_rule_internal(
      ffi, type, name, flags, from, level, rule_origin, source);
}
FFI_GUARD

static rnp::SecurityAction
get_security_action(uint32_t flags)
{
    if (flags & RNP_SECURITY_VERIFY_KEY) {
        return rnp::SecurityAction::VerifyKey;
    }
    if (flags & RNP_SECURITY_VERIFY_DATA) {
        return rnp::SecurityAction::VerifyData;
    }
    if (flags & RNP_SECURITY_SIGN_KEY) {
        return rnp::SecurityAction::SignKey;
    }
    if (flags & RNP_SECURITY_SIGN_DATA) {
        return rnp::SecurityAction::SignData;
    }
    if (flags & RNP_SECURITY_ENCRYPT) {
        return rnp::SecurityAction::Encrypt;
    }
    if (flags & RNP_SECURITY_DECRYPT) {
        return rnp::SecurityAction::Decrypt;
    }
    if (flags & RNP_SECURITY_GENERATE_KEY) {
        return rnp::SecurityAction::GenerateKey;
    }
    return rnp::SecurityAction::Any;
}

static uint32_t
security_action_flag(rnp::SecurityAction action) noexcept
{
    switch (action) {
    case rnp::SecurityAction::VerifyKey:
        return RNP_SECURITY_VERIFY_KEY;
    case rnp::SecurityAction::VerifyData:
        return RNP_SECURITY_VERIFY_DATA;
    case rnp::SecurityAction::SignKey:
        return RNP_SECURITY_SIGN_KEY;
    case rnp::SecurityAction::SignData:
        return RNP_SECURITY_SIGN_DATA;
    case rnp::SecurityAction::Encrypt:
        return RNP_SECURITY_ENCRYPT;
    case rnp::SecurityAction::Decrypt:
        return RNP_SECURITY_DECRYPT;
    case rnp::SecurityAction::GenerateKey:
        return RNP_SECURITY_GENERATE_KEY;
    default:
        return 0;
    }
}

static const char *
security_feature_type_type_str(rnp::FeatureType type) noexcept
{
    switch (type) {
    case rnp::FeatureType::Hash:
        return "hash";
    case rnp::FeatureType::Cipher:
        return "symmetric";
    case rnp::FeatureType::PublicKey:
        return "public-key";
    case rnp::FeatureType::S2k:
        return "s2k";
    case rnp::FeatureType::Integrity:
        return "integrity";
    case rnp::FeatureType::Aead:
        return "aead";
    case rnp::FeatureType::Any:
        return "any";
    }
    return "unknown";
}

static const char *
security_feature_algorithm_name(rnp::FeatureType type, int feature) noexcept
{
    const char *name = NULL;
    switch (type) {
    case rnp::FeatureType::Hash:
        name = alg_name_by_id(rnp::registry::AlgType::Hash, feature);
        break;
    case rnp::FeatureType::Cipher:
        name = alg_name_by_id(rnp::registry::AlgType::SymmetricCipher, feature);
        break;
    case rnp::FeatureType::PublicKey:
        name = pk_alg_name_by_id(feature);
        break;
    case rnp::FeatureType::Aead:
        name = alg_name_by_id(rnp::registry::AlgType::Aead, feature);
        break;
    default:
        break;
    }
    return name ? name : "unknown";
}

static uint32_t
security_verdict_code(rnp::SecurityVerdict verdict) noexcept
{
    switch (verdict) {
    case rnp::SecurityVerdict::Allow:
        return RNP_SECURITY_VERDICT_ALLOW;
    case rnp::SecurityVerdict::Warn:
        return RNP_SECURITY_VERDICT_WARN;
    case rnp::SecurityVerdict::Deny:
        return RNP_SECURITY_VERDICT_DENY;
    }
    return RNP_SECURITY_VERDICT_DENY;
}

rnp_result_t
rnp_get_security_rule(rnp_ffi_t   ffi,
                      const char *type,
                      const char *name,
                      uint64_t    time,
                      uint32_t *  flags,
                      uint64_t *  from,
                      uint32_t *  level)
try {
    if (!ffi || !type || !name || !level) {
        return RNP_ERROR_NULL_POINTER;
    }
    /* convert values */
    rnp::FeatureType ftype;
    int              fvalue;
    if (!get_feature_sec_value(ffi, type, name, ftype, fvalue)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* init default rule */
    rnp::SecurityRule rule(ftype, fvalue, ffi->profile().def_level());
    /* Only a single action may be requested for lookup */
    if (flags) {
        uint32_t action_flags =
          *flags & (RNP_SECURITY_VERIFY_KEY | RNP_SECURITY_VERIFY_DATA |
                    RNP_SECURITY_SIGN_KEY | RNP_SECURITY_SIGN_DATA | RNP_SECURITY_ENCRYPT |
                    RNP_SECURITY_DECRYPT | RNP_SECURITY_GENERATE_KEY);
        if (action_flags && (action_flags & (action_flags - 1))) {
            FFI_LOG(ffi, "Only one action flag may be specified");
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    /* Check whether limited usage is requested */
    auto action = get_security_action(flags ? *flags : 0);
    /* check whether rule exists */
    if (ffi->profile().has_rule(ftype, fvalue, time, action)) {
        rule = ffi->profile().get_rule(ftype, fvalue, time, action);
    }
    /* fill the results */
    if (flags) {
        *flags = rule.override ? RNP_SECURITY_OVERRIDE : 0;
        *flags |= security_action_flag(rule.action);
    }
    if (from) {
        *from = rule.from;
    }
    switch (rule.level) {
    case rnp::SecurityLevel::Disabled:
        *level = RNP_SECURITY_PROHIBITED;
        break;
    case rnp::SecurityLevel::Insecure:
        *level = RNP_SECURITY_INSECURE;
        break;
    case rnp::SecurityLevel::Default:
        *level = RNP_SECURITY_DEFAULT;
        break;
    default:
        /* LCOV_EXCL_START */
        FFI_LOG(ffi, "Invalid security level.");
        return RNP_ERROR_BAD_STATE;
        /* LCOV_EXCL_END */
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_remove_security_rule(rnp_ffi_t   ffi,
                         const char *type,
                         const char *name,
                         uint32_t    level,
                         uint32_t    flags,
                         uint64_t    from,
                         size_t *    removed)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    /* check flags */
    bool remove_all = extract_flag(flags, RNP_SECURITY_REMOVE_ALL);
    bool rule_override = extract_flag(flags, RNP_SECURITY_OVERRIDE);
    std::vector<rnp::SecurityAction> actions;
    if (extract_flag(flags, RNP_SECURITY_VERIFY_KEY)) {
        actions.push_back(rnp::SecurityAction::VerifyKey);
    }
    if (extract_flag(flags, RNP_SECURITY_VERIFY_DATA)) {
        actions.push_back(rnp::SecurityAction::VerifyData);
    }
    if (extract_flag(flags, RNP_SECURITY_SIGN_KEY)) {
        actions.push_back(rnp::SecurityAction::SignKey);
    }
    if (extract_flag(flags, RNP_SECURITY_SIGN_DATA)) {
        actions.push_back(rnp::SecurityAction::SignData);
    }
    if (extract_flag(flags, RNP_SECURITY_ENCRYPT)) {
        actions.push_back(rnp::SecurityAction::Encrypt);
    }
    if (extract_flag(flags, RNP_SECURITY_DECRYPT)) {
        actions.push_back(rnp::SecurityAction::Decrypt);
    }
    if (extract_flag(flags, RNP_SECURITY_GENERATE_KEY)) {
        actions.push_back(rnp::SecurityAction::GenerateKey);
    }
    if (flags) {
        FFI_LOG(ffi, "Unknown flags: %" PRIu32, flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* remove all rules */
    size_t rules = ffi->profile().size();
    if (!type) {
        ffi->profile().clear_rules();
        goto success;
    }
    rnp::FeatureType   ftype;
    int                fvalue;
    rnp::SecurityLevel flevel;
    if (!get_feature_sec_value(ffi, type, name, ftype, fvalue) ||
        !get_feature_sec_level(ffi, level, flevel)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* remove all rules for the specified type */
    if (!name) {
        ffi->profile().clear_rules(ftype);
        goto success;
    }
    if (remove_all) {
        /* remove all rules for the specified type and name */
        ffi->profile().clear_rules(ftype, fvalue);
    } else if (actions.empty()) {
        /* remove specific rule for any action */
        rnp::SecurityRule rule(ftype, fvalue, flevel, from, rnp::SecurityAction::Any);
        rule.override = rule_override;
        ffi->profile().del_rule(rule);
    } else {
        /* remove specific rule for each requested action */
        for (auto action : actions) {
            rnp::SecurityRule rule(ftype, fvalue, flevel, from, action);
            rule.override = rule_override;
            ffi->profile().del_rule(rule);
        }
    }
success:
    if (removed) {
        *removed = rules - ffi->profile().size();
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_get_security_rule_count(rnp_ffi_t ffi, size_t *count)
try {
    if (!ffi || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    *count = ffi->profile().rules().size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_get_security_rule_at(rnp_ffi_t ffi,
                         size_t    idx,
                         char **   type,
                         char **   name,
                         uint32_t *level,
                         uint64_t *from,
                         uint32_t *flags)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    const auto &rules = ffi->profile().rules();
    if (idx >= rules.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const auto &rule = rules[idx];

    /* Feature type -> documented short string (see rnp_get_security_rule_at). */
    if (type) {
        rnp_result_t ret = ret_str_value(security_feature_type_type_str(rule.type), type);
        if (ret) {
            return ret;
        }
    }

    /* Feature int → name string */
    const char *alg_name = security_feature_algorithm_name(rule.type, rule.feature);
    if (name) {
        rnp_result_t ret = ret_str_value(alg_name, name);
        if (ret) {
            return ret;
        }
    }

    /* Security level */
    if (level) {
        switch (rule.level) {
        case rnp::SecurityLevel::Disabled:
            *level = RNP_SECURITY_PROHIBITED;
            break;
        case rnp::SecurityLevel::Insecure:
            *level = RNP_SECURITY_INSECURE;
            break;
        default:
            *level = RNP_SECURITY_DEFAULT;
            break;
        }
    }

    if (from) {
        *from = rule.from;
    }

    if (flags) {
        *flags = 0;
        if (rule.override) {
            *flags |= RNP_SECURITY_OVERRIDE;
        }
        *flags |= security_action_flag(rule.action);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

static rnp_result_t
set_security_preset_internal(rnp_ffi_t       ffi,
                             uint32_t        preset,
                             rnp::RuleOrigin origin,
                             const char *    source)
{
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::SecurityPreset value;
    switch (preset) {
    case RNP_SECURITY_PRESET_CLASSICAL:
        value = rnp::SecurityPreset::Classical;
        break;
    case RNP_SECURITY_PRESET_HYBRID:
        value = rnp::SecurityPreset::Hybrid;
        break;
    case RNP_SECURITY_PRESET_PQ_ONLY:
        value = rnp::SecurityPreset::PqOnly;
        break;
    default:
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return ffi->profile().set_preset(value, origin, source) ? RNP_SUCCESS :
                                                              RNP_ERROR_BAD_PARAMETERS;
}

rnp_result_t
rnp_ffi_set_security_preset(rnp_ffi_t ffi, uint32_t preset)
try {
    return set_security_preset_internal(
      ffi, preset, rnp::RuleOrigin::AdminSet, "rnp_ffi_set_security_preset");
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_security_preset_with_origin(rnp_ffi_t   ffi,
                                        uint32_t    preset,
                                        uint32_t    origin,
                                        const char *source)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::RuleOrigin rule_origin;
    if (!get_runtime_security_origin(origin, rule_origin)) {
        FFI_LOG(ffi, "Invalid security rule origin: %" PRIu32, origin);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return set_security_preset_internal(ffi, preset, rule_origin, source);
}
FFI_GUARD

rnp_result_t
rnp_get_security_rule_origin_at(rnp_ffi_t ffi, size_t idx, char **origin, char **source)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    const auto &rules = ffi->profile().rules();
    if (idx >= rules.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const auto &rule = rules[idx];
    if (origin) {
        rnp_result_t ret = ret_str_value(rnp::rule_origin_name(rule.origin), origin);
        if (ret) {
            return ret;
        }
    }
    if (source) {
        rnp_result_t ret = ret_str_value(rule.source.c_str(), source);
        if (ret) {
            return ret;
        }
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_load_security_policy_file(rnp_ffi_t ffi, const char *path, char **error)
try {
    if (error) {
        *error = NULL;
    }
    if (!ffi || !path) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::ParsedSecurityPolicy parsed;
    std::string               err;
    rnp_result_t              ret =
      rnp::load_security_policy_file(path, rnp::RuleOrigin::PolicyFile, parsed, err);
    if (ret) {
        FFI_LOG(ffi, "%s", err.c_str());
        if (error) {
            if (ret_str_value(err.c_str(), error)) {
                *error = NULL;
            }
        }
        return ret;
    }
    rnp::apply_parsed_security_policy(ffi->profile(), parsed);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_get_last_security_policy_error(char **error)
try {
    if (!error) {
        return RNP_ERROR_NULL_POINTER;
    }
    *error = NULL;
    return ret_str_value(rnp::last_security_policy_error().c_str(), error);
}
FFI_GUARD

rnp_result_t
rnp_explain_security_policy(
  rnp_ffi_t ffi, const char *operation, const char *algorithm, char **report, char **error)
try {
    if (report) {
        *report = NULL;
    }
    if (error) {
        *error = NULL;
    }
    if (!ffi || !operation || !report) {
        return RNP_ERROR_NULL_POINTER;
    }
    std::string out;
    std::string err;
    if (!rnp::explain_security_policy(ffi->profile(),
                                      ffi->context.time(),
                                      operation,
                                      algorithm ? algorithm : "",
                                      out,
                                      err)) {
        FFI_LOG(ffi, "%s", err.c_str());
        if (error) {
            if (ret_str_value(err.c_str(), error)) {
                *error = NULL;
            }
        }
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return ret_str_value(out.c_str(), report);
}
FFI_GUARD

rnp_result_t
rnp_get_security_decision_count(rnp_ffi_t ffi, size_t *count)
try {
    if (!ffi || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    *count = ffi->profile().decisions().size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_get_security_decision_at(rnp_ffi_t ffi,
                             size_t    idx,
                             char **   operation,
                             char **   type,
                             char **   algorithm,
                             uint32_t *level,
                             uint64_t *from,
                             uint32_t *flags,
                             char **   origin,
                             char **   source)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    const auto &decisions = ffi->profile().decisions();
    if (idx >= decisions.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const auto &decision = decisions[idx];
    if (operation) {
        rnp_result_t ret =
          ret_str_value(rnp::security_action_name(decision.action), operation);
        if (ret) {
            return ret;
        }
    }
    if (type) {
        rnp_result_t ret = ret_str_value(security_feature_type_type_str(decision.type), type);
        if (ret) {
            return ret;
        }
    }
    if (algorithm) {
        const char *alg_name =
          security_feature_algorithm_name(decision.type, decision.feature);
        rnp_result_t ret = ret_str_value(alg_name, algorithm);
        if (ret) {
            return ret;
        }
    }
    if (level) {
        switch (decision.level) {
        case rnp::SecurityLevel::Disabled:
            *level = RNP_SECURITY_PROHIBITED;
            break;
        case rnp::SecurityLevel::Insecure:
            *level = RNP_SECURITY_INSECURE;
            break;
        default:
            *level = RNP_SECURITY_DEFAULT;
            break;
        }
    }
    if (from) {
        *from = decision.matched ? decision.rule_from : 0;
    }
    if (flags) {
        uint32_t value = 0;
        if (decision.matched) {
            if (decision.override) {
                value |= RNP_SECURITY_OVERRIDE;
            }
            value |= security_action_flag(decision.rule_action);
        }
        *flags = value;
    }
    if (origin) {
        const char * name = decision.matched ? rnp::rule_origin_name(decision.origin) : "none";
        rnp_result_t ret = ret_str_value(name, origin);
        if (ret) {
            return ret;
        }
    }
    if (source) {
        rnp_result_t ret =
          ret_str_value(decision.matched ? decision.source.c_str() : "", source);
        if (ret) {
            return ret;
        }
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_get_security_rule_verdict_at(rnp_ffi_t ffi, size_t idx, uint32_t *verdict)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    const auto &rules = ffi->profile().rules();
    if (idx >= rules.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (verdict) {
        *verdict = security_verdict_code(rules[idx].verdict);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_get_security_decision_verdict_at(rnp_ffi_t ffi, size_t idx, uint32_t *verdict)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    const auto &decisions = ffi->profile().decisions();
    if (idx >= decisions.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (verdict) {
        *verdict = security_verdict_code(decisions[idx].verdict);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

static bool
build_security_subject(const rnp_security_subject_t *desc,
                       rnp::SecuritySubject &        subject,
                       std::string &                 error)
{
    if (!desc) {
        error = "subject descriptor is NULL";
        return false;
    }
    subject = rnp::SecuritySubject();
    rnp::FeatureType declared_type = rnp::FeatureType::Any;
    bool             has_type = false;
    if (desc->type) {
        if (!rnp::parse_feature_type(desc->type, declared_type)) {
            error = std::string("unknown subject type '") + desc->type + "'";
            return false;
        }
        has_type = true;
    }
    if (desc->algorithm) {
        std::string          canonical;
        rnp::SecuritySubject resolved;
        if (!rnp::resolve_policy_subject_algorithm(desc->algorithm, resolved, canonical)) {
            error = std::string("unknown algorithm '") + desc->algorithm + "'";
            return false;
        }
        if (has_type && (declared_type != rnp::FeatureType::Any) &&
            (declared_type != resolved.type)) {
            error = std::string("type '") + desc->type + "' does not match algorithm '" +
                    desc->algorithm + "'";
            return false;
        }
        subject.type =
          has_type && (declared_type != rnp::FeatureType::Any) ? declared_type : resolved.type;
        subject.feature = resolved.feature;
        subject.algorithm_name = resolved.algorithm_name;
    } else if (has_type) {
        subject.type = declared_type;
    }
    if (desc->operation) {
        rnp::SecurityAction action;
        std::string         canonical;
        if (!rnp::parse_policy_operation(desc->operation, action, canonical)) {
            error = std::string("unknown operation '") + desc->operation + "'";
            return false;
        }
        subject.action = action;
    }
    if (desc->curve) {
        int curve = 0;
        if (!rnp::parse_policy_curve_name(desc->curve, curve)) {
            error = std::string("unknown curve '") + desc->curve + "'";
            return false;
        }
        subject.curve = static_cast<int16_t>(curve);
    }
    if (desc->usage) {
        if (!rnp::parse_security_usage(desc->usage, subject.usage)) {
            error = std::string("unknown usage '") + desc->usage + "'";
            return false;
        }
    }
    if (desc->key_usage) {
        if (!rnp::parse_key_usage(desc->key_usage, subject.key_usage)) {
            error = std::string("unknown key_usage '") + desc->key_usage + "'";
            return false;
        }
    }
    if (desc->integrity) {
        if (!rnp::parse_integrity_mode(desc->integrity, subject.integrity) ||
            (subject.integrity == rnp::IntegrityMode::Any)) {
            error = std::string("unknown integrity mode '") + desc->integrity + "'";
            return false;
        }
    }
    if (desc->s2k_type) {
        int s2k = 0;
        if (!rnp::parse_s2k_type(desc->s2k_type, s2k)) {
            error = std::string("unknown s2k_type '") + desc->s2k_type + "'";
            return false;
        }
        subject.s2k_type = static_cast<uint8_t>(s2k);
    }
    subject.bits = desc->bits;
    subject.key_version = static_cast<uint8_t>(desc->version);
    subject.pqc_category = static_cast<uint8_t>(desc->pqc_category);
    subject.seipd_version = static_cast<uint8_t>(desc->seipd_version);
    subject.s2k_iterations = desc->s2k_iterations;
    subject.created = desc->created;
    if (desc->strength) {
        subject.strength = desc->strength;
        subject.strength_set = true;
    }
    if (desc->flags & RNP_SECURITY_SUBJECT_REVOCATION) {
        subject.revocation = true;
    }
    /* Infer the subject kind from the supplied facet when no type/algorithm
     * was named. */
    if ((subject.type == rnp::FeatureType::Any) && (subject.feature < 0)) {
        if (subject.integrity != rnp::IntegrityMode::Any) {
            subject.type = rnp::FeatureType::Integrity;
        } else if (subject.s2k_type != 0xFF) {
            subject.type = rnp::FeatureType::S2k;
        } else if (subject.curve || subject.bits || subject.key_version ||
                   (subject.key_usage != rnp::KeyUsage::Any) || subject.pqc_category) {
            subject.type = rnp::FeatureType::PublicKey;
        } else if (subject.usage != rnp::SecurityUsage::Any) {
            subject.type = rnp::FeatureType::Hash;
        }
    }
    return true;
}

rnp_result_t
rnp_load_security_policy_json(
  rnp_ffi_t ffi, const char *json, uint32_t origin, const char *source, char **error)
try {
    if (error) {
        *error = NULL;
    }
    if (!ffi || !json) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::RuleOrigin rule_origin;
    if (!get_runtime_security_origin(origin, rule_origin)) {
        FFI_LOG(ffi, "Invalid security rule origin: %" PRIu32, origin);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::ParsedSecurityPolicy parsed;
    std::string               err;
    rnp_result_t              ret = rnp::parse_security_policy_json(
      json, rule_origin, source ? source : "inline", parsed, err);
    if (ret) {
        FFI_LOG(ffi, "%s", err.c_str());
        if (error) {
            if (ret_str_value(err.c_str(), error)) {
                *error = NULL;
            }
        }
        return ret;
    }
    rnp::apply_parsed_security_policy(ffi->profile(), parsed);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_apply_security_profile(
  rnp_ffi_t ffi, const char *profile, uint32_t origin, const char *source, char **error)
try {
    if (error) {
        *error = NULL;
    }
    if (!ffi || !profile) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::RuleOrigin rule_origin;
    if (!get_runtime_security_origin(origin, rule_origin)) {
        FFI_LOG(ffi, "Invalid security rule origin: %" PRIu32, origin);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    std::string err;
    if (!ffi->profile().apply_named_policy(profile, rule_origin, source, err)) {
        FFI_LOG(ffi, "%s", err.c_str());
        if (error) {
            if (ret_str_value(err.c_str(), error)) {
                *error = NULL;
            }
        }
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_security_default_verdict(rnp_ffi_t ffi, uint32_t verdict)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    switch (verdict) {
    case RNP_SECURITY_VERDICT_ALLOW:
        ffi->profile().set_default_verdict(rnp::SecurityVerdict::Allow);
        break;
    case RNP_SECURITY_VERDICT_WARN:
        ffi->profile().set_default_verdict(rnp::SecurityVerdict::Warn);
        break;
    case RNP_SECURITY_VERDICT_DENY:
        ffi->profile().set_default_verdict(rnp::SecurityVerdict::Deny);
        break;
    default:
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_security_evaluation_time(rnp_ffi_t ffi, uint32_t mode)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    switch (mode) {
    case RNP_SECURITY_EVAL_TIME_OPERATION:
        ffi->profile().set_evaluation_time(rnp::SecurityEvaluationTime::OperationTime);
        break;
    case RNP_SECURITY_EVAL_TIME_CREATION:
        ffi->profile().set_evaluation_time(rnp::SecurityEvaluationTime::TrustedCreationTime);
        break;
    default:
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_security_evaluate_subject(rnp_ffi_t                     ffi,
                              const rnp_security_subject_t *subject_desc,
                              uint64_t                      time,
                              uint32_t *                    verdict,
                              uint32_t *                    level,
                              char **                       rule,
                              char **                       origin,
                              char **                       source)
try {
    if (!ffi || !subject_desc) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::SecuritySubject subject;
    std::string          error;
    if (!build_security_subject(subject_desc, subject, error)) {
        FFI_LOG(ffi, "%s", error.c_str());
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::normalize_security_subject(subject);
    uint64_t              at = time ? time : ffi->context.time();
    rnp::SecurityDecision decision = ffi->profile().check(subject, at);
    if (verdict) {
        *verdict = security_verdict_code(decision.verdict);
    }
    if (level) {
        switch (decision.level) {
        case rnp::SecurityLevel::Disabled:
            *level = RNP_SECURITY_PROHIBITED;
            break;
        case rnp::SecurityLevel::Insecure:
            *level = RNP_SECURITY_INSECURE;
            break;
        default:
            *level = RNP_SECURITY_DEFAULT;
            break;
        }
    }
    const rnp::SecurityRule *matched =
      decision.matched ? ffi->profile().find_rule(subject, at) : nullptr;
    if (rule) {
        std::string  text = matched ? rnp::security_rule_summary(*matched) : "";
        rnp_result_t ret = ret_str_value(text.c_str(), rule);
        if (ret) {
            return ret;
        }
    }
    if (origin) {
        rnp_result_t ret = ret_str_value(
          decision.matched ? rnp::rule_origin_name(decision.origin) : "none", origin);
        if (ret) {
            return ret;
        }
    }
    if (source) {
        rnp_result_t ret =
          ret_str_value(decision.matched ? decision.source.c_str() : "", source);
        if (ret) {
            return ret;
        }
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_explain_security_policy_subject(rnp_ffi_t                     ffi,
                                    const char *                  operation,
                                    const rnp_security_subject_t *subject_desc,
                                    char **                       report,
                                    char **                       error)
try {
    if (report) {
        *report = NULL;
    }
    if (error) {
        *error = NULL;
    }
    if (!ffi || !operation || !subject_desc || !report) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::SecuritySubject subject;
    std::string          err;
    if (!build_security_subject(subject_desc, subject, err)) {
        FFI_LOG(ffi, "%s", err.c_str());
        if (error) {
            if (ret_str_value(err.c_str(), error)) {
                *error = NULL;
            }
        }
        return RNP_ERROR_BAD_PARAMETERS;
    }
    std::string out;
    if (!rnp::explain_security_policy_subject(
          ffi->profile(), ffi->context.time(), operation, subject, out, err)) {
        FFI_LOG(ffi, "%s", err.c_str());
        if (error) {
            if (ret_str_value(err.c_str(), error)) {
                *error = NULL;
            }
        }
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return ret_str_value(out.c_str(), report);
}
FFI_GUARD

rnp_result_t
rnp_is_fips_mode_enabled(rnp_ffi_t ffi, size_t *enabled)
try {
    if (!ffi || !enabled) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(RNP_FIPS_MODE)
    *enabled = 1;
#else
    *enabled = 0;
#endif
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_get_fips_provider_status(size_t *provider_available, size_t *provider_active)
try {
    if (!provider_available || !provider_active) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto status = rnp::fips_provider_status();
    *provider_available = status.available ? 1 : 0;
    *provider_active = status.active ? 1 : 0;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_request_password(rnp_ffi_t ffi, rnp_key_handle_t key, const char *context, char **password)
try {
    if (!ffi || !password || !ffi->getpasscb) {
        return RNP_ERROR_NULL_POINTER;
    }

    rnp::secure_vector<char> pass(MAX_PASSWORD_LENGTH, '\0');
    bool                     req_res =
      ffi->getpasscb(ffi, ffi->getpasscb_ctx, key, context, pass.data(), pass.size());
    if (!req_res) {
        return RNP_ERROR_GENERIC;
    }
    size_t pass_len = strlen(pass.data()) + 1;
    *password = (char *) malloc(pass_len);
    if (!*password) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    memcpy(*password, pass.data(), pass_len);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_set_timestamp(rnp_ffi_t ffi, uint64_t time)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    ffi->context.set_time(time);
    return RNP_SUCCESS;
}
FFI_GUARD

static rnp_result_t
load_keys_from_input(rnp_ffi_t      ffi,
                     rnp_input_t    input,
                     rnp::KeyStore *store,
                     bool           skipbad,
                     bool           no_cache,
                     bool           rebuild_cache)
{
    rnp::KeyProvider        chained(rnp_key_provider_store, store);
    const rnp::KeyProvider *key_providers[] = {&chained, &ffi->key_provider, NULL};
    const rnp::KeyProvider  key_provider(rnp_key_provider_chained, key_providers);

    if (!input->src_directory.empty()) {
        // load the keys
        store->path = input->src_directory;
        if (!store->load(&key_provider, skipbad)) {
            return RNP_ERROR_BAD_FORMAT;
        }
        return RNP_SUCCESS;
    }

    const bool cache_allowed =
      !no_cache && !rnp::KeyStoreCache::disabled_by_env() && !input->path.empty() &&
      ((store->format == rnp::KeyFormat::GPG) || (store->format == rnp::KeyFormat::KBX));
    if (cache_allowed && !rebuild_cache) {
        bool validation_restored = false;
        if (rnp::KeyStoreCache::load(input->path, *store, &validation_restored)) {
            if (!validation_restored && !store->disable_validation) {
                /* The parsed keys were restored but their validation results are
                 * missing or stale (security profile, time horizon or validation
                 * section corruption). Validate now so the cache is rewritten for
                 * the current context and the next load can reuse it. */
                const uint64_t validation_time = store->secctx.time();
                for (auto &key : store->keys) {
                    store->ensure_validated(key);
                }
                store->defer_validation = false;
                (void) rnp::KeyStoreCache::save(input->path, *store, validation_time);
            }
            return RNP_SUCCESS;
        }
        store->clear();
        store->defer_validation = false;
    }

    // load the keys
    const uint64_t validation_time = store->secctx.time();
    if (!store->load(input->src, &key_provider, skipbad)) {
        return RNP_ERROR_BAD_FORMAT;
    }
    if (cache_allowed) {
        /* The validation cache horizon is computed relative to the time at
         * which validation began, so a transition during a long load cannot
         * produce a cache entry that outlives it. */
        (void) rnp::KeyStoreCache::save(input->path, *store, validation_time);
    }
    return RNP_SUCCESS;
}

static bool
key_needs_conversion(const rnp::Key *key, const rnp::KeyStore *store)
{
    auto key_format = key->format;
    auto store_format = store->format;
    /* rnp::Key->format is only ever GPG or G10.
     *
     * The key store, however, could have a format of KBX, GPG, or G10.
     * A KBX (and GPG) key store can only handle a rnp::Key with a format of GPG.
     * A G10 key store can only handle a rnp::Key with a format of G10.
     */
    // should never be the case
    assert(key_format != rnp::KeyFormat::KBX);
    // normalize the store format
    if (store_format == rnp::KeyFormat::KBX) {
        store_format = rnp::KeyFormat::GPG;
    }
    // from here, both the key and store formats can only be GPG or G10
    return key_format != store_format;
}

/* Copy preserved raw packets (from a permissive load) to the target key store.
 * Non-secret groups go to the public keyring, secret groups to the secret keyring. */
static void
copy_store_raw_packets(rnp::KeyStore &      dest,
                       const rnp::KeyStore &src,
                       bool                 public_keys,
                       bool                 secret_keys)
{
    for (const auto &rp : src.raw_packets) {
        if (rp.secret ? secret_keys : public_keys) {
            dest.raw_packets.push_back(rp);
        }
    }
}

static rnp_result_t
do_load_keys(rnp_ffi_t      ffi,
             rnp_input_t    input,
             rnp::KeyFormat format,
             key_type_t     key_type,
             bool           skipbad,
             bool           no_cache,
             bool           rebuild_cache)
{
    // create a temporary key store to hold the keys
    std::unique_ptr<rnp::KeyStore> tmp_store;
    try {
        tmp_store =
          std::unique_ptr<rnp::KeyStore>(new rnp::KeyStore("", ffi->context, format));
    } catch (const std::invalid_argument &e) {
        FFI_LOG(ffi, "Failed to create key store of format: %d", (int) format);
        return RNP_ERROR_BAD_PARAMETERS;
    }

    // load keys into our temporary store
    rnp_result_t tmpret =
      load_keys_from_input(ffi, input, tmp_store.get(), skipbad, no_cache, rebuild_cache);
    if (tmpret) {
        return tmpret;
    }

    /* Keys restored from the keyring cache are added without recomputing their status:
     * signature validation results restored from the validation cache are reused, and
     * the remaining status is computed lazily by the FFI accessors through
     * KeyStore::ensure_validated(). */
    struct DeferGuard {
        rnp::KeyStore *pub;
        rnp::KeyStore *sec;
        bool           pub_prev;
        bool           sec_prev;
        bool           changed;
        DeferGuard(rnp::KeyStore *p, rnp::KeyStore *s, bool defer)
            : pub(p), sec(s), pub_prev(p->defer_validation), sec_prev(s->defer_validation),
              changed(defer)
        {
            if (changed) {
                pub->defer_validation = true;
                sec->defer_validation = true;
            }
        }
        ~DeferGuard()
        {
            if (changed) {
                pub->defer_validation = pub_prev;
                sec->defer_validation = sec_prev;
            }
        }
    } defer_guard(ffi->pubring, ffi->secring, tmp_store->defer_validation);

    // go through all the loaded keys
    for (auto &key : tmp_store->keys) {
        // check that the key is the correct type and has not already been loaded
        // add secret key part if it is and we need it
        if (key.is_secret() && ((key_type == KEY_TYPE_SECRET) || (key_type == KEY_TYPE_ANY))) {
            if (key_needs_conversion(&key, ffi->secring)) {
                FFI_LOG(ffi, "This key format conversion is not yet supported");
                return RNP_ERROR_NOT_IMPLEMENTED;
            }

            if (!ffi->secring->add_key(key)) {
                FFI_LOG(ffi, "Failed to add secret key");
                return RNP_ERROR_GENERIC;
            }
        }

        // add public key part if needed
        if ((key.format == rnp::KeyFormat::G10) ||
            ((key_type != KEY_TYPE_ANY) && (key_type != KEY_TYPE_PUBLIC))) {
            continue;
        }

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
        /* Section 6 of the draft: a sequence containing persistent symmetric
         * keys must yield only the asymmetric keys when public keys are
         * extracted, so a persistent symmetric key is ignored here instead
         * of failing the whole load (it has no public representation). */
        if (key.alg() == PGP_PKA_PERSISTENT_SYMMETRIC) {
            FFI_LOG(ffi, "Ignoring persistent symmetric key for the public keyring");
            continue;
        }
#endif

        rnp::Key keycp;
        try {
            keycp = rnp::Key(key, true);
        } catch (const std::exception &e) {
            RNP_LOG("Failed to copy public key part: %s", e.what());
            return RNP_ERROR_GENERIC;
        }

        /* TODO: We could do this a few different ways. There isn't an obvious reason
         * to restrict what formats we load, so we don't necessarily need to require a
         * conversion just to load and use a G10 key when using GPG keyrings, for
         * example. We could just convert when saving.
         */

        if (key_needs_conversion(&key, ffi->pubring)) {
            FFI_LOG(ffi, "This key format conversion is not yet supported");
            return RNP_ERROR_NOT_IMPLEMENTED;
        }

        if (!ffi->pubring->add_key(keycp)) {
            FFI_LOG(ffi, "Failed to add public key");
            return RNP_ERROR_GENERIC;
        }
    }
    /* keep raw packets preserved during a permissive load */
    bool want_pub = (key_type == KEY_TYPE_PUBLIC) || (key_type == KEY_TYPE_ANY);
    bool want_sec = (key_type == KEY_TYPE_SECRET) || (key_type == KEY_TYPE_ANY);
    copy_store_raw_packets(*ffi->pubring, *tmp_store, want_pub, false);
    copy_store_raw_packets(*ffi->secring, *tmp_store, false, want_sec);
    // success, even if we didn't actually load any
    return RNP_SUCCESS;
}

rnp_result_t
rnp_load_keys(rnp_ffi_t ffi, const char *format, rnp_input_t input, uint32_t flags)
try {
    // checks
    if (!ffi || !format || !input) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::ffi::LoadKeysRequest request;
    rnp_result_t              ret = rnp::ffi::load_keys_request(ffi, format, flags, request);
    if (ret) {
        return ret;
    }
    return do_load_keys(ffi,
                        input,
                        request.format,
                        request.key_type,
                        request.permissive,
                        request.no_cache,
                        request.rebuild_cache);
}
FFI_GUARD

rnp_result_t
rnp_unload_keys(rnp_ffi_t ffi, uint32_t flags)
try {
    if (!ffi) {
        return RNP_ERROR_NULL_POINTER;
    }

    if (flags & ~(RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (flags & RNP_KEY_UNLOAD_PUBLIC) {
        ffi->pubring->clear();
    }
    if (flags & RNP_KEY_UNLOAD_SECRET) {
        ffi->secring->clear();
    }

    return RNP_SUCCESS;
}
FFI_GUARD

static rnp_result_t
rnp_input_dearmor_if_needed(rnp_input_t input, bool noheaders = false)
{
    if (!input) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!input->src_directory.empty()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    bool require_armor = false;
    /* check whether we already have armored stream */
    if (input->src.type == PGP_STREAM_ARMORED) {
        if (!input->src.eof()) {
            /* be ready for the case of damaged armoring */
            return input->src.error() ? RNP_ERROR_READ : RNP_SUCCESS;
        }
        /* eof - probably next we have another armored message */
        input->src.close();
        rnp_input_st *base = (rnp_input_st *) input->app_ctx;
        *input = std::move(*base);
        delete base;
        /* we should not mix armored data with binary */
        require_armor = true;
        /* skip spaces before the next armored block or EOF */
        input->src.skip_chars("\r\n \t");
    }
    if (input->src.eof()) {
        return RNP_ERROR_EOF;
    }
    /* check whether input is armored only if base64 is not forced */
    if (!noheaders && !input->src.is_armored()) {
        return require_armor ? RNP_ERROR_BAD_FORMAT : RNP_SUCCESS;
    }

    /* Store original input in app_ctx and replace src/app_ctx with armored data */
    rnp_input_t app_ctx = new rnp_input_st();
    *app_ctx = std::move(*input);

    rnp_result_t ret = init_armored_src(&input->src, &app_ctx->src, noheaders);
    if (ret) {
        /* original src may be changed during init_armored_src call, so copy it back */
        *input = std::move(*app_ctx);
        delete app_ctx;
        return ret;
    }
    input->app_ctx = app_ctx;
    return RNP_SUCCESS;
}

static const char *
key_status_to_str(pgp_key_import_status_t status)
{
    if (status == PGP_KEY_IMPORT_STATUS_UNKNOWN) {
        return "none";
    }
    return id_str_pair::lookup(key_import_status_map, status, "none");
}

static rnp_result_t
add_key_status(nlohmann::ordered_json &keys,
               const rnp::Key *        key,
               pgp_key_import_status_t pub,
               pgp_key_import_status_t sec)
{
    nlohmann::ordered_json jsokey = nlohmann::ordered_json::object();

    if (!rnp::json::add(jsokey, "public", key_status_to_str(pub)) ||
        !rnp::json::add(jsokey, "secret", key_status_to_str(sec)) ||
        !rnp::json::add(jsokey, "fingerprint", key->fp()) ||
        !rnp::json::array_add(keys, jsokey)) {
        /* LCOV_EXCL_START */
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }

    return RNP_SUCCESS;
}

static rnp_result_t
add_import_error(nlohmann::ordered_json &errors, const pgp_key_parse_error_t &error)
{
    nlohmann::ordered_json jsoerr = nlohmann::ordered_json::object();
    if (!rnp::json::add(jsoerr, "offset", error.offset) ||
        !rnp::json::add(jsoerr, "tag", (int) error.tag) ||
        !rnp::json::add(jsoerr, "type", pgp::packet_name(error.tag)) ||
        !rnp::json::add(jsoerr, "error", rnp_result_to_string(error.code))) {
        /* LCOV_EXCL_START */
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }
    if (error.fingerprint.size() &&
        !rnp::json::add(jsoerr, "fingerprint", error.fingerprint)) {
        /* LCOV_EXCL_START */
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }
    return rnp::json::array_add(errors, jsoerr) ? RNP_SUCCESS : RNP_ERROR_OUT_OF_MEMORY;
}

rnp_result_t
rnp_import_keys(rnp_ffi_t ffi, rnp_input_t input, uint32_t flags, char **results)
try {
    if (!ffi || !input) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::ffi::ImportKeysRequest request;
    rnp_result_t                ret = rnp::ffi::import_keys_request(ffi, flags, request);
    if (ret) {
        return ret;
    }
    bool pub = request.public_keys;
    bool sec = request.secret_keys;

    rnp::KeyStore tmp_store("", ffi->context);

    /* check whether input is base64 */
    if (request.base64 && input->src.is_base64()) {
        ret = rnp_input_dearmor_if_needed(input, true);
        if (ret) {
            return ret;
        }
    }

    // load keys to temporary keystore.
    if (request.single) {
        /* we need to init and handle dearmor on this layer since it may be used for the next
         * keys import */
        ret = rnp_input_dearmor_if_needed(input);
        if (ret == RNP_ERROR_EOF) {
            return ret;
        }
        if (ret) {
            FFI_LOG(ffi, "Failed to init/check dearmor.");
            return ret;
        }
        ret = tmp_store.load_pgp_key(input->src, request.permissive);
        if (ret) {
            return ret;
        }
    } else {
        ret = tmp_store.load_pgp(input->src, request.permissive);
        if (ret) {
            return ret;
        }
    }

    rnp::ffi::ImportKeysResult importres;
    importres.errors = tmp_store.load_errors;

    // import keys to the main keystore.
    for (auto &key : tmp_store.keys) {
        pgp_key_import_status_t pub_status = PGP_KEY_IMPORT_STATUS_UNKNOWN;
        pgp_key_import_status_t sec_status = PGP_KEY_IMPORT_STATUS_UNKNOWN;
        if (!pub && key.is_public()) {
            continue;
        }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
        /* A persistent symmetric key has no public representation: a Transferable
         * Public Key must not contain it (draft-ietf-openpgp-persistent-symmetric-keys,
         * section 6), so it is imported to the secret keyring only. */
        const bool is_psk = key.alg() == PGP_PKA_PERSISTENT_SYMMETRIC;
#endif
        // if we got here then we add public key itself or public part of the secret key
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
        if (!is_psk)
#endif
            if (!ffi->pubring->import_key(key, true, &pub_status)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
        // import secret key part if available and requested
        if (sec && key.is_secret()) {
            if (!ffi->secring->import_key(key, false, &sec_status)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            // add uids, certifications and other stuff from the public key if any
            auto *expub = ffi->pubring->get_key(key.fp());
            if (expub && !ffi->secring->import_key(*expub, true)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
        } else if (pub_status != PGP_KEY_IMPORT_STATUS_UNCHANGED) {
            // public key was new or updated: sync into secring if a secret key exists there
            auto *expub = ffi->pubring->get_key(key.fp());
            if (expub && ffi->secring->get_key(key.fp())) {
                if (!ffi->secring->import_key(*expub, true)) {
                    return RNP_ERROR_BAD_PARAMETERS;
                }
            }
        }
        importres.add(&key, pub_status, sec_status);
    }
    /* keep raw packets preserved during a permissive load */
    copy_store_raw_packets(*ffi->pubring, tmp_store, pub || sec, false);
    copy_store_raw_packets(*ffi->secring, tmp_store, false, sec);
    if (!results) {
        return RNP_SUCCESS;
    }
    nlohmann::ordered_json jsores = nlohmann::ordered_json::object();
    jsores["keys"] = nlohmann::ordered_json::array();
    nlohmann::ordered_json &jsokeys = jsores["keys"];
    for (const auto &status : importres.keys) {
        rnp_result_t tmpret = add_key_status(jsokeys, status.key, status.pub, status.sec);
        if (tmpret) {
            return tmpret;
        }
    }
    jsores["errors"] = nlohmann::ordered_json::array();
    nlohmann::ordered_json &jsoerrors = jsores["errors"];
    for (const auto &error : importres.errors) {
        rnp_result_t tmpret = add_import_error(jsoerrors, error);
        if (tmpret) {
            return tmpret;
        }
    }
    return ret_str_value(rnp::json::dump_pretty(jsores).c_str(), results);
}
FFI_GUARD

static const char *
sig_status_to_str(pgp_sig_import_status_t status)
{
    if (status == PGP_SIG_IMPORT_STATUS_UNKNOWN) {
        return "none";
    }
    return id_str_pair::lookup(sig_import_status_map, status, "none");
}

static rnp_result_t
add_sig_status(nlohmann::ordered_json &sigs,
               const rnp::Key *        signer,
               pgp_sig_import_status_t pub,
               pgp_sig_import_status_t sec)
{
    nlohmann::ordered_json jsosig = nlohmann::ordered_json::object();

    if (!rnp::json::add(jsosig, "public", sig_status_to_str(pub)) ||
        !rnp::json::add(jsosig, "secret", sig_status_to_str(sec))) {
        /* LCOV_EXCL_START */
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }

    if (signer && !rnp::json::add(jsosig, "signer fingerprint", signer->fp())) {
        /* LCOV_EXCL_START */
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }

    if (!rnp::json::array_add(sigs, jsosig)) {
        /* LCOV_EXCL_START */
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }

    return RNP_SUCCESS;
}

rnp_result_t
rnp_import_signatures(rnp_ffi_t ffi, rnp_input_t input, uint32_t flags, char **results)
try {
    if (!ffi || !input) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::ffi::ImportSignaturesRequest request;
    rnp_result_t ret = rnp::ffi::import_signatures_request(ffi, flags, request);
    if (ret) {
        return ret;
    }

    pgp::pkt::Signatures sigs;
    rnp_result_t         sigret = process_pgp_signatures(input->src, sigs);
    if (sigret) {
        FFI_LOG(ffi, "failed to parse signature(s)");
        return sigret;
    }

    rnp::ffi::ImportSignaturesResult importres;
    for (auto &sig : sigs) {
        pgp_sig_import_status_t pub_status = PGP_SIG_IMPORT_STATUS_UNKNOWN;
        pgp_sig_import_status_t sec_status = PGP_SIG_IMPORT_STATUS_UNKNOWN;
        auto *                  pkey = ffi->pubring->import_signature(sig, &pub_status);
        auto *                  skey = ffi->secring->import_signature(sig, &sec_status);
        importres.add(pkey ? pkey : skey, pub_status, sec_status);
    }
    if (!results) {
        return RNP_SUCCESS;
    }
    nlohmann::ordered_json jsores = nlohmann::ordered_json::object();
    jsores["sigs"] = nlohmann::ordered_json::array();
    nlohmann::ordered_json &jsosigs = jsores["sigs"];
    for (const auto &status : importres.sigs) {
        sigret = add_sig_status(jsosigs, status.signer, status.pub, status.sec);
        if (sigret) {
            return sigret; // LCOV_EXCL_LINE
        }
    }
    return ret_str_value(rnp::json::dump_pretty(jsores).c_str(), results);
}
FFI_GUARD

static bool
copy_store_keys(rnp_ffi_t ffi, rnp::KeyStore *dest, rnp::KeyStore *src)
{
    for (auto &key : src->keys) {
        if (!dest->add_key(key)) {
            FFI_LOG(ffi, "failed to add key to the store");
            return false;
        }
    }
    for (const auto &rp : src->raw_packets) {
        dest->raw_packets.push_back(rp);
    }
    return true;
}

/* Secret subkey may be stored without the secret primary key (i.e. when public primary key
 * with secret subkey was imported). Such subkeys would be silently dropped on save, since
 * keyring formats require the primary key packet to precede the subkey. So add the public
 * part of the primary key from the pubring, it is written together with the secret subkey.
 * The public primary is not added to ffi->secring, so this doesn't affect have_secret(). */
static bool
add_orphan_subkey_primaries(rnp_ffi_t ffi, rnp::KeyStore *dest)
{
    if (dest->format == rnp::KeyFormat::G10) {
        /* G10 stores keys independently, by grip */
        return true;
    }
    std::vector<rnp::Key *> orphans;
    for (auto &key : dest->keys) {
        if (key.is_subkey() && key.is_secret() && !dest->primary_key(key)) {
            orphans.push_back(&key);
        }
    }
    for (auto *subkey : orphans) {
        if (dest->primary_key(*subkey)) {
            /* already added for the previous subkey */
            continue;
        }
        auto *primary = ffi->pubring->primary_key(*subkey);
        if (!primary || (primary->format != rnp::KeyFormat::GPG)) {
            FFI_LOG(ffi, "Warning: primary key for secret subkey is not available.");
            continue;
        }
        try {
            rnp::Key pubcp(*primary, true);
            /* keep only subkeys which are present in dest, otherwise writers would complain
             * about (or, for KBX, fail on) the missing ones */
            auto sfps = pubcp.subkey_fps();
            for (auto &sfp : sfps) {
                if (!dest->get_key(sfp)) {
                    pubcp.remove_subkey_fp(sfp);
                }
            }
            auto *added = dest->add_key(pubcp);
            if (!added) {
                return false; // LCOV_EXCL_LINE
            }
            /* make sure orphaned subkey is linked even if it doesn't have primary fp */
            if (!dest->primary_key(*subkey)) {
                added->link_subkey_fp(*subkey);
            }
        } catch (const std::exception &e) {
            /* LCOV_EXCL_START */
            FFI_LOG(ffi, "%s", e.what());
            return false;
            /* LCOV_EXCL_END */
        }
    }
    return true;
}

static rnp_result_t
do_save_keys(rnp_ffi_t ffi, rnp_output_t output, rnp::KeyFormat format, key_type_t key_type)
{
    // create a temporary key store to hold the keys
    rnp::KeyStore *tmp_store = nullptr;
    try {
        tmp_store = new rnp::KeyStore("", ffi->context, format);
    } catch (const std::invalid_argument &e) {
        /* LCOV_EXCL_START */
        FFI_LOG(ffi, "Failed to create key store of format: %d", (int) format);
        return RNP_ERROR_BAD_PARAMETERS;
        /* LCOV_EXCL_END */
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        FFI_LOG(ffi, "%s", e.what());
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }
    std::unique_ptr<rnp::KeyStore> tmp_store_ptr(tmp_store);
    // include the public keys, if desired
    if (key_type == KEY_TYPE_PUBLIC || key_type == KEY_TYPE_ANY) {
        if (!copy_store_keys(ffi, tmp_store, ffi->pubring)) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    }
    // include the secret keys, if desired
    if (key_type == KEY_TYPE_SECRET || key_type == KEY_TYPE_ANY) {
        if (!copy_store_keys(ffi, tmp_store, ffi->secring)) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
        if (!add_orphan_subkey_primaries(ffi, tmp_store)) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    }
    // preliminary check on the format
    for (auto &key : tmp_store->keys) {
        if (key_needs_conversion(&key, tmp_store)) {
            FFI_LOG(ffi, "This key format conversion is not yet supported");
            return RNP_ERROR_NOT_IMPLEMENTED;
        }
    }
    // write
    if (output->dst_directory) {
        tmp_store->path = output->dst_directory;
        if (!tmp_store->write()) {
            return RNP_ERROR_WRITE;
        }
        return RNP_SUCCESS;
    } else {
        if (!tmp_store->write(output->dst)) {
            return RNP_ERROR_WRITE;
        }
        dst_flush(&output->dst);
        output->keep = (output->dst.werr == RNP_SUCCESS);
        return output->dst.werr;
    }
}

rnp_result_t
rnp_save_keys(rnp_ffi_t ffi, const char *format, rnp_output_t output, uint32_t flags)
try {
    // checks
    if (!ffi || !format || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::ffi::SaveKeysRequest request;
    rnp_result_t              ret = rnp::ffi::save_keys_request(ffi, format, flags, request);
    if (ret) {
        return ret;
    }
    return do_save_keys(ffi, output, request.format, request.key_type);
}
FFI_GUARD

rnp_result_t
rnp_get_public_key_count(rnp_ffi_t ffi, size_t *count)
try {
    if (!ffi || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    *count = ffi->pubring->key_count();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_get_secret_key_count(rnp_ffi_t ffi, size_t *count)
try {
    if (!ffi || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    *count = ffi->secring->key_count();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_input_st::rnp_input_st() : reader(NULL), closer(NULL), app_ctx(NULL)
{
    memset(&src, 0, sizeof(src));
}

rnp_input_st &
rnp_input_st::operator=(rnp_input_st &&input)
{
    src.close();
    src = std::move(input.src);
    memset(&input.src, 0, sizeof(input.src));
    reader = input.reader;
    input.reader = NULL;
    closer = input.closer;
    input.closer = NULL;
    app_ctx = input.app_ctx;
    input.app_ctx = NULL;
    src_directory = std::move(input.src_directory);
    path = std::move(input.path);
    return *this;
}

rnp_input_st::~rnp_input_st()
{
    bool armored = src.type == PGP_STREAM_ARMORED;
    src.close();
    if (armored) {
        rnp_input_t armored = (rnp_input_t) app_ctx;
        delete armored;
        app_ctx = NULL;
    }
}

rnp_result_t
rnp_input_from_path(rnp_input_t *input, const char *path)
try {
    if (!input || !path) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp_input_st *ob = new rnp_input_st();
    struct stat   st = {0};
    if (rnp_stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        // a bit hacky, just save the directory path
        ob->src_directory = path;
        // return error on attempt to read from this source
        (void) init_null_src(&ob->src);
    } else {
        // simple input from a file
        rnp_result_t ret = init_file_src(&ob->src, path);
        if (ret) {
            delete ob;
            return ret;
        }
        ob->path = path;
    }
    *input = ob;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_input_from_stdin(rnp_input_t *input)
try {
    if (!input) {
        return RNP_ERROR_NULL_POINTER;
    }
    *input = new rnp_input_st();
    rnp_result_t ret = init_stdin_src(&(*input)->src);
    if (ret) {
        /* LCOV_EXCL_START */
        delete *input;
        *input = NULL;
        return ret;
        /* LCOV_EXCL_END */
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_input_from_memory(rnp_input_t *input, const uint8_t buf[], size_t buf_len, bool do_copy)
try {
    if (!input) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!buf && buf_len) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!buf_len) {
        // prevent malloc(0)
        do_copy = false;
    }
    *input = new rnp_input_st();
    uint8_t *data = (uint8_t *) buf;
    if (do_copy) {
        data = (uint8_t *) malloc(buf_len);
        if (!data) {
            /* LCOV_EXCL_START */
            delete *input;
            *input = NULL;
            return RNP_ERROR_OUT_OF_MEMORY;
            /* LCOV_EXCL_END */
        }
        memcpy(data, buf, buf_len);
    }
    rnp_result_t ret = init_mem_src(&(*input)->src, data, buf_len, do_copy);
    if (ret) {
        /* LCOV_EXCL_START */
        if (do_copy) {
            free(data);
        }
        delete *input;
        *input = NULL;
        /* LCOV_EXCL_END */
    }
    return ret;
}
FFI_GUARD

static bool
input_reader_bounce(pgp_source_t *src, void *buf, size_t len, size_t *read)
{
    rnp_input_t input = (rnp_input_t) src->param;
    if (!input->reader) {
        return false;
    }
    return input->reader(input->app_ctx, buf, len, read);
}

static void
input_closer_bounce(pgp_source_t *src)
{
    rnp_input_t input = (rnp_input_t) src->param;
    if (input->closer) {
        input->closer(input->app_ctx);
    }
}

rnp_result_t
rnp_input_from_callback(rnp_input_t *       input,
                        rnp_input_reader_t *reader,
                        rnp_input_closer_t *closer,
                        void *              app_ctx)
try {
    // checks
    if (!input || !reader) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp_input_st *obj = new rnp_input_st();
    pgp_source_t *src = &obj->src;
    obj->reader = reader;
    obj->closer = closer;
    obj->app_ctx = app_ctx;
    if (!init_src_common(src, 0)) {
        /* LCOV_EXCL_START */
        delete obj;
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }
    src->param = obj;
    src->raw_read = input_reader_bounce;
    src->raw_close = input_closer_bounce;
    src->type = PGP_STREAM_MEMORY;
    *input = obj;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_input_destroy(rnp_input_t input)
try {
    delete input;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_output_to_path(rnp_output_t *output, const char *path)
try {
    struct rnp_output_st *ob = NULL;
    struct stat           st = {0};

    if (!output || !path) {
        return RNP_ERROR_NULL_POINTER;
    }
    ob = new (std::nothrow) rnp_output_st{};
    if (!ob) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    if (rnp_stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        // a bit hacky, just save the directory path
        ob->dst_directory = strdup(path);
        if (!ob->dst_directory) {
            /* LCOV_EXCL_START */
            delete ob;
            return RNP_ERROR_OUT_OF_MEMORY;
            /* LCOV_EXCL_END */
        }
    } else {
        // simple output to a file
        rnp_result_t ret = init_file_dest(&ob->dst, path, true);
        if (ret) {
            delete ob;
            return ret;
        }
    }
    *output = ob;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_output_to_file(rnp_output_t *output, const char *path, uint32_t flags)
try {
    if (!output || !path) {
        return RNP_ERROR_NULL_POINTER;
    }
    bool overwrite = extract_flag(flags, RNP_OUTPUT_FILE_OVERWRITE);
    bool random = extract_flag(flags, RNP_OUTPUT_FILE_RANDOM);
    if (flags) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp_output_t res = new (std::nothrow) rnp_output_st{};
    if (!res) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    rnp_result_t ret = RNP_ERROR_GENERIC;
    if (random) {
        ret = init_tmpfile_dest(&res->dst, path, overwrite);
    } else {
        ret = init_file_dest(&res->dst, path, overwrite);
    }
    if (ret) {
        delete res;
        return ret;
    }
    *output = res;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_output_to_stdout(rnp_output_t *output)
try {
    if (!output) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp_output_t res = new rnp_output_st{};
    rnp_result_t ret = init_stdout_dest(&res->dst);
    if (ret) {
        delete res;
        return ret;
    }
    *output = res;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_output_to_memory(rnp_output_t *output, size_t max_alloc)
try {
    // checks
    if (!output) {
        return RNP_ERROR_NULL_POINTER;
    }

    *output = new rnp_output_st{};
    rnp_result_t ret = init_mem_dest(&(*output)->dst, NULL, max_alloc);
    if (ret) {
        /* LCOV_EXCL_START */
        delete *output;
        *output = NULL;
        /* LCOV_EXCL_END */
    }
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_output_to_armor(rnp_output_t base, rnp_output_t *output, const char *type)
try {
    if (!base || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    pgp_armored_msg_t msgtype = PGP_ARMORED_MESSAGE;
    if (type) {
        msgtype = static_cast<pgp_armored_msg_t>(
          id_str_pair::lookup(armor_type_map, type, PGP_ARMORED_UNKNOWN));
        if (msgtype == PGP_ARMORED_UNKNOWN) {
            RNP_LOG("Unsupported armor type: %s", type);
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    *output = new (std::nothrow) rnp_output_st{};
    if (!*output) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    rnp_result_t ret = init_armored_dst(&(*output)->dst, &base->dst, msgtype);
    if (ret) {
        /* LCOV_EXCL_START */
        delete *output;
        *output = NULL;
        return ret;
        /* LCOV_EXCL_END */
    }
    (*output)->app_ctx = base;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_output_memory_get_buf(rnp_output_t output, uint8_t **buf, size_t *len, bool do_copy)
try {
    if (!output || !buf || !len) {
        return RNP_ERROR_NULL_POINTER;
    }

    if (output->dst.type != PGP_STREAM_MEMORY) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    *len = output->dst.writeb;
    *buf = (uint8_t *) mem_dest_get_memory(&output->dst);
    if (!*buf && *len) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (do_copy && *len) {
        uint8_t *tmp_buf = *buf;
        *buf = (uint8_t *) malloc(*len);
        if (!*buf) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
        memcpy(*buf, tmp_buf, *len);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

static rnp_result_t
output_writer_bounce(pgp_dest_t *dst, const void *buf, size_t len)
{
    rnp_output_t output = (rnp_output_t) dst->param;
    if (!output->writer) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!output->writer(output->app_ctx, buf, len)) {
        return RNP_ERROR_WRITE;
    }
    return RNP_SUCCESS;
}

static void
output_closer_bounce(pgp_dest_t *dst, bool discard)
{
    rnp_output_t output = (rnp_output_t) dst->param;
    if (output->closer) {
        output->closer(output->app_ctx, discard);
    }
}

rnp_result_t
rnp_output_to_null(rnp_output_t *output)
try {
    // checks
    if (!output) {
        return RNP_ERROR_NULL_POINTER;
    }

    *output = new rnp_output_st{};
    rnp_result_t ret = init_null_dest(&(*output)->dst);
    if (ret) {
        /* LCOV_EXCL_START */
        delete *output;
        *output = NULL;
        /* LCOV_EXCL_END */
    }
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_output_write(rnp_output_t output, const void *data, size_t size, size_t *written)
try {
    if (!output || (!data && size)) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!data && !size) {
        if (written) {
            *written = 0;
        }
        return RNP_SUCCESS;
    }
    size_t old = output->dst.writeb + output->dst.clen;
    dst_write(&output->dst, data, size);
    if (!output->dst.werr && written) {
        *written = output->dst.writeb + output->dst.clen - old;
    }
    output->keep = !output->dst.werr;
    return output->dst.werr;
}
FFI_GUARD

rnp_result_t
rnp_output_to_callback(rnp_output_t *       output,
                       rnp_output_writer_t *writer,
                       rnp_output_closer_t *closer,
                       void *               app_ctx)
try {
    // checks
    if (!output || !writer) {
        return RNP_ERROR_NULL_POINTER;
    }

    *output = new rnp_output_st{};
    (*output)->writer = writer;
    (*output)->closer = closer;
    (*output)->app_ctx = app_ctx;

    pgp_dest_t *dst = &(*output)->dst;
    dst->write = output_writer_bounce;
    dst->close = output_closer_bounce;
    dst->param = *output;
    dst->type = PGP_STREAM_MEMORY;
    dst->writeb = 0;
    dst->werr = RNP_SUCCESS;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_output_finish(rnp_output_t output)
try {
    if (!output) {
        return RNP_ERROR_NULL_POINTER;
    }
    return dst_finish(&output->dst);
}
FFI_GUARD

rnp_result_t
rnp_output_discard(rnp_output_t output)
try {
    if (!output) {
        return RNP_ERROR_NULL_POINTER;
    }
    output->keep = false;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_output_destroy(rnp_output_t output)
try {
    if (output) {
        if (output->dst.type == PGP_STREAM_ARMORED) {
            ((rnp_output_t) output->app_ctx)->keep = output->keep;
        }
        dst_close(&output->dst, !output->keep);
        free(output->dst_directory);
        delete output;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

static rnp_result_t
rnp_op_add_signature(rnp_ffi_t                 ffi,
                     rnp_op_sign_signatures_t &signatures,
                     rnp_key_handle_t          key,
                     int64_t                   def_create,
                     uint64_t                  def_expire,
                     bool                      pref_pqc_sign,
                     rnp_op_sign_signature_t * sig)
{
    if (!key) {
        return RNP_ERROR_NULL_POINTER;
    }

    rnp::Key *extkey = NULL;
    if (key->pub && key->pub->external()) {
        extkey = key->pub;
    } else if (key->sec && key->sec->external()) {
        extkey = key->sec;
    } else {
        extkey = get_key_require_secret(key);
        if (!extkey && key->pub) {
            /* a public-only key may have external-marked subkeys; let
             * find_suitable_key() discover them */
            extkey = key->pub;
        }
    }
    ensure_key_validated(key->ffi, extkey);
    auto *signkey = find_suitable_key(PGP_OP_SIGN,
                                      extkey,
                                      &key->ffi->key_provider,
                                      false,
                                      pref_pqc_sign,
                                      true,
                                      &key->ffi->context);
    if (!signkey) {
        if (key_on_token_for_op(PGP_OP_SIGN, extkey, &key->ffi->key_provider)) {
            return RNP_ERROR_KEY_ON_TOKEN;
        }
        return RNP_ERROR_NO_SUITABLE_KEY;
    }

    try {
        signatures.emplace_back();
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        FFI_LOG(ffi, "%s", e.what());
        return RNP_ERROR_BAD_PARAMETERS;
        /* LCOV_EXCL_END */
    }
    rnp_op_sign_signature_t newsig = &signatures.back();
    newsig->key = signkey;
    /* set default create/expire times */
    newsig->sigcreate = def_create;
    newsig->sigexpire = def_expire;
    newsig->ffi = ffi;

    if (sig) {
        *sig = newsig;
    }
    return RNP_SUCCESS;
}

static rnp_result_t
rnp_op_set_armor(rnp::ffi::SignConfig &cfg, bool armored)
{
    cfg.set_armor(armored);
    return RNP_SUCCESS;
}

static rnp_result_t
rnp_op_set_compression(rnp_ffi_t             ffi,
                       rnp::ffi::SignConfig &cfg,
                       const char *          compression,
                       int                   level)
{
    if (!compression) {
        return RNP_ERROR_NULL_POINTER;
    }

    pgp_compression_type_t zalg = PGP_C_UNKNOWN;
    if (!str_to_compression_alg(compression, &zalg)) {
        FFI_LOG(ffi, "Invalid compression: %s", compression);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    cfg.set_compression(zalg, level);
    return RNP_SUCCESS;
}

static rnp_result_t
rnp_op_set_hash(rnp_ffi_t ffi, rnp::ffi::SignConfig &cfg, const char *hash)
{
    if (!hash) {
        return RNP_ERROR_NULL_POINTER;
    }

    pgp_hash_alg_t halg = PGP_HASH_UNKNOWN;
    if (!str_to_hash_alg(hash, &halg)) {
        FFI_LOG(ffi, "Invalid hash: %s", hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    cfg.set_hash(halg);
    return RNP_SUCCESS;
}

static rnp_result_t
rnp_op_set_creation_time(rnp::ffi::SignConfig &cfg, uint32_t create)
{
    cfg.set_creation_time(create);
    return RNP_SUCCESS;
}

static rnp_result_t
rnp_op_set_expiration_time(rnp::ffi::SignConfig &cfg, uint32_t expire)
{
    cfg.set_expiration_time(expire);
    return RNP_SUCCESS;
}

static rnp_result_t
rnp_op_set_flags(rnp_ffi_t ffi, rnp::ffi::SignConfig &cfg, uint32_t flags)
{
    return cfg.set_flags(ffi, flags);
}

static rnp_result_t
rnp_op_set_file_name(rnp::ffi::SignConfig &cfg, const char *filename)
{
    cfg.set_file_name(filename);
    return RNP_SUCCESS;
}

static rnp_result_t
rnp_op_set_file_mtime(rnp::ffi::SignConfig &cfg, uint32_t mtime)
{
    cfg.set_file_mtime(mtime);
    return RNP_SUCCESS;
}

/* -------------------------------------------------------------------------
 * Operation receipts
 * ------------------------------------------------------------------------- */

static std::string
receipt_fp_hex(const pgp::Fingerprint &fp)
{
    return rnp::bin_to_hex(fp.data(), fp.size(), rnp::HexFormat::Lowercase);
}

static void
receipt_add_fp(std::vector<std::string> &fps, const pgp::Fingerprint &fp)
{
    if (!fp.size()) {
        return;
    }
    std::string hex = receipt_fp_hex(fp);
    if (std::find(fps.begin(), fps.end(), hex) == fps.end()) {
        fps.push_back(std::move(hex));
    }
}

static std::string
receipt_pk_alg_name(unsigned alg)
{
    const char *name = rnp::registry::pk_name_by_id(alg);
    return name ? name : "unknown";
}

static std::string
receipt_alg_name(rnp::registry::AlgType type, int alg)
{
    if (!alg) {
        return "none";
    }
    const char *name = rnp::registry::name_by_id(type, static_cast<unsigned>(alg));
    return name ? name : "unknown";
}

static std::string
receipt_policy_profile(rnp_ffi_t ffi)
{
    const char *preset = ffi->context.profile.preset_name();
    if (preset) {
        return preset;
    }
#if defined(RNP_FIPS_MODE)
    return "fips";
#else
    return "default";
#endif
}

static void
receipt_set_digests(rnp::OperationReceipt &receipt,
                    const rnp::Digest &    input,
                    const rnp::Digest &    output)
{
    receipt.input_sha256 = input.sha256();
    receipt.input_size = input.bytes();
    receipt.output_sha256 = output.sha256();
    receipt.output_size = output.bytes();
}

static void
receipt_set_status(rnp::OperationReceipt &receipt, rnp_result_t ret)
{
    if (ret) {
        receipt.status = "failure";
        receipt.failure_reason = rnp_result_to_string(ret);
    } else {
        receipt.status = "success";
        receipt.failure_reason.clear();
    }
}

static void
fill_sign_receipt(rnp::ffi::SignResult &       result,
                  rnp_ffi_t                    ffi,
                  const rnp::ffi::SignRequest &request,
                  const rnp_ctx_t &            ctx,
                  uint64_t                     started,
                  uint64_t                     finished,
                  rnp_result_t                 ret)
{
    auto &receipt = result.receipt;
    receipt.reset();
    receipt.operation = "sign";
    receipt.mode = request.timestamp ? "timestamp" :
                   request.clearsign ? "cleartext" :
                   request.detached  ? "detached" :
                                       "attached";
    receipt.policy_profile = receipt_policy_profile(ffi);
    receipt.started = started;
    receipt.finished = finished;
    receipt_set_digests(receipt, result.input_digest, result.output_digest);
    for (const auto &signer : ctx.signers) {
        if (!signer.key) {
            continue;
        }
        receipt_add_fp(receipt.key_fingerprints, signer.key->fp());
        if (receipt.algorithm.empty()) {
            receipt.algorithm = receipt_pk_alg_name(signer.key->alg());
        }
        if (receipt.hash.empty()) {
            receipt.hash = receipt_alg_name(rnp::registry::AlgType::Hash, signer.halg);
        }
    }
    if (receipt.algorithm.empty()) {
        receipt.algorithm = "none";
    }
    if (receipt.hash.empty()) {
        receipt.hash = receipt_alg_name(rnp::registry::AlgType::Hash, ctx.halg);
    }
    receipt_set_status(receipt, ret);
}

static void
fill_encrypt_receipt(rnp::ffi::EncryptResult &       result,
                     rnp_ffi_t                       ffi,
                     const rnp::ffi::EncryptRequest &request,
                     const rnp_ctx_t &               ctx,
                     uint64_t                        started,
                     uint64_t                        finished,
                     rnp_result_t                    ret)
{
    auto &receipt = result.receipt;
    receipt.reset();
    receipt.operation = "encrypt";
    receipt.mode = request.config.sig_text ? "text" : "binary";
    receipt.policy_profile = receipt_policy_profile(ffi);
    receipt.started = started;
    receipt.finished = finished;
    receipt_set_digests(receipt, result.input_digest, result.output_digest);
    receipt.algorithm = receipt_alg_name(rnp::registry::AlgType::SymmetricCipher, ctx.ealg);
    if (ctx.aalg != PGP_AEAD_NONE) {
        receipt.aead = receipt_alg_name(rnp::registry::AlgType::Aead, ctx.aalg);
    }
    for (auto *recipient : ctx.recipients) {
        if (recipient) {
            receipt_add_fp(receipt.key_fingerprints, recipient->fp());
        }
    }
    for (const auto &signer : ctx.signers) {
        if (signer.key) {
            receipt_add_fp(receipt.key_fingerprints, signer.key->fp());
            if (receipt.hash.empty()) {
                receipt.hash = receipt_alg_name(rnp::registry::AlgType::Hash, signer.halg);
            }
        }
    }
    if (receipt.hash.empty()) {
        receipt.hash = receipt_alg_name(rnp::registry::AlgType::Hash, ctx.halg);
    }
    receipt_set_status(receipt, ret);
}

static const rnp::Key *
receipt_signer_key(rnp_op_verify_t op, const pgp::pkt::Signature &sig)
{
    auto *pub = op->ffi->pubring->get_signer(sig);
    if (pub) {
        return pub;
    }
    return op->ffi->secring->get_signer(sig);
}

static void
receipt_add_recipient_fp(rnp_op_verify_t                op,
                         std::vector<std::string> &     fps,
                         const rnp_recipient_handle_st &recipient)
{
    auto search = rnp::KeySearch::create(recipient.keyid);
    if (!search) {
        return;
    }
    rnp::Key *key = op->ffi->pubring->search(*search);
    if (!key) {
        key = op->ffi->secring->search(*search);
    }
    if (key) {
        receipt_add_fp(fps, key->fp());
    }
}

static void
fill_verify_receipt(rnp_op_verify_t op, uint64_t started, uint64_t finished, rnp_result_t ret)
{
    auto &      result = op->result();
    const auto &request = op->request();
    auto &      receipt = result.receipt;
    receipt.reset();
    if (!request.receipt_operation.empty()) {
        receipt.operation = request.receipt_operation;
    } else {
        receipt.operation = request.ignore_sigs ? "decrypt" : "verify";
    }
    receipt.mode = request.timestamp ? "timestamp" : request.detached ? "detached" : "inline";
    receipt.policy_profile = receipt_policy_profile(op->ffi);
    receipt.started = started;
    receipt.finished = finished;
    receipt_set_digests(receipt, result.input_digest, result.output_digest);
    if (request.detached && !request.timestamp) {
        receipt.has_source = true;
        receipt.source_sha256 = result.source_digest.sha256();
        receipt.source_size = result.source_digest.bytes();
    }
    for (const auto &sig : result.signatures) {
        if (receipt.hash.empty() && (sig.sig_pkt.halg != PGP_HASH_UNKNOWN)) {
            receipt.hash = receipt_alg_name(rnp::registry::AlgType::Hash, sig.sig_pkt.halg);
        }
        if (receipt.algorithm.empty() && (sig.sig_pkt.palg != PGP_PKA_NOTHING)) {
            receipt.algorithm = receipt_pk_alg_name(sig.sig_pkt.palg);
        }
        const rnp::Key *key = receipt_signer_key(op, sig.sig_pkt);
        if (key) {
            receipt_add_fp(receipt.key_fingerprints, key->fp());
        } else if (sig.sig_pkt.has_keyfp()) {
            receipt_add_fp(receipt.key_fingerprints, sig.sig_pkt.keyfp());
        }
    }
    if (result.encrypted) {
        if (receipt.operation == "decrypt" || receipt.algorithm.empty()) {
            receipt.algorithm =
              receipt_alg_name(rnp::registry::AlgType::SymmetricCipher, result.salg);
        }
        if (result.aead != PGP_AEAD_NONE) {
            receipt.aead = receipt_alg_name(rnp::registry::AlgType::Aead, result.aead);
        }
        if (receipt.hash.empty()) {
            if (result.used_symenc) {
                receipt.hash =
                  receipt_alg_name(rnp::registry::AlgType::Hash, result.used_symenc->halg);
            } else if (!result.symencs.empty()) {
                receipt.hash =
                  receipt_alg_name(rnp::registry::AlgType::Hash, result.symencs.front().halg);
            }
        }
        if (result.used_recipient) {
            receipt_add_recipient_fp(op, receipt.key_fingerprints, *result.used_recipient);
        }
        for (const auto &recipient : result.recipients) {
            receipt_add_recipient_fp(op, receipt.key_fingerprints, recipient);
        }
    }
    if (receipt.algorithm.empty()) {
        receipt.algorithm = "none";
    }
    if (receipt.hash.empty()) {
        receipt.hash = "none";
    }
    receipt_set_status(receipt, ret);
}

rnp_result_t
rnp_op_encrypt_create(rnp_op_encrypt_t *op,
                      rnp_ffi_t         ffi,
                      rnp_input_t       input,
                      rnp_output_t      output)
try {
    // checks
    if (!op || !ffi || !input || !output) {
        return RNP_ERROR_NULL_POINTER;
    }

    *op = new rnp_op_encrypt_st(ffi, input, output);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_add_recipient(rnp_op_encrypt_t op, rnp_key_handle_t handle)
try {
    // checks
    if (!op || !handle) {
        return RNP_ERROR_NULL_POINTER;
    }

#if defined(ENABLE_PQC)
    bool prefer_pqc = op->request().pref_pqc_enc_subkey;
#else
    bool       prefer_pqc = false;
#endif
    auto *recipient = get_key_prefer_public(handle);
    ensure_key_validated(handle, recipient);
    auto *key = find_suitable_key(PGP_OP_ENCRYPT,
                                  recipient,
                                  &handle->ffi->key_provider,
                                  false,
                                  prefer_pqc,
                                  false,
                                  &op->ffi->context);
    if (!key) {
        /* distinguish a policy rejection from a genuinely unusable key */
        if (find_suitable_key(
              PGP_OP_ENCRYPT, recipient, &handle->ffi->key_provider, false, prefer_pqc)) {
            return RNP_ERROR_DEPRECATED_ALGORITHM;
        }
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    op->request().recipients.push_back(key);
    return RNP_SUCCESS;
}
FFI_GUARD

#if defined(RNP_CRYPTO_REFRESH)
rnp_result_t
rnp_op_encrypt_enable_pkesk_v6(rnp_op_encrypt_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }

    op->request().enable_pkesk_v6 = true;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_enable_skesk_v6(rnp_op_encrypt_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }

    op->request().enable_skesk_v6 = true;
    return RNP_SUCCESS;
}
FFI_GUARD
#endif

#if defined(RNP_PQC)
rnp_result_t
rnp_op_encrypt_prefer_pqc_enc_subkey(rnp_op_encrypt_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }

    op->request().pref_pqc_enc_subkey = true;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_disable_pqc_sign_subkey(rnp_op_encrypt_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }

    /* opt out of the recipient-driven selection of the signer's PQC signing subkey */
    op->request().pref_pqc_sign_subkey = false;
    return RNP_SUCCESS;
}
FFI_GUARD
#endif

rnp_result_t
rnp_op_encrypt_add_signature(rnp_op_encrypt_t         op,
                             rnp_key_handle_t         key,
                             rnp_op_sign_signature_t *sig)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    bool pref_pqc_sign = false;
#if defined(ENABLE_PQC)
    /* prefer the signer's PQC signing subkey only if all recipients of the encrypted
     * message signal support of post-quantum algorithms, and the caller didn't opt out */
    pref_pqc_sign = op->request().prefers_pqc_signing_subkey();
#endif
    return rnp_op_add_signature(op->ffi,
                                op->request().signers,
                                key,
                                op->request().config.sigcreate,
                                op->request().config.sigexpire,
                                pref_pqc_sign,
                                sig);
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_hash(rnp_op_encrypt_t op, const char *hash)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_hash(op->ffi, op->request().config, hash);
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_creation_time(rnp_op_encrypt_t op, uint32_t create)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_creation_time(op->request().config, create);
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_expiration_time(rnp_op_encrypt_t op, uint32_t expire)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_expiration_time(op->request().config, expire);
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_add_password(rnp_op_encrypt_t op,
                            const char *     password,
                            const char *     s2k_hash,
                            size_t           iterations,
                            const char *     s2k_cipher)
try {
    // checks
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!password) {
        /* The password provider is only used for existing credentials; a new symmetric
         * encryption password must be supplied explicitly. */
        FFI_LOG(op->ffi,
                "Password must be provided explicitly; the password provider is not used "
                "for new passwords");
        return RNP_ERROR_NULL_POINTER;
    }
    if (!*password) {
        // no blank passwords
        FFI_LOG(op->ffi, "Blank password");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    // set some defaults
    if (!s2k_hash) {
        s2k_hash = DEFAULT_HASH_ALG;
    }
    if (!s2k_cipher) {
        s2k_cipher = DEFAULT_SYMM_ALG;
    }
    // parse
    pgp_hash_alg_t hash_alg = PGP_HASH_UNKNOWN;
    if (!str_to_hash_alg(s2k_hash, &hash_alg)) {
        FFI_LOG(op->ffi, "Invalid hash: %s", s2k_hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_symm_alg_t symm_alg = PGP_SA_UNKNOWN;
    if (!str_to_cipher(s2k_cipher, &symm_alg)) {
        FFI_LOG(op->ffi, "Invalid cipher: %s", s2k_cipher);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (rnp::check_cipher_subject(op->ffi->context.profile,
                                  symm_alg,
                                  rnp::SecurityAction::Encrypt,
                                  op->ffi->context.time())
          .verdict != rnp::SecurityVerdict::Allow) {
        FFI_LOG(op->ffi, "Refusing to encrypt SKESK with deprecated/disallowed cipher");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (rnp::check_hash_subject(op->ffi->context.profile,
                                hash_alg,
                                rnp::SecurityAction::Encrypt,
                                rnp::SecurityUsage::S2kKdf,
                                op->ffi->context.time())
          .verdict != rnp::SecurityVerdict::Allow) {
        FFI_LOG(op->ffi, "Refusing to encrypt SKESK with deprecated/disallowed hash");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return op->request().add_password(op->ffi, password, hash_alg, symm_alg, iterations);
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_armor(rnp_op_encrypt_t op, bool armored)
try {
    // checks
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_armor(op->request().config, armored);
}
FFI_GUARD

static bool
rnp_check_old_ciphers(rnp_ffi_t ffi, const char *cipher)
{
    pgp_symm_alg_t ealg = PGP_SA_UNKNOWN;
    if (!str_to_cipher(cipher, &ealg)) {
        FFI_LOG(ffi, "Invalid cipher: %s", cipher);
        return false;
    }
    if (rnp::check_cipher_subject(
          ffi->context.profile, ealg, rnp::SecurityAction::Encrypt, ffi->context.time())
          .verdict != rnp::SecurityVerdict::Allow) {
        FFI_LOG(ffi, "Cipher algorithm '%s' is cryptographically weak!", cipher);
        return false;
    }
    return true;
}

rnp_result_t
rnp_op_encrypt_set_cipher(rnp_op_encrypt_t op, const char *cipher)
try {
    // checks
    if (!op || !cipher) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!rnp_check_old_ciphers(op->ffi, cipher)) {
        FFI_LOG(op->ffi, "Deprecated cipher: %s", cipher);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_symm_alg_t ealg = PGP_SA_UNKNOWN;
    if (!str_to_cipher(cipher, &ealg)) {
        FFI_LOG(op->ffi, "Invalid cipher: %s", cipher);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().ealg = ealg;
    op->request().ealg_explicit = true;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_aead(rnp_op_encrypt_t op, const char *alg)
try {
    // checks
    if (!op || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    pgp_aead_alg_t aalg = PGP_AEAD_UNKNOWN;
    if (!str_to_aead_alg(alg, &aalg)) {
        FFI_LOG(op->ffi, "Invalid AEAD algorithm: %s", alg);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().aalg = aalg;
    if (op->request().aalg == PGP_AEAD_EAX) {
        /* LCOV_EXCL_START */
        /* The define below is not reported as covered however codecov reports error */
        FFI_LOG(op->ffi, "Warning! EAX mode is deprecated and should not be used.");
        /* LCOV_EXCL_END */
    }
#ifdef ENABLE_CRYPTO_REFRESH
    if (op->request().aalg == PGP_AEAD_NONE && op->request().enable_pkesk_v6) {
        FFI_LOG(op->ffi,
                "Setting AEAD algorithm to PGP_AEAD_NONE (%s) would contradict the previously "
                "enabled PKESKv6 setting",
                alg);
        return RNP_ERROR_BAD_PARAMETERS;
    }
#endif
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_aead_bits(rnp_op_encrypt_t op, int bits)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    if ((bits < 0) || (bits > 16)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().abits = bits;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_compression(rnp_op_encrypt_t op, const char *compression, int level)
try {
    // checks
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_compression(op->ffi, op->request().config, compression, level);
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_flags(rnp_op_encrypt_t op, uint32_t flags)
try {
    // checks
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_flags(op->ffi, op->request().config, flags);
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_file_name(rnp_op_encrypt_t op, const char *filename)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_file_name(op->request().config, filename);
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_file_mtime(rnp_op_encrypt_t op, uint32_t mtime)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_file_mtime(op->request().config, mtime);
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_set_text(rnp_op_encrypt_t op, bool text)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    op->request().config.set_text(text);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_execute(rnp_op_encrypt_t op)
try {
    // checks
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp_result_t ret = op->begin_stream_execution();
    if (ret) {
        return ret;
    }

    auto &   result = op->result();
    uint64_t started = op->ffi->context.time();
    result.input_digest.reset();
    result.output_digest.reset();
    result.receipt.reset();

    rnp_ctx_t ctx(op->ffi->context, op->ffi->key_provider, op->ffi->pass_provider);
    ctx.max_threads = op->ffi->max_threads;
    ret = op->request().prepare(op->ffi, ctx);
    if (ret) {
        /* Validation failed before execution consumed the streams, so the
         * request stays configurable as before. */
        result.input_digest.finish();
        result.output_digest.finish();
        fill_encrypt_receipt(
          result, op->ffi, op->request(), ctx, started, op->ffi->context.time(), ret);
        op->abort_execution();
        return ret;
    }

    rnp::DigestSource input_src;
    rnp::DigestDest   output_dst;
    if (!input_src.wrap(op->input->src, result.input_digest) ||
        !output_dst.wrap(op->output->dst, result.output_digest)) {
        ret = RNP_ERROR_OUT_OF_MEMORY;
    } else {
        ret = rnp_encrypt_sign_src(ctx, input_src.get(), output_dst.get());
        output_dst.flush();
    }
    if (ret) {
        result.clear_session_key();
    } else {
        result.set_session_key(ctx.used_session_key_alg, ctx.used_session_key);
    }

    dst_flush(&op->output->dst);
    op->output->keep = ret == RNP_SUCCESS;
    result.input_digest.finish();
    result.output_digest.finish();
    fill_encrypt_receipt(
      result, op->ffi, op->request(), ctx, started, op->ffi->context.time(), ret);
    op->end_stream_execution();
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_destroy(rnp_op_encrypt_t op)
try {
    delete op;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_encrypt_get_receipt(rnp_op_encrypt_t op, char **receipt)
try {
    if (!op || !receipt) {
        return RNP_ERROR_NULL_POINTER;
    }
    *receipt = nullptr;
    if (!op->executed() && op->result().receipt.operation.empty()) {
        return RNP_ERROR_BAD_STATE;
    }
    return ret_str_value(op->result().receipt.canonical_json().c_str(), receipt);
}
FFI_GUARD

static rnp_result_t
get_session_key(pgp_symm_alg_t           alg,
                const rnp::secure_bytes &key,
                char **                  cipher,
                uint8_t **               key_out,
                size_t *                 key_len)
{
    if (!cipher || !key_out || !key_len) {
        return RNP_ERROR_NULL_POINTER;
    }
    *cipher = NULL;
    *key_out = NULL;
    *key_len = 0;
    if (key.empty() || (alg == PGP_SA_UNKNOWN)) {
        return RNP_ERROR_NOT_FOUND;
    }
    rnp_result_t ret = get_alg_value(rnp::registry::AlgType::SymmetricCipher, alg, cipher);
    if (ret) {
        return ret;
    }
    if (key.size()) {
        *key_out = static_cast<uint8_t *>(malloc(key.size()));
        if (!*key_out) {
            rnp_buffer_destroy(*cipher);
            *cipher = NULL;
            return RNP_ERROR_OUT_OF_MEMORY;
        }
        memcpy(*key_out, key.data(), key.size());
    }
    *key_len = key.size();
    return RNP_SUCCESS;
}

rnp_result_t
rnp_op_encrypt_get_session_key(rnp_op_encrypt_t op,
                               char **          cipher,
                               uint8_t **       key,
                               size_t *         key_len)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return get_session_key(
      op->result().session_key_alg, op->result().session_key, cipher, key, key_len);
}
FFI_GUARD

rnp_result_t
rnp_op_sign_create(rnp_op_sign_t *op, rnp_ffi_t ffi, rnp_input_t input, rnp_output_t output)
try {
    // checks
    if (!op || !ffi || !input || !output) {
        return RNP_ERROR_NULL_POINTER;
    }

    *op = new rnp_op_sign_st(ffi, input, output);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_cleartext_create(rnp_op_sign_t *op,
                             rnp_ffi_t      ffi,
                             rnp_input_t    input,
                             rnp_output_t   output)
try {
    rnp_result_t res = rnp_op_sign_create(op, ffi, input, output);
    if (!res) {
        (*op)->request().clearsign = true;
    }
    return res;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_detached_create(rnp_op_sign_t *op,
                            rnp_ffi_t      ffi,
                            rnp_input_t    input,
                            rnp_output_t   signature)
try {
    rnp_result_t res = rnp_op_sign_create(op, ffi, input, signature);
    if (!res) {
        (*op)->request().detached = true;
    }
    return res;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_timestamp_create(rnp_op_sign_t *op,
                             rnp_ffi_t      ffi,
                             rnp_input_t    input,
                             rnp_output_t   output)
try {
    rnp_result_t res = rnp_op_sign_create(op, ffi, input, output);
    if (!res) {
        (*op)->request().timestamp = true;
    }
    return res;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_add_signature(rnp_op_sign_t op, rnp_key_handle_t key, rnp_op_sign_signature_t *sig)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_add_signature(op->ffi,
                                op->request().signers,
                                key,
                                op->request().config.sigcreate,
                                op->request().config.sigexpire,
                                false,
                                sig);
}
FFI_GUARD

rnp_result_t
rnp_op_sign_signature_set_hash(rnp_op_sign_signature_t sig, const char *hash)
try {
    if (!sig || !hash) {
        return RNP_ERROR_NULL_POINTER;
    }
    pgp_hash_alg_t halg = PGP_HASH_UNKNOWN;
    if (!str_to_hash_alg(hash, &halg)) {
        FFI_LOG(sig->ffi, "Invalid hash: %s", hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->halg = halg;
    sig->hash_set = true;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_signature_set_creation_time(rnp_op_sign_signature_t sig, uint32_t create)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    sig->sigcreate = create;
    sig->create_set = true;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_signature_set_expiration_time(rnp_op_sign_signature_t sig, uint32_t expires)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    sig->sigexpire = expires;
    sig->expiry_set = true;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_set_armor(rnp_op_sign_t op, bool armored)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_armor(op->request().config, armored);
}
FFI_GUARD

rnp_result_t
rnp_op_sign_set_text(rnp_op_sign_t op, bool text)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    op->request().config.set_text(text);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_set_compression(rnp_op_sign_t op, const char *compression, int level)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_compression(op->ffi, op->request().config, compression, level);
}
FFI_GUARD

rnp_result_t
rnp_op_sign_set_hash(rnp_op_sign_t op, const char *hash)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_hash(op->ffi, op->request().config, hash);
}
FFI_GUARD

rnp_result_t
rnp_op_sign_set_creation_time(rnp_op_sign_t op, uint32_t create)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_creation_time(op->request().config, create);
}
FFI_GUARD

rnp_result_t
rnp_op_sign_set_expiration_time(rnp_op_sign_t op, uint32_t expire)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_expiration_time(op->request().config, expire);
}
FFI_GUARD

rnp_result_t
rnp_op_sign_set_file_name(rnp_op_sign_t op, const char *filename)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_file_name(op->request().config, filename);
}
FFI_GUARD

rnp_result_t
rnp_op_sign_set_file_mtime(rnp_op_sign_t op, uint32_t mtime)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_op_set_file_mtime(op->request().config, mtime);
}
FFI_GUARD

rnp_result_t
rnp_op_sign_execute(rnp_op_sign_t op)
try {
    // checks
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp_result_t ret = op->begin_stream_execution();
    if (ret) {
        return ret;
    }

    auto &   result = op->result();
    uint64_t started = op->ffi->context.time();
    result.input_digest.reset();
    result.output_digest.reset();
    result.receipt.reset();

    rnp_ctx_t ctx(op->ffi->context, op->ffi->key_provider, op->ffi->pass_provider);
    ctx.max_threads = op->ffi->max_threads;
    ret = op->request().prepare(op->ffi, ctx);
    if (ret) {
        /* Validation failed before execution consumed the streams, so the
         * request stays configurable as before. */
        result.input_digest.finish();
        result.output_digest.finish();
        fill_sign_receipt(
          result, op->ffi, op->request(), ctx, started, op->ffi->context.time(), ret);
        op->abort_execution();
        return ret;
    }

    rnp::DigestSource input_src;
    rnp::DigestDest   output_dst;
    if (!input_src.wrap(op->input->src, result.input_digest) ||
        !output_dst.wrap(op->output->dst, result.output_digest)) {
        ret = RNP_ERROR_OUT_OF_MEMORY;
    } else {
        ret = rnp_sign_src(ctx, input_src.get(), output_dst.get());
        output_dst.flush();
    }

    dst_flush(&op->output->dst);
    op->output->keep = ret == RNP_SUCCESS;
    result.input_digest.finish();
    result.output_digest.finish();
    fill_sign_receipt(
      result, op->ffi, op->request(), ctx, started, op->ffi->context.time(), ret);
    op->end_stream_execution();
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_destroy(rnp_op_sign_t op)
try {
    delete op;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_sign_get_receipt(rnp_op_sign_t op, char **receipt)
try {
    if (!op || !receipt) {
        return RNP_ERROR_NULL_POINTER;
    }
    *receipt = nullptr;
    if (!op->executed() && op->result().receipt.operation.empty()) {
        return RNP_ERROR_BAD_STATE;
    }
    return ret_str_value(op->result().receipt.canonical_json().c_str(), receipt);
}
FFI_GUARD

static void
rnp_op_verify_on_signatures(const std::vector<rnp::SignatureInfo> &sigs, void *param)
{
    rnp_op_verify_t op = (rnp_op_verify_t) param;

    try {
        /* Multiple signed layers report their signatures in separate callbacks. */
        op->result().signatures.reserve(op->result().signatures.size() + sigs.size());

        for (const auto &sinfo : sigs) {
            op->result().signatures.emplace_back();
            auto &res = op->result().signatures.back();
            /* sinfo.sig may be NULL */
            if (sinfo.sig) {
                res.sig_pkt = *sinfo.sig;
            }
            res.validity = sinfo.validity;
            res.findings = sinfo.validity.findings();
            op->result().findings.insert(
              op->result().findings.end(), res.findings.begin(), res.findings.end());
            res.ffi = op->ffi;

            /* signature is valid */
            if (res.validity.valid()) {
                res.verify_status = RNP_SUCCESS;
                continue;
            }
            /* failed to parse signature */
            if (res.validity.unknown()) {
                res.verify_status = RNP_ERROR_SIGNATURE_UNKNOWN;
                continue;
            }
            /* expired signature */
            if (res.validity.expired()) {
                res.verify_status = RNP_ERROR_SIGNATURE_EXPIRED;
                continue;
            }
            /* signer's key not found */
            if (res.validity.no_signer()) {
                res.verify_status = RNP_ERROR_KEY_NOT_FOUND;
                continue;
            }
            /* other reasons */
            res.verify_status = RNP_ERROR_SIGNATURE_INVALID;
        }
    } catch (const std::exception &e) {
        FFI_LOG(op->ffi, "%s", e.what()); // LCOV_EXCL_LINE
    }
}

static bool
rnp_verify_src_provider(pgp_parse_handler_t *handler, pgp_source_t *src)
{
    /* this one is called only when input for detached signature is needed */
    rnp_op_verify_t op = (rnp_op_verify_t) handler->param;
    if (!op->detached_input) {
        return false;
    }
    if (op->digest_source) {
        /* Hand the hashing wrapper over to the caller; its close callback
         * releases the wrapper state without closing the borrowed source. */
        *src = op->digest_source->take();
        op->digest_source = nullptr;
        return true;
    }
    *src = op->detached_input->src;
    /* we should give ownership on src to caller */
    memset(&op->detached_input->src, 0, sizeof(op->detached_input->src));
    return true;
};

static bool
rnp_verify_dest_provider(pgp_parse_handler_t *    handler,
                         pgp_dest_t **            dst,
                         bool *                   closedst,
                         const pgp_literal_hdr_t *lithdr)
{
    rnp_op_verify_t op = (rnp_op_verify_t) handler->param;
    if (!op->output) {
        return false;
    }
    *dst = op->digest_dest ? &op->digest_dest->get() : &(op->output->dst);
    *closedst = false;
    op->result().lithdr = lithdr ? *lithdr : pgp_literal_hdr_t();
    return true;
}

static void
recipient_handle_from_pk_sesskey(rnp_recipient_handle_st &handle,
                                 const pgp_pk_sesskey_t & sesskey)
{
    handle.keyid = sesskey.key_id;
    handle.palg = sesskey.alg;
}

static void
symenc_handle_from_sk_sesskey(rnp_symenc_handle_st &handle, const pgp_sk_sesskey_t &sesskey)
{
    handle.alg = sesskey.alg;
    handle.halg = sesskey.s2k.hash_alg;
    handle.s2k_type = sesskey.s2k.specifier;
    if (sesskey.s2k.specifier == PGP_S2KS_ITERATED_AND_SALTED) {
        handle.iterations = pgp_s2k_decode_iterations(sesskey.s2k.iterations);
    } else {
        handle.iterations = 1;
    }
    handle.aalg = sesskey.aalg;
}

static void
rnp_verify_on_recipients(const std::vector<pgp_pk_sesskey_t> &recipients,
                         const std::vector<pgp_sk_sesskey_t> &passwords,
                         void *                               param)
{
    rnp_op_verify_t op = (rnp_op_verify_t) param;
    /* store only top-level encrypted stream recipients info for now */
    if (op->result().encrypted_layers++) {
        return;
    }
    if (!recipients.empty()) {
        op->result().recipients.resize(recipients.size());
        for (size_t i = 0; i < recipients.size(); i++) {
            recipient_handle_from_pk_sesskey(op->result().recipients[i], recipients[i]);
        }
    }
    if (!passwords.empty()) {
        op->result().symencs.resize(passwords.size());
        for (size_t i = 0; i < passwords.size(); i++) {
            symenc_handle_from_sk_sesskey(op->result().symencs[i], passwords[i]);
        }
    }
}

static void
rnp_verify_on_decryption_start(pgp_pk_sesskey_t *pubenc,
                               pgp_sk_sesskey_t *symenc,
                               rnp::Key *        key,
                               void *            param)
{
    rnp_op_verify_t op = (rnp_op_verify_t) param;
    if (key && op->decrypt_kparam) {
        op->decrypt_kparam->last = key;
    }
    /* store only top-level encrypted stream info */
    if (op->result().encrypted_layers > 1) {
        return;
    }
    if (pubenc) {
        op->result().used_recipient = new (std::nothrow) rnp_recipient_handle_st();
        if (!op->result().used_recipient) {
            return;
        }
        recipient_handle_from_pk_sesskey(*op->result().used_recipient, *pubenc);
        return;
    }
    if (symenc) {
        op->result().used_symenc = new (std::nothrow) rnp_symenc_handle_st();
        if (!op->result().used_symenc) {
            return;
        }
        symenc_handle_from_sk_sesskey(*op->result().used_symenc, *symenc);
        return;
    }
    FFI_LOG(op->ffi, "Warning! Both pubenc and symenc are NULL.");
}

static void
rnp_verify_on_decryption_info(bool mdc, pgp_aead_alg_t aead, pgp_symm_alg_t salg, void *param)
{
    rnp_op_verify_t op = (rnp_op_verify_t) param;
    /* store only top-level encrypted stream info for now */
    if (op->result().encrypted_layers > 1) {
        return;
    }
    op->result().mdc = mdc;
    op->result().aead = aead;
    op->result().salg = salg;
    op->result().encrypted = true;
}

static void
rnp_verify_on_decryption_done(bool validated, void *param)
{
    rnp_op_verify_t op = (rnp_op_verify_t) param;
    if (op->result().encrypted_layers > 1) {
        return;
    }
    op->result().validated = validated;
}

rnp_result_t
rnp_op_verify_create(rnp_op_verify_t *op,
                     rnp_ffi_t        ffi,
                     rnp_input_t      input,
                     rnp_output_t     output)
try {
    if (!op || !ffi || !input || !output) {
        return RNP_ERROR_NULL_POINTER;
    }

    *op = new rnp_op_verify_st(ffi, input, output);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_detached_create(rnp_op_verify_t *op,
                              rnp_ffi_t        ffi,
                              rnp_input_t      input,
                              rnp_input_t      signature)
try {
    if (!op || !ffi || !input || !signature) {
        return RNP_ERROR_NULL_POINTER;
    }

    *op = new rnp_op_verify_st(ffi, input, signature);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_timestamp_create(rnp_op_verify_t *op, rnp_ffi_t ffi, rnp_input_t signature)
try {
    if (!op || !ffi || !signature) {
        return RNP_ERROR_NULL_POINTER;
    }

    *op = new rnp_op_verify_st(ffi, signature, (rnp_output_t) nullptr);
    (*op)->request().timestamp = true;
    return RNP_SUCCESS;
}
FFI_GUARD

static void
ffi_decrypt_hidden_search_finished(void *stk)
{
    static_cast<rnp_decryption_kp_param_t *>(stk)->last = NULL;
}

static rnp::Key *
ffi_decrypt_key_provider(const pgp_key_request_ctx_t *ctx, void *userdata)
{
    rnp_decryption_kp_param_t *kparam = (rnp_decryption_kp_param_t *) userdata;

    auto ffi = kparam->op->ffi;
    bool hidden = false;
    if (ctx->secret && (ctx->search.type() == rnp::KeySearch::Type::KeyID)) {
        auto ksearch = dynamic_cast<const rnp::KeyIDSearch *>(&ctx->search);
        assert(ksearch != nullptr);
        hidden = ksearch && ksearch->hidden();
    }
    /* default to the FFI key provider if not hidden keyid request */
    if (!hidden) {
        return ffi->key_provider.callback(ctx, ffi->key_provider.userdata);
    }
    if (!kparam->op->request().allow_hidden) {
        return NULL;
    }
    /* Iterate over the loaded secret keys, returning the next one on each call. Once the
     * search is exhausted NULL is returned and kparam->last is reset, so the next hidden
     * PKESK (a message may contain several of them, e.g. Delta Chat with anonymous v6
     * PKESKs) starts again from the first key instead of being skipped. The same reset
     * happens through ffi_decrypt_hidden_search_finished() when the caller ends the
     * sweep via the per-PKESK try limit instead of exhausting the search. */
    /* inform user about the hidden recipient before searching through the loaded keys */
    if (!kparam->has_hidden) {
        call_key_callback(ffi, ctx->search, ctx->secret);
    }
    kparam->has_hidden = true;
    /* Each key returned here may be unlocked by the caller, i.e. costs an S2K derivation. As
     * the same keys are offered again for each hidden PKESK, the number of tries is limited
     * for the whole operation instead of a single PKESK: otherwise a message with several
     * hidden recipients repeats the complete key ring sweep, taking seconds on a reasonably
     * sized key ring (see #2675). The first PKESK still gets the full sweep, and the next
     * ones restart it while the budget lasts. */
    if (kparam->hidden_out_of_tries) {
        return NULL;
    }
    if (kparam->hidden_tries >= MAX_HIDDEN_TOTAL_TRIES) {
        RNP_LOG("Limit of %d tries for the hidden recipients is reached, skipping the rest",
                (int) MAX_HIDDEN_TOTAL_TRIES);
        kparam->hidden_out_of_tries = true;
        /* Report the search as exhausted, so the caller stops asking for this PKESK and
         * the last tried key is not reported as the one used for decryption. */
        kparam->last = NULL;
        return NULL;
    }
    kparam->last = find_key(ffi, ctx->search, true, true, kparam->last);
    /* only the keys which are really returned cost a try */
    if (kparam->last) {
        kparam->hidden_tries++;
    }
    return kparam->last;
}

rnp_result_t
rnp_op_verify_set_flags(rnp_op_verify_t op, uint32_t flags)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return op->request().set_flags(op->ffi, flags);
}
FFI_GUARD

rnp_result_t
rnp_op_verify_set_output_limit(rnp_op_verify_t op, uint64_t limit)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    op->request().max_decompressed = limit;
    return RNP_SUCCESS;
}
FFI_GUARD

void
rnp_resource_profile_init(rnp_resource_profile_t *profile)
{
    if (!profile) {
        return;
    }
    profile->max_input_bytes = MAXIMUM_INPUT_SIZE;
    profile->max_decompressed_bytes = MAXIMUM_DECOMPRESSED_SIZE;
    profile->max_packets = MAXIMUM_PACKET_COUNT;
    profile->max_nesting_depth = MAXIMUM_NESTING_LEVEL;
    profile->max_signatures = MAXIMUM_SIGNATURE_COUNT;
    profile->max_keys = MAXIMUM_KEY_COUNT;
    profile->max_time_ms = 0;
}

rnp_result_t
rnp_op_verify_set_resource_profile(rnp_op_verify_t op, const rnp_resource_profile_t *profile)
try {
    if (!op || !profile) {
        return RNP_ERROR_NULL_POINTER;
    }
    op->request().max_input = profile->max_input_bytes;
    op->request().max_decompressed = profile->max_decompressed_bytes;
    op->request().max_packets = profile->max_packets;
    op->request().max_nesting = profile->max_nesting_depth;
    op->request().max_signatures = profile->max_signatures;
    op->request().max_keys = profile->max_keys;
    op->request().max_time_ms = profile->max_time_ms;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_set_authenticated_output_limit(rnp_op_verify_t op, uint64_t limit)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    op->request().max_auth_output = limit;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_add_session_key(rnp_op_verify_t op,
                              const char *    cipher,
                              const uint8_t * key,
                              size_t          key_len)
try {
    if (!op || !cipher || !key) {
        return RNP_ERROR_NULL_POINTER;
    }
    pgp_symm_alg_t alg = PGP_SA_UNKNOWN;
    if (!str_to_cipher(cipher, &alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!key_len || (key_len != pgp_key_size(alg))) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp_session_key_t sk;
    sk.alg = alg;
    sk.key.assign(key, key + key_len);
    op->request().session_keys.push_back(std::move(sk));
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_session_key(rnp_op_verify_t op,
                              char **         cipher,
                              uint8_t **      key,
                              size_t *        key_len)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    return get_session_key(
      op->result().session_key_alg, op->result().session_key, cipher, key, key_len);
}
FFI_GUARD

rnp_result_t
rnp_op_verify_execute(rnp_op_verify_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp_result_t ret = op->begin_verify_execution();
    if (ret) {
        return ret;
    }

    auto &   result = op->result();
    uint64_t started = op->ffi->context.time();
    result.input_digest.reset();
    result.output_digest.reset();
    result.source_digest.reset();
    result.receipt.reset();

    rnp_ctx_t ctx(op->ffi->context, op->ffi->key_provider, op->ffi->pass_provider);
    ctx.max_threads = op->ffi->max_threads;
    op->request().apply(ctx);
    ctx.external_decryptor.cb = op->ffi->external_decryptor_cb;
    ctx.external_decryptor.app_ctx = op->ffi->external_decryptor_ctx;

    pgp_parse_handler_t handler;

    handler.password_provider = &op->ffi->pass_provider;

    rnp_decryption_kp_param_t kparam(op);
    rnp::KeyProvider          kprov(
      ffi_decrypt_key_provider, &kparam, ffi_decrypt_hidden_search_finished);
    /* The handle points at kparam only during this synchronous execution;
     * clear it on every exit path, including exceptions. */
    struct KparamScope {
        rnp_op_verify_t op;
        ~KparamScope()
        {
            op->decrypt_kparam = nullptr;
        }
    } kparam_scope{op};
    // cppcheck-suppress autoVariables
    op->decrypt_kparam = &kparam;

    handler.key_provider = &kprov;
    handler.on_signatures = rnp_op_verify_on_signatures;
    handler.src_provider = rnp_verify_src_provider;
    handler.dest_provider = rnp_verify_dest_provider;
    handler.on_recipients = rnp_verify_on_recipients;
    handler.on_decryption_start = rnp_verify_on_decryption_start;
    handler.on_decryption_info = rnp_verify_on_decryption_info;
    handler.on_decryption_done = rnp_verify_on_decryption_done;
    handler.param = op;
    handler.ctx = &ctx;

    result.findings.clear();
    /* Self-contained timestamp signature verification hashes no document data. The common
     * detached verification path expects a data source, so hand it an empty one: the
     * timestamp hash contexts are never fed bytes (see Signature::is_timestamp()). */
    std::unique_ptr<rnp_input_st> timestamp_source;
    if (op->request().timestamp && !op->detached_input) {
        timestamp_source.reset(new (std::nothrow) rnp_input_st());
        if (!timestamp_source) {
            op->abort_execution();
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
        ret = init_mem_src(&timestamp_source->src, "", 0, false);
        if (ret) {
            op->abort_execution();
            return ret; // LCOV_EXCL_LINE
        }
        op->detached_input = timestamp_source.get();
    }
    rnp::DigestSource input_src;
    rnp::DigestSource detached_src;
    rnp::DigestDest   output_dst;
    bool              wrapped = input_src.wrap(op->input->src, result.input_digest);
    if (wrapped && op->detached_input) {
        wrapped = detached_src.wrap(op->detached_input->src, result.source_digest);
    }
    if (wrapped && op->output) {
        wrapped = output_dst.wrap(op->output->dst, result.output_digest);
    }
    if (!wrapped) {
        ret = RNP_ERROR_OUT_OF_MEMORY;
    } else {
        op->digest_source = op->detached_input ? &detached_src : nullptr;
        op->digest_dest = op->output ? &output_dst : nullptr;
        ret = process_pgp_source(&handler, input_src.get());
        result.findings.insert(
          result.findings.end(), ctx.security_findings.begin(), ctx.security_findings.end());
        op->decrypt_kparam = nullptr;
        op->digest_source = nullptr;
        op->digest_dest = nullptr;
        output_dst.flush();
        input_src.close();
        detached_src.close();
    }
    if (timestamp_source) {
        op->detached_input = nullptr;
    }
    /* For hidden recipients, patch used_recipient with the actual key id that was used.
     * kparam.last still points to the key that succeeded: the stream-parse loop breaks
     * immediately after a successful encrypted_try_key(), so the key provider is not
     * called again after that point, and an earlier sweep cut off by the try limit has
     * released it via ffi_decrypt_hidden_search_finished(). */
    if (kparam.has_hidden && kparam.last && op->result().used_recipient) {
        op->result().used_recipient->keyid = kparam.last->keyid();
    }
    /* Allow to decrypt data ignoring the signatures check if requested */
    if (op->request().ignore_sigs && op->result().validated &&
        (ret == RNP_ERROR_SIGNATURE_INVALID)) {
        ret = RNP_SUCCESS;
    }
    /* Allow to require all signatures be valid */
    if (op->request().require_all_sigs && !ret) {
        for (auto &sig : op->result().signatures) {
            if (sig.verify_status) {
                ret = RNP_ERROR_SIGNATURE_INVALID;
                break;
            }
        }
    }
    if (ret) {
        op->result().clear_session_key();
    } else {
        op->result().set_session_key(ctx.used_session_key_alg, ctx.used_session_key);
    }
    if (op->output) {
        dst_flush(&op->output->dst);
        op->output->keep = ret == RNP_SUCCESS;
    }
    result.input_digest.finish();
    result.output_digest.finish();
    result.source_digest.finish();
    fill_verify_receipt(op, started, op->ffi->context.time(), ret);
    result.status = ret;
    op->end_execution();
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_signature_count(rnp_op_verify_t op, size_t *count)
try {
    if (!op || !count) {
        return RNP_ERROR_NULL_POINTER;
    }

    *count = op->result().signatures.size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_signature_at(rnp_op_verify_t op, size_t idx, rnp_op_verify_signature_t *sig)
try {
    if (!op || !sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (idx >= op->result().signatures.size()) {
        FFI_LOG(op->ffi, "Invalid signature index: %zu", idx);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *sig = &op->result().signatures[idx];
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_file_info(rnp_op_verify_t op, char **filename, uint32_t *mtime)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (mtime) {
        *mtime = op->result().lithdr.timestamp;
    }
    if (!filename) {
        return RNP_SUCCESS;
    }
    const std::string fname(op->result().lithdr.fname, op->result().lithdr.fname_len);
    return ret_str_value(fname.c_str(), filename);
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_format(rnp_op_verify_t op, char *format)
try {
    if (!op || !format) {
        return RNP_ERROR_NULL_POINTER;
    }
    *format = (char) op->result().lithdr.format;
    return RNP_SUCCESS;
}
FFI_GUARD

static const char *
get_protection_mode(rnp_op_verify_t op)
{
    if (!op->result().encrypted) {
        return "none";
    }
    if (op->result().mdc) {
        return "cfb-mdc";
    }
    if (op->result().aead == PGP_AEAD_NONE) {
        return "cfb";
    }
    switch (op->result().aead) {
    case PGP_AEAD_EAX:
        return "aead-eax";
    case PGP_AEAD_OCB:
        return "aead-ocb";
    case PGP_AEAD_GCM:
        return "aead-gcm";
    default:
        return "aead-unknown";
    }
}

static const char *
get_protection_cipher(rnp_op_verify_t op)
{
    if (!op->result().encrypted) {
        return "none";
    }
    const char *name =
      alg_name_by_id(rnp::registry::AlgType::SymmetricCipher, op->result().salg);
    return name ? name : "unknown";
}

rnp_result_t
rnp_op_verify_get_protection_info(rnp_op_verify_t op, char **mode, char **cipher, bool *valid)
try {
    if (!op || (!mode && !cipher && !valid)) {
        return RNP_ERROR_NULL_POINTER;
    }

    if (mode) {
        *mode = strdup(get_protection_mode(op));
        if (!*mode) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    }
    if (cipher) {
        *cipher = strdup(get_protection_cipher(op));
        if (!*cipher) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    }
    if (valid) {
        *valid = op->result().validated;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_recipient_count(rnp_op_verify_t op, size_t *count)
try {
    if (!op || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    *count = op->result().recipients.size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_used_recipient(rnp_op_verify_t op, rnp_recipient_handle_t *recipient)
try {
    if (!op || !recipient) {
        return RNP_ERROR_NULL_POINTER;
    }
    *recipient = op->result().used_recipient;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_recipient_at(rnp_op_verify_t         op,
                               size_t                  idx,
                               rnp_recipient_handle_t *recipient)
try {
    if (!op || !recipient) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (idx >= op->result().recipients.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *recipient = &op->result().recipients[idx];
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_recipient_get_keyid(rnp_recipient_handle_t recipient, char **keyid)
try {
    if (!recipient || !keyid) {
        return RNP_ERROR_NULL_POINTER;
    }
    return ret_keyid(recipient->keyid, keyid);
}
FFI_GUARD

rnp_result_t
rnp_recipient_get_alg(rnp_recipient_handle_t recipient, char **alg)
try {
    if (!recipient || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    return get_pk_alg_value(recipient->palg, alg);
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_symenc_count(rnp_op_verify_t op, size_t *count)
try {
    if (!op || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    *count = op->result().symencs.size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_used_symenc(rnp_op_verify_t op, rnp_symenc_handle_t *symenc)
try {
    if (!op || !symenc) {
        return RNP_ERROR_NULL_POINTER;
    }
    *symenc = op->result().used_symenc;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_symenc_at(rnp_op_verify_t op, size_t idx, rnp_symenc_handle_t *symenc)
try {
    if (!op || !symenc) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (idx >= op->result().symencs.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *symenc = &op->result().symencs[idx];
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_symenc_get_cipher(rnp_symenc_handle_t symenc, char **cipher)
try {
    if (!symenc || !cipher) {
        return RNP_ERROR_NULL_POINTER;
    }
    return get_alg_value(rnp::registry::AlgType::SymmetricCipher, symenc->alg, cipher);
}
FFI_GUARD

rnp_result_t
rnp_symenc_get_aead_alg(rnp_symenc_handle_t symenc, char **alg)
try {
    if (!symenc || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    return get_alg_value(rnp::registry::AlgType::Aead, symenc->aalg, alg);
}
FFI_GUARD

rnp_result_t
rnp_symenc_get_hash_alg(rnp_symenc_handle_t symenc, char **alg)
try {
    if (!symenc || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    return get_alg_value(rnp::registry::AlgType::Hash, symenc->halg, alg);
}
FFI_GUARD

rnp_result_t
rnp_symenc_get_s2k_type(rnp_symenc_handle_t symenc, char **type)
try {
    if (!symenc || !type) {
        return RNP_ERROR_NULL_POINTER;
    }
    return get_map_value(s2k_type_map, symenc->s2k_type, type);
}
FFI_GUARD

rnp_result_t
rnp_symenc_get_s2k_iterations(rnp_symenc_handle_t symenc, uint32_t *iterations)
try {
    if (!symenc || !iterations) {
        return RNP_ERROR_NULL_POINTER;
    }
    *iterations = symenc->iterations;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_destroy(rnp_op_verify_t op)
try {
    delete op;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_set_receipt_operation(rnp_op_verify_t op, const char *operation)
try {
    if (!op || !operation) {
        return RNP_ERROR_NULL_POINTER;
    }
    if ((strcmp(operation, "verify") != 0) && (strcmp(operation, "decrypt") != 0)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().receipt_operation = operation;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_receipt(rnp_op_verify_t op, char **receipt)
try {
    if (!op || !receipt) {
        return RNP_ERROR_NULL_POINTER;
    }
    *receipt = nullptr;
    if (!op->executed() && op->result().receipt.operation.empty()) {
        return RNP_ERROR_BAD_STATE;
    }
    return ret_str_value(op->result().receipt.canonical_json().c_str(), receipt);
}
FFI_GUARD

rnp_result_t
rnp_op_verify_signature_get_status(rnp_op_verify_signature_t sig)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    return sig->verify_status;
}
FFI_GUARD

static rnp_result_t
fill_security_finding(const rnp::SecurityFinding &finding,
                      char **                     type,
                      char **                     algorithm,
                      char **                     operation,
                      char **                     verdict,
                      char **                     rule,
                      char **                     origin,
                      char **                     source)
{
    if (type) {
        rnp_result_t ret = ret_str_value(security_feature_type_type_str(finding.type), type);
        if (ret) {
            return ret;
        }
    }
    if (algorithm) {
        std::string alg = finding.algorithm;
        if (alg.empty()) {
            alg = security_feature_algorithm_name(finding.type, finding.feature);
        }
        rnp_result_t ret = ret_str_value(alg.c_str(), algorithm);
        if (ret) {
            return ret;
        }
    }
    if (operation) {
        rnp_result_t ret = ret_str_value(rnp::security_action_name(finding.action), operation);
        if (ret) {
            return ret;
        }
    }
    if (verdict) {
        rnp_result_t ret = ret_str_value(rnp::security_verdict_name(finding.verdict), verdict);
        if (ret) {
            return ret;
        }
    }
    if (rule) {
        rnp_result_t ret = ret_str_value(finding.rule.c_str(), rule);
        if (ret) {
            return ret;
        }
    }
    if (origin) {
        rnp_result_t ret = ret_str_value(rnp::rule_origin_name(finding.origin), origin);
        if (ret) {
            return ret;
        }
    }
    if (source) {
        rnp_result_t ret = ret_str_value(finding.source.c_str(), source);
        if (ret) {
            return ret;
        }
    }
    return RNP_SUCCESS;
}

rnp_result_t
rnp_op_verify_get_findings_count(rnp_op_verify_t op, size_t *count)
try {
    if (!op || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    *count = op->result().findings.size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_get_finding_at(rnp_op_verify_t op,
                             size_t          idx,
                             char **         type,
                             char **         algorithm,
                             char **         operation,
                             char **         verdict,
                             char **         rule,
                             char **         origin,
                             char **         source)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (idx >= op->result().findings.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return fill_security_finding(
      op->result().findings[idx], type, algorithm, operation, verdict, rule, origin, source);
}
FFI_GUARD

rnp_result_t
rnp_op_verify_signature_get_findings_count(rnp_op_verify_signature_t sig, size_t *count)
try {
    if (!sig || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    *count = sig->findings.size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_signature_get_finding_at(rnp_op_verify_signature_t sig,
                                       size_t                    idx,
                                       char **                   type,
                                       char **                   algorithm,
                                       char **                   operation,
                                       char **                   verdict,
                                       char **                   rule,
                                       char **                   origin,
                                       char **                   source)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (idx >= sig->findings.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return fill_security_finding(
      sig->findings[idx], type, algorithm, operation, verdict, rule, origin, source);
}
FFI_GUARD

rnp_result_t
rnp_op_verify_signature_get_handle(rnp_op_verify_signature_t sig,
                                   rnp_signature_handle_t *  handle)
try {
    if (!sig || !handle) {
        return RNP_ERROR_NULL_POINTER;
    }

    std::unique_ptr<rnp::Signature> subsig(new rnp::Signature(sig->sig_pkt));
    *handle = new rnp_signature_handle_st(sig->ffi, nullptr, nullptr, true);
    (*handle)->sig = subsig.release();
    (*handle)->sig->validity = sig->validity;

    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_signature_get_hash(rnp_op_verify_signature_t sig, char **hash)
try {
    if (!sig || !hash) {
        return RNP_ERROR_NULL_POINTER;
    }
    return get_alg_value(rnp::registry::AlgType::Hash, sig->sig_pkt.halg, hash);
}
FFI_GUARD

static rnp_key_handle_t
get_signer_handle(rnp_ffi_t ffi, const pgp::pkt::Signature &sig)
{
    // search the stores
    auto *pub = ffi->pubring->get_signer(sig);
    auto *sec = ffi->secring->get_signer(sig);
    if (!pub && !sec) {
        return nullptr;
    }
    return new rnp_key_handle_st(ffi, pub, sec);
}

rnp_result_t
rnp_op_verify_signature_get_key(rnp_op_verify_signature_t sig, rnp_key_handle_t *key)
try {
    if (!sig || !key) {
        return RNP_ERROR_NULL_POINTER;
    }
    *key = get_signer_handle(sig->ffi, sig->sig_pkt);
    return *key ? RNP_SUCCESS : RNP_ERROR_KEY_NOT_FOUND;
}
FFI_GUARD

rnp_result_t
rnp_op_verify_signature_get_times(rnp_op_verify_signature_t sig,
                                  uint32_t *                create,
                                  uint32_t *                expires)
try {
    if (create) {
        *create = sig->sig_pkt.creation();
    }
    if (expires) {
        *expires = sig->sig_pkt.expiration();
    }

    return RNP_SUCCESS;
}
FFI_GUARD

static nlohmann::ordered_json
batch_signature_json(rnp_ffi_t ffi, const rnp_op_verify_signature_st &sig)
{
    nlohmann::ordered_json jso = nlohmann::ordered_json::object();
    rnp::json::add(jso, "status", rnp_result_to_string(sig.verify_status));
    jso["result"] = (int) sig.verify_status;
    jso["valid"] = sig.verify_status == RNP_SUCCESS;
    if (sig.sig_pkt.halg != PGP_HASH_UNKNOWN) {
        const char *hash = alg_name_by_id(rnp::registry::AlgType::Hash, sig.sig_pkt.halg);
        if (hash) {
            rnp::json::add(jso, "hash", hash);
        }
    }
    const char *key_type = pk_alg_name_by_id(sig.sig_pkt.palg);
    if (key_type) {
        rnp::json::add(jso, "key_type", key_type);
    }
    rnp::json::add(jso, "version", (int) sig.sig_pkt.version);
    rnp::json::add(jso, "creation", (uint64_t) sig.sig_pkt.creation());
    rnp::json::add(jso, "expiration", (uint64_t) sig.sig_pkt.expiration());

    nlohmann::ordered_json signer = nlohmann::ordered_json::object();
    rnp::Key              *key = nullptr;
    if (ffi) {
        auto *pub = ffi->pubring ? ffi->pubring->get_signer(sig.sig_pkt) : nullptr;
        auto *sec = ffi->secring ? ffi->secring->get_signer(sig.sig_pkt) : nullptr;
        key = sec ? sec : pub;
    }
    if (key) {
        rnp::json::add(
          signer, "fingerprint", rnp::bin_to_hex(key->fp().data(), key->fp().size()));
        rnp::json::add(
          signer, "keyid", rnp::bin_to_hex(key->keyid().data(), key->keyid().size()));
        const char *alg = pk_alg_name_by_id(key->alg());
        if (alg) {
            rnp::json::add(signer, "algorithm", alg);
        }
    } else {
        if (sig.sig_pkt.has_keyfp()) {
            auto fp = sig.sig_pkt.keyfp();
            rnp::json::add(signer, "fingerprint", rnp::bin_to_hex(fp.data(), fp.size()));
        }
        if (sig.sig_pkt.has_keyid()) {
            auto kid = sig.sig_pkt.keyid();
            bool nonzero = false;
            for (auto byte : kid) {
                nonzero = nonzero || byte;
            }
            if (nonzero) {
                rnp::json::add(signer, "keyid", rnp::bin_to_hex(kid.data(), kid.size()));
            }
        }
    }
    if (!signer.empty()) {
        jso["signer"] = std::move(signer);
    }

    nlohmann::ordered_json errors = nlohmann::ordered_json::array();
    for (int err : sig.validity.errors()) {
        nlohmann::ordered_json e = nlohmann::ordered_json::object();
        e["result"] = err;
        rnp::json::add(e, "message", rnp_result_to_string((rnp_result_t) err));
        errors.push_back(std::move(e));
    }
    jso["errors"] = std::move(errors);
    return jso;
}

rnp_result_t
rnp_verify_detached_batch(rnp_ffi_t                 ffi,
                          const uint8_t            *data,
                          size_t                    data_len,
                          const uint8_t            *signatures[],
                          const size_t              signature_lens[],
                          size_t                    signature_count,
                          rnp_verify_batch_callback callback,
                          void                     *userdata)
try {
    if (!ffi || !signatures || !signature_lens || !callback) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!data && data_len) {
        return RNP_ERROR_NULL_POINTER;
    }
    if ((signature_count == 0) || (signature_count > RNP_VERIFY_BATCH_MAX)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    for (size_t i = 0; i < signature_count; i++) {
        if (!signatures[i] && signature_lens[i]) {
            return RNP_ERROR_NULL_POINTER;
        }
    }

    for (size_t idx = 0; idx < signature_count; idx++) {
        rnp_input_t     data_input = nullptr;
        rnp_input_t     sig_input = nullptr;
        rnp_op_verify_t op = nullptr;
        rnp_result_t    status = RNP_SUCCESS;
        rnp_result_t    ret = rnp_input_from_memory(&data_input, data, data_len, false);
        if (!ret) {
            ret =
              rnp_input_from_memory(&sig_input, signatures[idx], signature_lens[idx], false);
        }
        if (!ret) {
            ret = rnp_op_verify_detached_create(&op, ffi, data_input, sig_input);
        }

        nlohmann::ordered_json jso = nlohmann::ordered_json::object();
        jso["index"] = idx;
        nlohmann::ordered_json sigs = nlohmann::ordered_json::array();
        size_t                 sigcount = 0;
        if (!ret) {
            ret = rnp_op_verify_execute(op);
            if (rnp_op_verify_get_signature_count(op, &sigcount) != RNP_SUCCESS) {
                sigcount = 0;
            }
            rnp_result_t first_error = RNP_SUCCESS;
            bool         have_error = false;
            size_t       parsed = 0;
            for (size_t i = 0; i < sigcount; i++) {
                rnp_op_verify_signature_t vsig = nullptr;
                if (rnp_op_verify_get_signature_at(op, i, &vsig) || !vsig) {
                    continue;
                }
                parsed++;
                sigs.push_back(batch_signature_json(ffi, *vsig));
                if (vsig->verify_status != RNP_SUCCESS) {
                    if (!have_error) {
                        first_error = vsig->verify_status;
                        have_error = true;
                    }
                }
            }
            if (!parsed) {
                status = ret;
            } else if (have_error) {
                status = ((ret == RNP_SUCCESS) || (ret == RNP_ERROR_SIGNATURE_INVALID)) ?
                           first_error :
                           ret;
            } else {
                status = ret;
            }
        } else {
            status = ret;
        }
        rnp::json::add(jso, "status", rnp_result_to_string(status));
        jso["result"] = (int) status;
        jso["valid"] = status == RNP_SUCCESS;
        if (status != RNP_SUCCESS) {
            rnp::json::add(jso, "error", rnp_result_to_string(status));
        }
        jso["signatures"] = std::move(sigs);
        if (op) {
            rnp_op_verify_destroy(op);
        }
        if (sig_input) {
            rnp_input_destroy(sig_input);
        }
        if (data_input) {
            rnp_input_destroy(data_input);
        }
        std::string result = rnp::json::dump_pretty(jso);
        callback(idx, status, result.c_str(), userdata);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp::ffi::decrypt_once(rnp_ffi_t ffi, const DecryptRequest &request, DecryptResult &result)
{
    rnp_op_verify_t op = NULL;
    rnp_result_t    ret = rnp_op_verify_create(&op, ffi, request.input, request.output);
    if (ret) {
        result.status = ret;
        return ret; // LCOV_EXCL_LINE
    }
    op->request() = request.verify_request();
    ret = rnp_op_verify_execute(op);
    rnp_op_verify_destroy(op);
    result.status = ret;
    return ret;
}

rnp_result_t
rnp_decrypt(rnp_ffi_t ffi, rnp_input_t input, rnp_output_t output)
try {
    // checks
    if (!ffi || !input || !output) {
        return RNP_ERROR_NULL_POINTER;
    }

    rnp::ffi::DecryptRequest request;
    request.input = input;
    request.output = output;
    rnp::ffi::DecryptResult result;
    return rnp::ffi::decrypt_once(ffi, request, result);
}
FFI_GUARD

static rnp_result_t
rnp_locate_key_int(rnp_ffi_t             ffi,
                   const rnp::KeySearch &locator,
                   rnp_key_handle_t *    handle,
                   bool                  require_secret = false)
{
    // search pubring
    auto *pub = ffi->pubring->search(locator);
    // search secring
    auto *sec = ffi->secring->search(locator);

    if (require_secret && !sec) {
        *handle = nullptr;
        return RNP_SUCCESS;
    }

    if (pub || sec) {
        *handle = new rnp_key_handle_st(ffi, pub, sec);
    } else {
        *handle = nullptr;
    }
    return RNP_SUCCESS;
}

rnp_result_t
rnp_locate_key(rnp_ffi_t         ffi,
               const char *      identifier_type,
               const char *      identifier,
               rnp_key_handle_t *handle)
try {
    // checks
    if (!ffi || !identifier_type || !identifier || !handle) {
        return RNP_ERROR_NULL_POINTER;
    }

    // figure out the identifier type
    auto search = rnp::KeySearch::create(identifier_type, identifier);
    if (!search) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return rnp_locate_key_int(ffi, *search, handle);
}
FFI_GUARD

rnp_result_t
rnp_key_export(rnp_key_handle_t handle, rnp_output_t output, uint32_t flags)
try {
    pgp_dest_t *dst = NULL;
    pgp_dest_t  armordst = {};

    // checks
    if (!handle || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::ffi::ExportKeyRequest request;
    rnp_result_t               ret = rnp::ffi::export_key_request(handle->ffi, flags, request);
    if (ret) {
        return ret;
    }
    dst = &output->dst;
    rnp::Key *     key = nullptr;
    rnp::KeyStore *store = nullptr;
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    /* A persistent symmetric key has no public representation
     * (draft-ietf-openpgp-persistent-symmetric-keys, section 6): refuse a
     * public export up front. Resolving the key below would otherwise hand
     * back its secret-only representation, and write_xfer() would put the
     * secret key material into a file labelled as a public key. */
    if (request.public_key) {
        rnp::Key *psk = handle->pub ? handle->pub : handle->sec;
        if (psk && (psk->alg() == PGP_PKA_PERSISTENT_SYMMETRIC)) {
            FFI_LOG(handle->ffi,
                    "a persistent symmetric key cannot be exported without its secret "
                    "part");
            return RNP_ERROR_NO_SUITABLE_KEY;
        }
    }
#endif
    if (request.public_key) {
        key = get_key_require_public(handle);
        store = handle->ffi->pubring;
    } else {
        key = get_key_require_secret(handle);
        store = handle->ffi->secring;
    }
    /* check for any unrecognized flags */
    ret = request.validate_remaining(handle->ffi);
    if (ret) {
        return ret;
    }
    // make sure we found our key
    if (!key) {
        FFI_LOG(handle->ffi, "no suitable key found");
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    // only PGP packets supported for now
    if (key->format != rnp::KeyFormat::GPG && key->format != rnp::KeyFormat::KBX) {
        return RNP_ERROR_NOT_IMPLEMENTED;
    }
    if (request.armored) {
        auto msgtype = key->is_secret() ? PGP_ARMORED_SECRET_KEY : PGP_ARMORED_PUBLIC_KEY;
        rnp_result_t res = init_armored_dst(&armordst, &output->dst, msgtype);
        if (res) {
            return res;
        }
        dst = &armordst;
    }
    // write
    if (key->is_primary()) {
        // primary key, write just the primary or primary and all subkeys
        key->write_xfer(*dst, request.subkeys ? store : NULL, request.public_primary);
        if (dst->werr) {
            return RNP_ERROR_WRITE;
        }
    } else {
        // subkeys flag is only valid for primary
        if (request.subkeys) {
            FFI_LOG(handle->ffi, "export with subkeys requested but key is not primary");
            return RNP_ERROR_BAD_PARAMETERS;
        }
        // subkey, write the primary + this subkey only
        auto *primary = store->primary_key(*key);
        if (!primary) {
            // shouldn't happen
            return RNP_ERROR_GENERIC;
        }
        primary->write_xfer(*dst, NULL, request.public_primary);
        if (dst->werr) {
            return RNP_ERROR_WRITE;
        }
        key->write_xfer(*dst);
        if (dst->werr) {
            return RNP_ERROR_WRITE;
        }
    }
    if (request.armored) {
        /* the armor tail is flushed to the underlying destination here, so a
         * write failure must be reported instead of silently turning into a
         * successful export of truncated data (issue #1168) */
        if (dst_finish(&armordst)) {
            dst_close(&armordst, true);
            return RNP_ERROR_WRITE;
        }
        dst_close(&armordst, false);
    }
    output->keep = true;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_export_autocrypt(rnp_key_handle_t key,
                         rnp_key_handle_t subkey,
                         const char *     uid,
                         rnp_output_t     output,
                         uint32_t         flags)
try {
    if (!key || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::ffi::ExportAutocryptRequest request;
    rnp_result_t ret = rnp::ffi::export_autocrypt_request(key->ffi, flags, request);
    if (ret) {
        return ret;
    }
    /* Get the primary key */
    auto *primary = get_key_prefer_public(key);
    ensure_key_validated(key, primary);
    if (!primary || !primary->is_primary() || !primary->usable_for(PGP_OP_VERIFY)) {
        FFI_LOG(key->ffi, "No valid signing primary key");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* Get encrypting subkey(s) */
    rnp::Key *sub = nullptr;
    rnp::Key *pqc_sub = nullptr;
    if (subkey) {
        sub = get_key_prefer_public(subkey);
        ensure_key_validated(subkey, sub);
        if (!sub || sub->is_primary() || !sub->usable_for(PGP_OP_ENCRYPT)) {
            FFI_LOG(key->ffi, "No encrypting subkey");
            return RNP_ERROR_KEY_NOT_FOUND;
        }
    } else {
        /* Auto-select: find the best traditional (non-PQC) and PQC encryption subkeys.
         * For v4 keys, PQC means ML-KEM-768+X25519 (PGP_PKA_KYBER768_X25519). */
        for (auto &fp : primary->subkey_fps()) {
            rnp::KeyFingerprintSearch search(fp);
            rnp::Key *cur = key->ffi->key_provider.request_key(search, PGP_OP_ENCRYPT, false);
            if (!cur || !cur->usable_for(PGP_OP_ENCRYPT)) {
                continue;
            }
#if defined(ENABLE_PQC)
            if (cur->is_pqc()) {
                if (!pqc_sub || cur->creation() > pqc_sub->creation()) {
                    pqc_sub = cur;
                }
                continue;
            }
#endif
            if (!sub || cur->creation() > sub->creation()) {
                sub = cur;
            }
        }
        if (!sub && !pqc_sub) {
            FFI_LOG(key->ffi, "No encrypting subkey");
            return RNP_ERROR_KEY_NOT_FOUND;
        }
        /* If only a PQC subkey is available, export it as the sole subkey. */
        if (!sub) {
            sub = pqc_sub;
            pqc_sub = nullptr;
        }
    }
    /* Get userid */
    size_t uididx = primary->uid_count();
    if (uid) {
        for (size_t idx = 0; idx < primary->uid_count(); idx++) {
            if (primary->get_uid(idx).str == uid) {
                uididx = idx;
                break;
            }
        }
    } else {
        if (primary->uid_count() > 1) {
            FFI_LOG(key->ffi, "Ambiguous userid");
            return RNP_ERROR_BAD_PARAMETERS;
        }
        uididx = 0;
    }
    if (uididx >= primary->uid_count()) {
        FFI_LOG(key->ffi, "Userid not found");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    /* Check whether base64 is requested */
    bool         res = false;
    rnp_result_t fret = RNP_SUCCESS;
    if (request.base64) {
        rnp::ArmoredDest armor(output->dst, PGP_ARMORED_BASE64);
        res = primary->write_autocrypt(armor.dst(), *sub, uididx, pqc_sub);
        /* the armor tail is written by the finish: its failure must not be lost,
         * see issue #1168 */
        if (res && dst_finish(&armor.dst())) {
            fret = RNP_ERROR_WRITE;
            res = false;
        }
    } else {
        res = primary->write_autocrypt(output->dst, *sub, uididx, pqc_sub);
    }
    if (res) {
        output->keep = true;
    }
    return res ? RNP_SUCCESS : (fret ? fret : RNP_ERROR_BAD_PARAMETERS);
}
FFI_GUARD

static rnp::Key *
rnp_key_get_revoker(rnp_key_handle_t key)
{
    auto *exkey = get_key_prefer_public(key);
    if (!exkey) {
        return NULL;
    }
    if (exkey->is_subkey()) {
        return key->ffi->secring->primary_key(*exkey);
    }
    if (auto *seckey = get_key_require_secret(key)) {
        return seckey;
    }
    /* Search the secret keyring for a key designated as a revoker. */
    for (size_t idx = 0; idx < exkey->revoker_count(); idx++) {
        auto *revoker = key->ffi->secring->get_key(exkey->get_revoker(idx));
        if (!revoker) {
            continue;
        }
        if (revoker->has_secret() || revoker->is_on_token() || revoker->has_tpm()) {
            return revoker;
        }
    }
    return NULL;
}

static bool
fill_revocation_reason(rnp_ffi_t        ffi,
                       rnp::Revocation &revinfo,
                       const char *     code,
                       const char *     reason)
{
    revinfo = {};
    if (code && !str_to_revocation_type(code, &revinfo.code)) {
        FFI_LOG(ffi, "Wrong revocation code: %s", code);
        return false;
    }
    if (revinfo.code > PGP_REVOCATION_RETIRED) {
        FFI_LOG(ffi, "Wrong key revocation code: %d", (int) revinfo.code);
        return false;
    }
    if (reason) {
        revinfo.reason = reason;
    }
    return true;
}

static rnp_result_t
rnp_key_get_revocation(rnp_ffi_t            ffi,
                       rnp::Key *           key,
                       rnp::Key *           revoker,
                       const char *         hash,
                       const char *         code,
                       const char *         reason,
                       pgp::pkt::Signature &sig)
{
    if (!hash) {
        hash = DEFAULT_HASH_ALG;
    }
    pgp_hash_alg_t halg = PGP_HASH_UNKNOWN;
    if (!str_to_hash_alg(hash, &halg)) {
        FFI_LOG(ffi, "Unknown hash algorithm: %s", hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::Revocation revinfo;
    if (!fill_revocation_reason(ffi, revinfo, code, reason)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* unlock the secret key if needed; token keys are unlocked by the card */
    rnp::KeyLocker revlock(*revoker);
    if (!revoker->is_on_token() && !revoker->has_tpm() && revoker->is_locked()) {
        if (rnp_result_t policy =
              revoker->check_protection_policy(ffi->context, rnp::SecurityAction::Decrypt)) {
            FFI_LOG(ffi, "Key protection parameters are disallowed by the security profile");
            return policy;
        }
        if (!revoker->unlock(ffi->pass_provider, PGP_OP_UNLOCK, &ffi->context)) {
            FFI_LOG(ffi, "Failed to unlock secret key");
            return RNP_ERROR_BAD_PASSWORD;
        }
    }
    try {
        revoker->gen_revocation(
          revinfo, halg, key->pkt(), sig, ffi->context, &ffi->pass_provider);
    } catch (const rnp::rnp_exception &e) {
        FFI_LOG(ffi, "Failed to generate revocation signature: %s", e.what());
        return e.code();
    } catch (const std::exception &e) {
        FFI_LOG(ffi, "Failed to generate revocation signature: %s", e.what());
        return RNP_ERROR_BAD_STATE;
    }
    return RNP_SUCCESS;
}

/* rnp_key_revoke() and rnp_key_export_revocation() must agree on who may issue
 * a revocation signature: only a primary key or a certifying key which holds
 * the secret key material (issue #751), and never a persistent symmetric key
 * (section 6.1 of the draft). The validity is deliberately not required: an
 * invalid key is exactly the one that may need revoking. */
static rnp_result_t
check_revocation_issuer(rnp_key_handle_t key, rnp::Key *exkey, rnp::Key *revoker)
{
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if (exkey->alg() == PGP_PKA_PERSISTENT_SYMMETRIC) {
        FFI_LOG(key->ffi, "A persistent symmetric key cannot be revoked");
        return RNP_ERROR_BAD_PARAMETERS;
    }
#endif
    if (!((revoker->is_primary()) || (revoker->can_certify())) ||
        (!revoker->has_secret() && !revoker->is_on_token() && !revoker->has_tpm())) {
        FFI_LOG(key->ffi, "Revoker key cannot issue certifications");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}

rnp_result_t
rnp_key_export_revocation(rnp_key_handle_t key,
                          rnp_output_t     output,
                          uint32_t         flags,
                          const char *     hash,
                          const char *     code,
                          const char *     reason)
try {
    if (!key || !key->ffi || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::ffi::ExportRevocationRequest request;
    rnp_result_t ret = rnp::ffi::export_revocation_request(key->ffi, flags, request);
    if (ret) {
        return ret;
    }

    auto *exkey = get_key_prefer_public(key);
    if (!exkey || !exkey->is_primary()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *revoker = rnp_key_get_revoker(key);
    if (!revoker) {
        FFI_LOG(key->ffi, "Revoker secret key not found");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (rnp_result_t issuerret = check_revocation_issuer(key, exkey, revoker)) {
        return issuerret;
    }

    pgp::pkt::Signature sig;
    ret = rnp_key_get_revocation(key->ffi, exkey, revoker, hash, code, reason, sig);
    if (ret) {
        return ret;
    }

    if (request.armored) {
        rnp::ArmoredDest armor(output->dst, PGP_ARMORED_PUBLIC_KEY);
        sig.write(armor.dst());
        ret = armor.werr();
        /* the armor tail is written by the finish: its failure must not be lost,
         * see issue #1168 */
        if (dst_finish(&armor.dst())) {
            ret = RNP_ERROR_WRITE;
        }
        dst_flush(&armor.dst());
    } else {
        sig.write(output->dst);
        ret = output->dst.werr;
        dst_flush(&output->dst);
    }
    output->keep = !ret;
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_key_revoke(
  rnp_key_handle_t key, uint32_t flags, const char *hash, const char *code, const char *reason)
try {
    if (!key || !key->ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (flags) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    auto *exkey = get_key_prefer_public(key);
    if (!exkey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *revoker = rnp_key_get_revoker(key);
    if (!revoker) {
        FFI_LOG(key->ffi, "Revoker secret key not found");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (rnp_result_t ret = check_revocation_issuer(key, exkey, revoker)) {
        return ret;
    }

    pgp::pkt::Signature sig;
    rnp_result_t        ret =
      rnp_key_get_revocation(key->ffi, exkey, revoker, hash, code, reason, sig);
    if (ret) {
        return ret;
    }
    pgp_sig_import_status_t pub_status = PGP_SIG_IMPORT_STATUS_UNKNOWN_KEY;
    pgp_sig_import_status_t sec_status = PGP_SIG_IMPORT_STATUS_UNKNOWN_KEY;
    if (key->pub) {
        pub_status = key->ffi->pubring->import_signature(*key->pub, sig);
    }
    if (key->sec) {
        sec_status = key->ffi->secring->import_signature(*key->sec, sig);
    }

    if ((pub_status == PGP_SIG_IMPORT_STATUS_UNKNOWN) ||
        (sec_status == PGP_SIG_IMPORT_STATUS_UNKNOWN)) {
        return RNP_ERROR_GENERIC;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_25519_bits_tweaked(rnp_key_handle_t key, bool *result)
try {
    if (!key || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *seckey = get_key_require_secret(key);
    if (!seckey || seckey->is_locked() || (seckey->alg() != PGP_PKA_ECDH) ||
        (seckey->curve() != PGP_CURVE_25519)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto material = dynamic_cast<const pgp::ECDHKeyMaterial *>(seckey->material());
    if (!material) {
        return RNP_ERROR_BAD_STATE; // LCOV_EXCL_LINE
    }
    *result = material->x25519_bits_tweaked();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_25519_bits_tweak(rnp_key_handle_t key)
try {
    if (!key) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *seckey = get_key_require_secret(key);
    if (!seckey || seckey->is_protected() || (seckey->alg() != PGP_PKA_ECDH) ||
        (seckey->curve() != PGP_CURVE_25519)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto material = dynamic_cast<pgp::ECDHKeyMaterial *>(seckey->material());
    if (!material || !material->x25519_tweak_bits()) {
        FFI_LOG(key->ffi, "Failed to tweak 25519 key bits.");
        return RNP_ERROR_BAD_STATE;
    }
    if (!seckey->write_sec_rawpkt("", key->ffi->context)) {
        FFI_LOG(key->ffi, "Failed to update rawpkt.");
        return RNP_ERROR_BAD_STATE;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_remove(rnp_key_handle_t key, uint32_t flags)
try {
    if (!key || !key->ffi) {
        return RNP_ERROR_NULL_POINTER;
    }
    bool pub = extract_flag(flags, RNP_KEY_REMOVE_PUBLIC);
    bool sec = extract_flag(flags, RNP_KEY_REMOVE_SECRET);
    bool sub = extract_flag(flags, RNP_KEY_REMOVE_SUBKEYS);
    if (flags) {
        FFI_LOG(key->ffi, "Unknown flags: %" PRIu32, flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!pub && !sec) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (sub && get_key_prefer_public(key)->is_subkey()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (pub) {
        if (!key->ffi->pubring || !key->pub) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (!key->ffi->pubring->remove_key(*key->pub, sub)) {
            return RNP_ERROR_KEY_NOT_FOUND;
        }
        key->pub = NULL;
    }
    if (sec) {
        if (!key->ffi->secring || !key->sec) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (!key->ffi->secring->remove_key(*key->sec, sub)) {
            return RNP_ERROR_KEY_NOT_FOUND;
        }
        key->sec = NULL;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

static void
report_signature_removal(rnp_ffi_t             ffi,
                         const rnp::Key &      key,
                         rnp_key_signatures_cb sigcb,
                         void *                app_ctx,
                         rnp::Signature &      keysig,
                         bool &                remove)
{
    if (!sigcb) {
        return;
    }

    rnp_signature_handle_t sig = nullptr;
    try {
        sig = new rnp_signature_handle_st(ffi, &key, &keysig, false);
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        FFI_LOG(ffi, "Signature handle allocation failed: %s", e.what());
        return;
        /* LCOV_EXCL_END */
    }

    uint32_t action = remove ? RNP_KEY_SIGNATURE_REMOVE : RNP_KEY_SIGNATURE_KEEP;
    sigcb(ffi, app_ctx, sig, &action);
    switch (action) {
    case RNP_KEY_SIGNATURE_REMOVE:
        remove = true;
        break;
    case RNP_KEY_SIGNATURE_KEEP:
        remove = false;
        break;
    default:
        FFI_LOG(ffi, "Invalid signature removal action: %" PRIu32, action);
        break;
    }
    rnp_signature_handle_destroy(sig);
}

static bool
signature_needs_removal(rnp_ffi_t       ffi,
                        const rnp::Key &key,
                        rnp::Signature &sig,
                        uint32_t        flags)
{
    /* quick check for non-self signatures */
    bool nonself = flags & RNP_KEY_SIGNATURE_NON_SELF_SIG;
    if (nonself && key.is_primary() && !key.is_signer(sig)) {
        return true;
    }
    if (nonself && key.is_subkey()) {
        auto *primary = ffi->pubring->primary_key(key);
        if (primary && !primary->is_signer(sig)) {
            return true;
        }
    }
    /* unknown signer */
    auto *signer = ffi->pubring->get_signer(sig.sig, &ffi->key_provider);
    if (!signer && (flags & RNP_KEY_SIGNATURE_UNKNOWN_KEY)) {
        return true;
    }
    /* validate signature if didn't */
    if (signer && !sig.validity.validated()) {
        ensure_key_validated(ffi, signer);
        signer->validate_sig(key, sig, ffi->context);
    }
    /* we cannot check for invalid/expired if sig was not validated */
    if (!sig.validity.validated()) {
        return false;
    }
    if ((flags & RNP_KEY_SIGNATURE_INVALID) && !sig.validity.valid()) {
        return true;
    }
    return false;
}

static void
remove_key_signatures(rnp_ffi_t             ffi,
                      rnp::Key &            pub,
                      rnp::Key *            sec,
                      uint32_t              flags,
                      rnp_key_signatures_cb sigcb,
                      void *                app_ctx)
{
    pgp::SigIDs sigs;

    for (size_t idx = 0; idx < pub.sig_count(); idx++) {
        auto &sig = pub.get_sig(idx);
        bool  remove = signature_needs_removal(ffi, pub, sig, flags);
        report_signature_removal(ffi, pub, sigcb, app_ctx, sig, remove);
        if (remove) {
            sigs.push_back(sig.sigid);
        }
    }
    size_t deleted = pub.del_sigs(sigs);
    if (deleted != sigs.size()) {
        FFI_LOG(ffi, "Invalid deleted sigs count: %zu instead of %zu.", deleted, sigs.size());
    }
    /* delete from the secret key if any */
    if (sec && (sec != &pub)) {
        sec->del_sigs(sigs);
    }
}

rnp_result_t
rnp_key_remove_signatures(rnp_key_handle_t      handle,
                          uint32_t              flags,
                          rnp_key_signatures_cb sigcb,
                          void *                app_ctx)
try {
    if (!handle) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!flags && !sigcb) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    uint32_t origflags = flags;
    extract_flag(flags,
                 RNP_KEY_SIGNATURE_INVALID | RNP_KEY_SIGNATURE_NON_SELF_SIG |
                   RNP_KEY_SIGNATURE_UNKNOWN_KEY);
    if (flags) {
        FFI_LOG(handle->ffi, "Invalid flags: %" PRIu32, flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    flags = origflags;

    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    /* process key itself */
    auto *sec = get_key_require_secret(handle);
    remove_key_signatures(handle->ffi, *key, sec, flags, sigcb, app_ctx);

    /* process subkeys */
    for (size_t idx = 0; key->is_primary() && (idx < key->subkey_count()); idx++) {
        auto *sub = handle->ffi->pubring->get_subkey(*key, idx);
        if (!sub) {
            FFI_LOG(handle->ffi, "Failed to get subkey at idx %zu.", idx);
            continue;
        }
        auto *subsec = handle->ffi->secring->get_key(sub->fp());
        remove_key_signatures(handle->ffi, *sub, subsec, flags, sigcb, app_ctx);
    }
    /* revalidate key/subkey */
    key->revalidate(*handle->ffi->pubring);
    if (sec) {
        sec->revalidate(*handle->ffi->secring);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

static bool
pk_alg_allows_custom_curve(pgp_pubkey_alg_t pkalg)
{
    switch (pkalg) {
    case PGP_PKA_ECDH:
    case PGP_PKA_ECDSA:
    case PGP_PKA_SM2:
        return true;
    default:
        return false;
    }
}

static bool
parse_preferences(nlohmann::ordered_json &jso, rnp::UserPrefs &prefs)
{
    /* Preferred hashes */
    std::vector<std::string> strs;
    if (rnp::json::get_str_arr(jso, "hashes", strs)) {
        for (auto &str : strs) {
            pgp_hash_alg_t hash_alg = PGP_HASH_UNKNOWN;
            if (!str_to_hash_alg(str.c_str(), &hash_alg)) {
                return false;
            }
            prefs.add_hash_alg(hash_alg);
        }
    }
    /* Preferred symmetric algorithms */
    if (rnp::json::get_str_arr(jso, "ciphers", strs)) {
        for (auto &str : strs) {
            pgp_symm_alg_t symm_alg = PGP_SA_UNKNOWN;
            if (!str_to_cipher(str.c_str(), &symm_alg)) {
                return false;
            }
            prefs.add_symm_alg(symm_alg);
        }
    }
    /* Preferred compression algorithms */
    if (rnp::json::get_str_arr(jso, "compression", strs)) {
        for (auto &str : strs) {
            pgp_compression_type_t z_alg = PGP_C_UNKNOWN;
            if (!str_to_compression_alg(str.c_str(), &z_alg)) {
                return false;
            }
            prefs.add_z_alg(z_alg);
        }
    }
    /* Preferred key server */
    std::string key_server;
    if (rnp::json::get_str(jso, "key server", key_server)) {
        prefs.key_server = std::move(key_server);
    }
    /* Do not allow extra unknown keys */
    return jso.empty();
}

static rnp_result_t
check_generate_key_policy(rnp_ffi_t        ffi,
                          pgp_pubkey_alg_t alg,
                          uint32_t         bits = 0,
                          pgp_curve_t      curve = PGP_CURVE_UNKNOWN,
                          uint8_t          version = 0)
{
    if (rnp::check_public_key_subject(ffi->context.profile,
                                      alg,
                                      bits,
                                      curve,
                                      version,
                                      rnp::SecurityAction::GenerateKey,
                                      ffi->context.time()) != rnp::SecurityVerdict::Allow) {
        FFI_LOG(ffi, "Refusing to generate key with deprecated/disallowed algorithm");
        return RNP_ERROR_DEPRECATED_ALGORITHM;
    }
    return RNP_SUCCESS;
}

static rnp_result_t
check_generate_key_policy(rnp_ffi_t ffi, rnp::KeygenParams &keygen)
{
    uint32_t    bits = static_cast<uint32_t>(keygen.key_params().bits());
    pgp_curve_t curve = PGP_CURVE_UNKNOWN;
    if (auto *ecc = dynamic_cast<pgp::ECCKeyParams *>(&keygen.key_params())) {
        curve = ecc->curve();
    }
    return check_generate_key_policy(
      ffi, keygen.alg(), bits, curve, static_cast<uint8_t>(keygen.version()));
}

static std::unique_ptr<rnp::KeygenParams>
parse_keygen_params(rnp_ffi_t ffi, nlohmann::ordered_json &jso)
{
    /* Type */
    std::string      str;
    pgp_pubkey_alg_t alg = PGP_PKA_RSA;
    if (rnp::json::get_str(jso, "type", str) && !str_to_pubkey_alg(str.c_str(), &alg)) {
        return nullptr;
    }
    std::unique_ptr<rnp::KeygenParams> params(new rnp::KeygenParams(alg, ffi->context));
    /* Length */
    int bits = 0;
    if (rnp::json::get_int(jso, "length", bits)) {
        auto bit_params = dynamic_cast<pgp::BitsKeyParams *>(&params->key_params());
        if (!bit_params) {
            return nullptr;
        }
        bit_params->set_bits(bits);
    }
    /* Curve */
    if (rnp::json::get_str(jso, "curve", str)) {
        if (!pk_alg_allows_custom_curve(params->alg())) {
            return nullptr;
        }
        auto        ecc_params = dynamic_cast<pgp::ECCKeyParams *>(&params->key_params());
        pgp_curve_t curve = PGP_CURVE_UNKNOWN;
        if (!ecc_params || !curve_str_to_type(str.c_str(), &curve)) {
            return nullptr;
        }
        ecc_params->set_curve(curve);
    }
    /* Hash algorithm */
    if (rnp::json::get_str(jso, "hash", str)) {
        pgp_hash_alg_t hash = PGP_HASH_UNKNOWN;
        if (!str_to_hash_alg(str.c_str(), &hash)) {
            return nullptr;
        }
        params->set_hash(hash);
    }
    return params;
}

static bool
parse_protection(nlohmann::ordered_json &     jso,
                 rnp_key_protection_params_t &protection,
                 std::string &                password)
{
    /* The new protection password is explicit; the password provider is not used for it. */
    if (!rnp::json::get_str(jso, "password", password)) {
        return false;
    }
    /* Cipher */
    std::string str;
    if (rnp::json::get_str(jso, "cipher", str)) {
        if (!str_to_cipher(str.c_str(), &protection.symm_alg)) {
            return false;
        }
    }
    /* Mode */
    if (rnp::json::get_str(jso, "mode", str)) {
        if (!str_to_cipher_mode(str.c_str(), &protection.cipher_mode)) {
            return false;
        }
    }
    /* Iterations */
    int iterations = 0;
    if (rnp::json::get_int(jso, "iterations", iterations)) {
        protection.iterations = iterations;
    }
    /* Hash algorithm */
    if (rnp::json::get_str(jso, "hash", str)) {
        if (!str_to_hash_alg(str.c_str(), &protection.hash_alg)) {
            return false;
        }
    }
    /* Argon2 parameters, used for v6 secret key protection (RFC 9580) */
    int argon2_param = 0;
    if (rnp::json::get_int(jso, "argon2_t", argon2_param)) {
        if (argon2_param < 0) {
            return false;
        }
        protection.argon2_t = argon2_param;
    }
    if (rnp::json::get_int(jso, "argon2_p", argon2_param)) {
        if (argon2_param < 0) {
            return false;
        }
        protection.argon2_p = argon2_param;
    }
    if (rnp::json::get_int(jso, "argon2_m_kib", argon2_param)) {
        if (argon2_param < 0) {
            return false;
        }
        protection.argon2_m_kib = argon2_param;
    }
    /* Do not allow extra unknown keys */
    return jso.empty();
}

static bool
parse_keygen_common_fields(nlohmann::ordered_json &     jso,
                           uint32_t &                   usage,
                           uint32_t &                   expiry,
                           rnp_key_protection_params_t &prot,
                           std::string &                password,
                           bool &                       has_protection)
{
    has_protection = false;
    /* Key/subkey usage flags */
    std::string              str;
    std::vector<std::string> strs;
    if (rnp::json::get_str(jso, "usage", str)) {
        strs.push_back(std::move(str));
    } else {
        rnp::json::get_str_arr(jso, "usage", strs);
    }
    for (auto &st : strs) {
        uint32_t flag = 0;
        if (!str_to_key_flag(st.c_str(), &flag) || (usage & flag)) {
            return false;
        }
        usage |= flag;
    }
    /* Key/subkey expiration */
    uint64_t keyexp = 0;
    if (rnp::json::get_uint64(jso, "expiration", keyexp)) {
        if (keyexp > UINT32_MAX) {
            return false;
        }
        expiry = keyexp;
    }
    /* Protection */
    auto *obj = rnp::json::get_obj(jso, "protection");
    if (obj) {
        if (!parse_protection(*obj, prot, password)) {
            return false;
        }
        jso.erase("protection");
        has_protection = true;
    }
    return true;
}

static std::unique_ptr<rnp::KeygenParams>
parse_keygen_primary(rnp_ffi_t                    ffi,
                     nlohmann::ordered_json &     jso,
                     rnp::CertParams &            cert,
                     rnp_key_protection_params_t &prot,
                     std::string &                password,
                     bool &                       has_protection)
{
    /* Parse keygen params first */
    auto params = parse_keygen_params(ffi, jso);
    if (!params) {
        return nullptr;
    }
    /* Parse common key/subkey fields */
    if (!parse_keygen_common_fields(
          jso, cert.flags, cert.key_expiration, prot, password, has_protection)) {
        return nullptr;
    }
    /* UserID */
    std::string str;
    if (rnp::json::get_str(jso, "userid", str)) {
        if (str.size() > MAX_ID_LENGTH) {
            return nullptr;
        }
        cert.userid = std::move(str);
    }
    /* Preferences */
    auto *obj = rnp::json::get_obj(jso, "preferences");
    if (obj) {
        if (!parse_preferences(*obj, cert.prefs)) {
            return nullptr;
        }
        jso.erase("preferences");
    }
    /* Do not allow unknown extra fields */
    return jso.empty() ? std::move(params) : nullptr;
}

static std::unique_ptr<rnp::KeygenParams>
parse_keygen_sub(rnp_ffi_t                    ffi,
                 nlohmann::ordered_json &     jso,
                 rnp::BindingParams &         binding,
                 rnp_key_protection_params_t &prot,
                 std::string &                password,
                 bool &                       has_protection)
{
    /* Parse keygen params first */
    auto params = parse_keygen_params(ffi, jso);
    if (!params) {
        return nullptr;
    }
    /* Parse common with primary key fields */
    if (!parse_keygen_common_fields(
          jso, binding.flags, binding.key_expiration, prot, password, has_protection)) {
        return nullptr;
    }
    /* Do not allow unknown extra fields */
    return jso.empty() ? std::move(params) : nullptr;
}

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
static std::unique_ptr<rnp::KeygenParams>
parse_keygen_psk(rnp_ffi_t                    ffi,
                 nlohmann::ordered_json &     jso,
                 rnp_key_protection_params_t &prot,
                 std::string &                password,
                 bool &                       has_protection)
{
    /* A persistent symmetric key is a standalone packet: only the key type,
     * its symmetric key size and optional protection apply; user IDs, usage
     * flags, expiration and preferences have no place in the draft. */
    has_protection = false;
    if (jso.contains("hash")) {
        return nullptr;
    }
    auto params = parse_keygen_params(ffi, jso);
    if (!params || (params->alg() != PGP_PKA_PERSISTENT_SYMMETRIC)) {
        return nullptr;
    }
    auto *obj = rnp::json::get_obj(jso, "protection");
    if (obj) {
        if (!parse_protection(*obj, prot, password)) {
            return nullptr;
        }
        jso.erase("protection");
        has_protection = true;
    }
    return jso.empty() ? std::move(params) : nullptr;
}
#endif

static bool
gen_json_grips(char **result, const rnp::Key *primary, const rnp::Key *sub)
{
    if (!result) {
        return true;
    }

    nlohmann::ordered_json jso = nlohmann::ordered_json::object();

    char grip[PGP_KEY_GRIP_SIZE * 2 + 1];
    if (primary) {
        nlohmann::ordered_json jsoprimary = nlohmann::ordered_json::object();
        if (!rnp::hex_encode(
              primary->grip().data(), primary->grip().size(), grip, sizeof(grip)) ||
            !rnp::json::add(jsoprimary, "grip", grip)) {
            return false;
        }
        jso["primary"] = std::move(jsoprimary);
    }
    if (sub) {
        nlohmann::ordered_json jsosub = nlohmann::ordered_json::object();
        if (!rnp::hex_encode(sub->grip().data(), sub->grip().size(), grip, sizeof(grip)) ||
            !rnp::json::add(jsosub, "grip", grip)) {
            return false;
        }
        jso["sub"] = std::move(jsosub);
    }
    *result = strdup(rnp::json::dump_pretty(jso).c_str());
    return *result;
}

static rnp_result_t
gen_json_primary_key(rnp_ffi_t                          ffi,
                     rnp::KeygenParams &                keygen,
                     rnp::CertParams &                  cert,
                     const rnp_key_protection_params_t &prot,
                     const std::string &                password,
                     bool                               has_protection,
                     pgp::Fingerprint &                 fp,
                     bool                               protect)
{
    rnp::Key pub;
    rnp::Key sec;
    if (!keygen.generate(cert, sec, pub, ffi->secring->format)) {
        return RNP_ERROR_GENERIC;
    }

    if (!ffi->pubring->add_key(pub)) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    /* encrypt secret key if specified */
    if (protect && has_protection && !sec.protect(prot, password, ffi->context)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!ffi->secring->add_key(sec)) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    fp = pub.fp();
    return RNP_SUCCESS;
}

static rnp_result_t
gen_json_subkey(rnp_ffi_t                          ffi,
                rnp::KeygenParams &                keygen,
                rnp::BindingParams &               binding,
                const rnp_key_protection_params_t &prot,
                const std::string &                password,
                bool                               has_protection,
                rnp::Key &                         prim_pub,
                rnp::Key &                         prim_sec,
                pgp::Fingerprint &                 fp)
{
    if (!binding.flags) {
        /* Generate encrypt-only subkeys by default */
        binding.flags = PGP_KF_ENCRYPT;
    }
    rnp::Key pub;
    rnp::Key sec;
    if (!keygen.generate(
          binding, prim_sec, prim_pub, sec, pub, ffi->pass_provider, ffi->secring->format)) {
        return RNP_ERROR_GENERIC;
    }
    if (!ffi->pubring->add_key(pub)) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    /* encrypt subkey if specified */
    if (has_protection && !sec.protect(prot, password, ffi->context)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!ffi->secring->add_key(sec)) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    fp = pub.fp();
    return RNP_SUCCESS;
}

rnp_result_t
rnp_generate_key_json(rnp_ffi_t ffi, const char *json, char **results)
try {
    // checks
    if (!ffi || !ffi->secring || !json) {
        return RNP_ERROR_NULL_POINTER;
    }

    // parse the JSON
    nlohmann::ordered_json jso;
    try {
        jso = nlohmann::ordered_json::parse(json);
    } catch (const nlohmann::ordered_json::parse_error &e) {
        FFI_LOG(ffi, "Invalid JSON: %s", e.what());
        return RNP_ERROR_BAD_FORMAT;
    }

    // locate the appropriate sections
    rnp_result_t            ret = RNP_ERROR_GENERIC;
    nlohmann::ordered_json *jsoprimary = nullptr;
    nlohmann::ordered_json *jsosub = nullptr;
    {
        for (auto &el : jso.items()) {
            const std::string &      key = el.key();
            nlohmann::ordered_json & value = el.value();
            nlohmann::ordered_json **dest = nullptr;

            if (rnp::str_case_eq(key, "primary")) {
                dest = &jsoprimary;
            } else if (rnp::str_case_eq(key, "sub")) {
                dest = &jsosub;
            } else {
                // unrecognized key in the object
                FFI_LOG(ffi, "Unexpected key in JSON: %s", key.c_str());
                return RNP_ERROR_BAD_PARAMETERS;
            }

            // duplicate "primary"/"sub"
            if (*dest) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            *dest = &value;
        }
    }

    if (!jsoprimary && !jsosub) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if (jsoprimary) {
        auto             probe = *jsoprimary;
        std::string      type;
        pgp_pubkey_alg_t alg = PGP_PKA_RSA;
        if (rnp::json::get_str(probe, "type", type) &&
            !str_to_pubkey_alg(type.c_str(), &alg)) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (alg == PGP_PKA_PERSISTENT_SYMMETRIC) {
            /* a persistent symmetric key is a single packet, never a primary/subkey pair */
            if (jsosub) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            rnp_key_protection_params_t psk_prot = {};
            std::string                 psk_password;
            bool                        has_protection = false;
            auto                        params =
              parse_keygen_psk(ffi, *jsoprimary, psk_prot, psk_password, has_protection);
            if (!params) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (rnp_result_t ret = check_generate_key_policy(ffi, *params)) {
                return ret;
            }
            pgp_key_pkt_t secpkt;
            if (!params->generate(secpkt, true)) {
                return RNP_ERROR_KEY_GENERATION;
            }
            rnp::Key sec(secpkt);
            if (has_protection && !sec.protect(psk_prot, psk_password, ffi->context)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (!ffi->secring->add_key(sec)) {
                return RNP_ERROR_OUT_OF_MEMORY;
            }
            rnp::Key *stored = ffi->secring->get_key(sec.fp());
            if (!stored) {
                return RNP_ERROR_GENERIC;
            }
            return gen_json_grips(results, stored, NULL) ? RNP_SUCCESS :
                                                           RNP_ERROR_OUT_OF_MEMORY;
        }
    }
#endif

    rnp::CertParams                    cert;
    rnp_key_protection_params_t        prim_prot = {};
    std::string                        prim_password;
    bool                               prim_has_protection = false;
    std::unique_ptr<rnp::KeygenParams> prim_keygen;
    if (jsoprimary) {
        cert.key_expiration = DEFAULT_KEY_EXPIRATION;
        prim_keygen = parse_keygen_primary(
          ffi, *jsoprimary, cert, prim_prot, prim_password, prim_has_protection);
        if (!prim_keygen) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }

    rnp::Key *                         prim_pub = nullptr;
    rnp::Key *                         prim_sec = nullptr;
    rnp::BindingParams                 binding;
    rnp_key_protection_params_t        sub_prot = {};
    std::string                        sub_password;
    bool                               sub_has_protection = false;
    std::unique_ptr<rnp::KeygenParams> sub_keygen;
    if (jsosub) {
        if (!jsoprimary) {
            /* generate subkey only - find primary key via JSON params */
            nlohmann::ordered_json *jsoparent = rnp::json::get_obj(*jsosub, "primary");
            if (!jsoparent || jsoparent->size() != 1) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            std::string identifier_type;
            std::string identifier;
            for (auto &el : jsoparent->items()) {
                if (!el.value().is_string()) {
                    return RNP_ERROR_BAD_PARAMETERS;
                }
                identifier_type = el.key();
                identifier = el.value().get_ref<const std::string &>();
            }
            if (identifier_type.empty() || identifier.empty()) {
                return RNP_ERROR_BAD_STATE;
            }

            auto search = rnp::KeySearch::create(identifier_type.c_str(), identifier.c_str());
            if (!search) {
                return RNP_ERROR_BAD_PARAMETERS;
            }

            prim_pub = ffi->pubring->search(*search);
            prim_sec = ffi->secring->search(*search);
            if (!prim_sec || !prim_pub) {
                return RNP_ERROR_KEY_NOT_FOUND;
            }
            jsosub->erase("primary");
        }
        binding.key_expiration = DEFAULT_KEY_EXPIRATION;
        sub_keygen =
          parse_keygen_sub(ffi, *jsosub, binding, sub_prot, sub_password, sub_has_protection);
        if (!sub_keygen) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }

    if (prim_keygen && sub_keygen) {
#if defined(ENABLE_CRYPTO_REFRESH)
        if ((prim_keygen->version() == PGP_V6) || (sub_keygen->version() == PGP_V6)) {
            prim_keygen->set_version(PGP_V6);
            sub_keygen->set_version(PGP_V6);
        }
#endif
    } else if (sub_keygen) {
        /* RFC 9580 §10.1.1/10.1.3: subkeys must match their primary key's version. */
        sub_keygen->set_version(prim_pub->version());
    }

    if (prim_keygen) {
        if (rnp_result_t policy_ret = check_generate_key_policy(ffi, *prim_keygen)) {
            return policy_ret;
        }
    }
    if (sub_keygen) {
        if (rnp_result_t policy_ret = check_generate_key_policy(ffi, *sub_keygen)) {
            return policy_ret;
        }
    }

    // generate primary key
    pgp::Fingerprint fp;
    if (prim_keygen) {
        ret = gen_json_primary_key(ffi,
                                   *prim_keygen,
                                   cert,
                                   prim_prot,
                                   prim_password,
                                   prim_has_protection,
                                   fp,
                                   !sub_keygen);
        if (ret) {
            return ret;
        }
        prim_pub = ffi->pubring->get_key(fp);
        if (!sub_keygen) {
            if (!gen_json_grips(results, prim_pub, NULL)) {
                return RNP_ERROR_OUT_OF_MEMORY;
            }
            return RNP_SUCCESS;
        }
        prim_sec = ffi->secring->get_key(fp);
    }

    /* Generate subkey */
    ret = gen_json_subkey(ffi,
                          *sub_keygen,
                          binding,
                          sub_prot,
                          sub_password,
                          sub_has_protection,
                          *prim_pub,
                          *prim_sec,
                          fp);
    if (ret) {
        if (jsoprimary) {
            /* do not leave generated primary key in keyring */
            ffi->pubring->remove_key(*prim_pub);
            ffi->secring->remove_key(*prim_sec);
        }
        return ret;
    }
    /* Protect the primary key now */
    if (prim_has_protection && !prim_sec->protect(prim_prot, prim_password, ffi->context)) {
        ffi->pubring->remove_key(*prim_pub);
        ffi->secring->remove_key(*prim_sec);
        return RNP_ERROR_BAD_PARAMETERS;
    }

    auto *sub_pub = ffi->pubring->get_key(fp);
    bool  res = gen_json_grips(results, jsoprimary ? prim_pub : NULL, sub_pub);
    return res ? RNP_SUCCESS : RNP_ERROR_OUT_OF_MEMORY;
}
FFI_GUARD

rnp_result_t
rnp_generate_key_ex(rnp_ffi_t         ffi,
                    const char *      key_alg,
                    const char *      sub_alg,
                    uint32_t          key_bits,
                    uint32_t          sub_bits,
                    const char *      key_curve,
                    const char *      sub_curve,
                    const char *      userid,
                    const char *      password,
                    rnp_key_handle_t *key)
try {
    rnp_op_generate_t op = NULL;
    rnp_op_generate_t subop = NULL;
    rnp_key_handle_t  primary = NULL;
    rnp_key_handle_t  subkey = NULL;
    rnp_result_t      ret = RNP_ERROR_KEY_GENERATION;

    /* generate primary key */
    if ((ret = rnp_op_generate_create(&op, ffi, key_alg))) {
        return ret;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    const bool psk = (op->request().keygen.alg() == PGP_PKA_PERSISTENT_SYMMETRIC);
#else
    const bool psk = false;
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    if (sub_alg) {
        pgp_pubkey_alg_t sub_key_alg = PGP_PKA_NOTHING;
        if (str_to_pubkey_alg(sub_alg, &sub_key_alg) &&
            rnp::Key::is_pqc_v6_only_alg(sub_key_alg)) {
            op->request().keygen.set_version(PGP_V6);
        }
    }
#endif
    if (key_bits && (ret = rnp_op_generate_set_bits(op, key_bits))) {
        goto done;
    }
    if (key_curve && (ret = rnp_op_generate_set_curve(op, key_curve))) {
        goto done;
    }
    if (!psk) {
        if ((ret = rnp_op_generate_set_userid(op, userid))) {
            goto done;
        }
        if ((ret = rnp_op_generate_add_usage(op, "sign"))) {
            goto done;
        }
        if ((ret = rnp_op_generate_add_usage(op, "certify"))) {
            goto done;
        }
    }
    if ((ret = rnp_op_generate_execute(op))) {
        goto done;
    }
    if ((ret = rnp_op_generate_get_key(op, &primary))) {
        goto done;
    }
    /* generate subkey if requested */
    if (!sub_alg) {
        goto done;
    }
    if ((ret = rnp_op_generate_subkey_create(&subop, ffi, primary, sub_alg))) {
        goto done;
    }
    if (sub_bits && (ret = rnp_op_generate_set_bits(subop, sub_bits))) {
        goto done;
    }
    if (sub_curve && (ret = rnp_op_generate_set_curve(subop, sub_curve))) {
        goto done;
    }
    if (password && (ret = rnp_op_generate_set_protection_password(subop, password))) {
        goto done;
    }
    if (pgp_pk_alg_capabilities(subop->request().keygen.alg()) & PGP_KF_ENCRYPT) {
        if ((ret = rnp_op_generate_add_usage(subop, "encrypt"))) {
            goto done;
        }
    } else {
        if ((ret = rnp_op_generate_add_usage(subop, "sign"))) {
            goto done;
        }
    }
    if ((ret = rnp_op_generate_execute(subop))) {
        goto done;
    }
    if ((ret = rnp_op_generate_get_key(subop, &subkey))) {
        goto done;
    }
done:
    /* only now will protect the primary key - to not spend time on unlocking to sign
     * subkey */
    if (!ret && password) {
        ret = rnp_key_protect(primary, password, NULL, NULL, NULL, 0);
    }
    if (ret && primary) {
        rnp_key_remove(primary, RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET);
    }
    if (ret && subkey) {
        rnp_key_remove(subkey, RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET);
    }
    if (!ret && key) {
        *key = primary;
    } else {
        rnp_key_handle_destroy(primary);
    }
    rnp_key_handle_destroy(subkey);
    rnp_op_generate_destroy(op);
    rnp_op_generate_destroy(subop);
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_generate_key_rsa(rnp_ffi_t         ffi,
                     uint32_t          bits,
                     uint32_t          subbits,
                     const char *      userid,
                     const char *      password,
                     rnp_key_handle_t *key)
try {
    return rnp_generate_key_ex(ffi,
                               RNP_ALGNAME_RSA,
                               subbits ? RNP_ALGNAME_RSA : NULL,
                               bits,
                               subbits,
                               NULL,
                               NULL,
                               userid,
                               password,
                               key);
}
FFI_GUARD

rnp_result_t
rnp_generate_key_dsa_eg(rnp_ffi_t         ffi,
                        uint32_t          bits,
                        uint32_t          subbits,
                        const char *      userid,
                        const char *      password,
                        rnp_key_handle_t *key)
try {
    return rnp_generate_key_ex(ffi,
                               RNP_ALGNAME_DSA,
                               subbits ? RNP_ALGNAME_ELGAMAL : NULL,
                               bits,
                               subbits,
                               NULL,
                               NULL,
                               userid,
                               password,
                               key);
}
FFI_GUARD

rnp_result_t
rnp_generate_key_ec(rnp_ffi_t         ffi,
                    const char *      curve,
                    const char *      userid,
                    const char *      password,
                    rnp_key_handle_t *key)
try {
    return rnp_generate_key_ex(
      ffi, RNP_ALGNAME_ECDSA, RNP_ALGNAME_ECDH, 0, 0, curve, curve, userid, password, key);
}
FFI_GUARD

rnp_result_t
rnp_generate_key_25519(rnp_ffi_t         ffi,
                       const char *      userid,
                       const char *      password,
                       rnp_key_handle_t *key)
try {
    return rnp_generate_key_ex(ffi,
                               RNP_ALGNAME_EDDSA,
                               RNP_ALGNAME_ECDH,
                               0,
                               0,
                               NULL,
                               "Curve25519",
                               userid,
                               password,
                               key);
}
FFI_GUARD

rnp_result_t
rnp_generate_key_sm2(rnp_ffi_t         ffi,
                     const char *      userid,
                     const char *      password,
                     rnp_key_handle_t *key)
try {
    return rnp_generate_key_ex(
      ffi, RNP_ALGNAME_SM2, RNP_ALGNAME_SM2, 0, 0, NULL, NULL, userid, password, key);
}
FFI_GUARD

rnp_result_t
rnp_op_generate_create(rnp_op_generate_t *op, rnp_ffi_t ffi, const char *alg)
try {
    pgp_pubkey_alg_t key_alg = PGP_PKA_NOTHING;

    if (!op || !ffi || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }

    if (!ffi->pubring || !ffi->secring) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (!str_to_pubkey_alg(alg, &key_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (!(pgp_pk_alg_capabilities(key_alg) & PGP_KF_SIGN)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    *op = new rnp_op_generate_st(ffi, key_alg);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_subkey_create(rnp_op_generate_t *op,
                              rnp_ffi_t          ffi,
                              rnp_key_handle_t   primary,
                              const char *       alg)
try {
    if (!op || !ffi || !alg || !primary) {
        return RNP_ERROR_NULL_POINTER;
    }

    if (!ffi->pubring || !ffi->secring) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    /* TODO: should we do these checks here or may leave it up till generate call? */
    if (!primary->sec || !primary->sec->usable_for(PGP_OP_ADD_SUBKEY)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    pgp_pubkey_alg_t key_alg = PGP_PKA_NOTHING;
    if (!str_to_pubkey_alg(alg, &key_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    /* A persistent symmetric key is a standalone key packet, not a subkey. */
    if ((key_alg == PGP_PKA_PERSISTENT_SYMMETRIC) ||
        (primary->sec->alg() == PGP_PKA_PERSISTENT_SYMMETRIC)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
#endif

    *op = new rnp_op_generate_st(ffi, key_alg, primary);
    /* RFC 9580, 10.1.1: every subkey of a version 6 primary key must be a
     * version 6 subkey. Inherit the primary key's version so that added
     * subkeys always match it. */
    (*op)->request().keygen.set_version(primary->pub->version());
    return RNP_SUCCESS;
}
FFI_GUARD

#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
static bool
generate_op_is_psk(rnp_op_generate_t op)
{
    return op->request().keygen.alg() == PGP_PKA_PERSISTENT_SYMMETRIC;
}

static rnp_result_t
reject_psk_generate_parameter(rnp_op_generate_t op, const char *name)
{
    if (generate_op_is_psk(op)) {
        FFI_LOG(op->ffi, "%s is not applicable to persistent symmetric keys", name);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}
#endif

rnp_result_t
rnp_op_generate_set_bits(rnp_op_generate_t op, uint32_t bits)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }

    auto bitkeygen = dynamic_cast<pgp::BitsKeyParams *>(&op->request().keygen.key_params());
    if (!bitkeygen) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    bitkeygen->set_bits(bits);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_hash(rnp_op_generate_t op, const char *hash)
try {
    if (!op || !hash) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "hash");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    pgp_hash_alg_t halg = PGP_HASH_UNKNOWN;
    if (!str_to_hash_alg(hash, &halg)) {
        FFI_LOG(op->ffi, "Invalid hash: %s", hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().keygen.set_hash(halg);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_dsa_qbits(rnp_op_generate_t op, uint32_t qbits)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (op->request().keygen.alg() != PGP_PKA_DSA) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto &dsa = dynamic_cast<pgp::DSAKeyParams &>(op->request().keygen.key_params());
    dsa.set_qbits(qbits);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_curve(rnp_op_generate_t op, const char *curve)
try {
    if (!op || !curve) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!pk_alg_allows_custom_curve(op->request().keygen.alg())) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_curve_t eccurve = PGP_CURVE_UNKNOWN;
    if (!curve_str_to_type(curve, &eccurve)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto &ecc = dynamic_cast<pgp::ECCKeyParams &>(op->request().keygen.key_params());
    ecc.set_curve(eccurve);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_protection_password(rnp_op_generate_t op, const char *password)
try {
    if (!op || !password) {
        return RNP_ERROR_NULL_POINTER;
    }
    op->request().password.assign(password, password + strlen(password) + 1);
    op->request().has_password = true;
    /* An explicit password always takes precedence over the deprecated provider request. */
    op->request().request_password = false;
    return RNP_SUCCESS;
}
FFI_GUARD

#ifndef RNP_NO_DEPRECATED
rnp_result_t
rnp_op_generate_set_request_password(rnp_op_generate_t op, bool request)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!request) {
        op->request().request_password = false;
        return RNP_SUCCESS;
    }
    FFI_LOG(op->ffi,
            "The password provider is only used for existing credentials; use "
            "rnp_op_generate_set_protection_password() with an explicit password");
    /* Remember the request so execution fails with RNP_ERROR_NOT_SUPPORTED instead of
     * silently generating an unprotected key. */
    op->request().request_password = true;
    return RNP_ERROR_NOT_SUPPORTED;
}
FFI_GUARD
#endif

rnp_result_t
rnp_op_generate_set_protection_cipher(rnp_op_generate_t op, const char *cipher)
try {
    if (!op || !cipher) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!str_to_cipher(cipher, &op->request().protection.symm_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_protection_hash(rnp_op_generate_t op, const char *hash)
try {
    if (!op || !hash) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!str_to_hash_alg(hash, &op->request().protection.hash_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_protection_mode(rnp_op_generate_t op, const char *mode)
try {
    if (!op || !mode) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!str_to_cipher_mode(mode, &op->request().protection.cipher_mode)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_protection_iterations(rnp_op_generate_t op, uint32_t iterations)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    op->request().protection.iterations = iterations;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_add_usage(rnp_op_generate_t op, const char *usage)
try {
    if (!op || !usage) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "usage");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    uint32_t flag = 0;
    if (!str_to_key_flag(usage, &flag)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!(pgp_pk_alg_capabilities(op->request().keygen.alg()) & flag)) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    if (op->request().primary) {
        op->request().cert.flags |= flag;
    } else {
        op->request().binding.flags |= flag;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_clear_usage(rnp_op_generate_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "usage");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (op->request().primary) {
        op->request().cert.flags = 0;
    } else {
        op->request().binding.flags = 0;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_userid(rnp_op_generate_t op, const char *userid)
try {
    if (!op || !userid) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "userid");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (!op->request().primary) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (strlen(userid) > MAX_ID_LENGTH) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().cert.userid = userid;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_expiration(rnp_op_generate_t op, uint32_t expiration)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "expiration");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (op->request().primary) {
        op->request().cert.key_expiration = expiration;
    } else {
        op->request().binding.key_expiration = expiration;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_clear_pref_hashes(rnp_op_generate_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "preferences");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (!op->request().primary) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().cert.prefs.hash_algs.clear();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_add_pref_hash(rnp_op_generate_t op, const char *hash)
try {
    if (!op || !hash) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "preferences");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (!op->request().primary) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_hash_alg_t hash_alg = PGP_HASH_UNKNOWN;
    if (!str_to_hash_alg(hash, &hash_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().cert.prefs.add_hash_alg(hash_alg);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_clear_pref_compression(rnp_op_generate_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "preferences");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (!op->request().primary) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().cert.prefs.z_algs.clear();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_add_pref_compression(rnp_op_generate_t op, const char *compression)
try {
    if (!op || !compression) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "preferences");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (!op->request().primary) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_compression_type_t z_alg = PGP_C_UNKNOWN;
    if (!str_to_compression_alg(compression, &z_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().cert.prefs.add_z_alg(z_alg);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_clear_pref_ciphers(rnp_op_generate_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "preferences");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (!op->request().primary) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().cert.prefs.symm_algs.clear();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_add_pref_cipher(rnp_op_generate_t op, const char *cipher)
try {
    if (!op || !cipher) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "preferences");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (!op->request().primary) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_symm_alg_t symm_alg = PGP_SA_UNKNOWN;
    if (!str_to_cipher(cipher, &symm_alg)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().cert.prefs.add_symm_alg(symm_alg);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_pref_keyserver(rnp_op_generate_t op, const char *keyserver)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    rnp_result_t psk_ret = reject_psk_generate_parameter(op, "preferences");
    if (psk_ret) {
        return psk_ret;
    }
#endif
    if (!op->request().primary) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    op->request().cert.prefs.key_server = keyserver ? keyserver : "";
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_set_profile(rnp_op_generate_t op, const char *profile)
try {
    if (!op || !profile) {
        return RNP_ERROR_NULL_POINTER;
    }
    const rnp::BuiltinProfileSpec *spec =
      rnp::find_builtin_profile_for(profile, rnp::ProfileUsageGenerateKey);
    if (!spec || !spec->generate_primary) {
        FFI_LOG(op->ffi, "Unknown key generation profile: %s", profile);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const bool  primary = op->request().primary;
    const char *alg_name = primary ? spec->generate_primary : spec->generate_subkey;
    if (!alg_name) {
        FFI_LOG(op->ffi, "Profile %s does not select a subkey algorithm", profile);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!primary && spec->generate_v6 && op->primary_pub &&
        (op->primary_pub->version() != 6)) {
        FFI_LOG(op->ffi, "Profile %s requires a version 6 primary key", profile);
        return RNP_ERROR_BAD_PARAMETERS;
    }
#if !defined(ENABLE_CRYPTO_REFRESH)
    if (spec->generate_v6 || spec->generate_pref_aead || spec->generate_seipdv2) {
        FFI_LOG(op->ffi, "Profile %s requires crypto-refresh support", profile);
        return RNP_ERROR_NOT_SUPPORTED;
    }
#endif
    pgp_pubkey_alg_t alg = PGP_PKA_NOTHING;
    if (!str_to_pubkey_alg(alg_name, &alg)) {
        FFI_LOG(op->ffi, "Profile %s algorithm is not supported: %s", profile, alg_name);
        return RNP_ERROR_NOT_SUPPORTED;
    }
    const pgp_pubkey_alg_t old_alg = op->request().keygen.alg();
    const bool             default_flags = primary ?
                                             (op->request().cert.flags ==
                                  rnp::ffi::KeygenRequest::default_key_flags(old_alg, false)) :
                                             (op->request().binding.flags ==
                                  rnp::ffi::KeygenRequest::default_key_flags(old_alg, true));
    op->request().keygen.set_alg(alg);
    if (primary) {
        if (spec->generate_v6) {
#if defined(ENABLE_CRYPTO_REFRESH)
            op->request().keygen.set_version(PGP_V6);
#endif
        }
    } else if (op->primary_pub) {
        /* subkey version must match the primary key version */
        op->request().keygen.set_version(op->primary_pub->version());
    }
    const char *curve_name =
      primary ? spec->generate_primary_curve : spec->generate_subkey_curve;
    if (curve_name) {
        auto *ecc = dynamic_cast<pgp::ECCKeyParams *>(&op->request().keygen.key_params());
        pgp_curve_t curve = PGP_CURVE_UNKNOWN;
        if (!ecc || !curve_str_to_type(curve_name, &curve)) {
            FFI_LOG(op->ffi, "Profile %s curve is not supported: %s", profile, curve_name);
            return RNP_ERROR_NOT_SUPPORTED;
        }
        ecc->set_curve(curve);
    }
    if (spec->generate_hash) {
        pgp_hash_alg_t halg = PGP_HASH_UNKNOWN;
        if (!str_to_hash_alg(spec->generate_hash, &halg)) {
            FFI_LOG(
              op->ffi, "Profile %s hash is not supported: %s", profile, spec->generate_hash);
            return RNP_ERROR_NOT_SUPPORTED;
        }
        op->request().keygen.set_hash(halg);
    }
    if (spec->generate_expiration || spec->generate_expire_by) {
        uint32_t expiration =
          rnp::builtin_profile_generate_expiration(*spec, op->ffi->context.time());
        if (primary) {
            op->request().cert.key_expiration = expiration;
        } else {
            op->request().binding.key_expiration = expiration;
        }
    }
    if (primary && spec->generate_pref_cipher) {
        pgp_symm_alg_t symm = PGP_SA_UNKNOWN;
        if (!str_to_cipher(spec->generate_pref_cipher, &symm)) {
            FFI_LOG(op->ffi,
                    "Profile %s cipher is not supported: %s",
                    profile,
                    spec->generate_pref_cipher);
            return RNP_ERROR_NOT_SUPPORTED;
        }
        op->request().cert.prefs.symm_algs.clear();
        op->request().cert.prefs.add_symm_alg(symm);
#if defined(ENABLE_CRYPTO_REFRESH)
        if (spec->generate_pref_aead) {
            pgp_aead_alg_t aead = PGP_AEAD_UNKNOWN;
            if (!str_to_aead_alg(spec->generate_pref_aead, &aead)) {
                FFI_LOG(op->ffi,
                        "Profile %s AEAD algorithm is not supported: %s",
                        profile,
                        spec->generate_pref_aead);
                return RNP_ERROR_NOT_SUPPORTED;
            }
            op->request().cert.prefs.aead_prefs.clear();
            op->request().cert.prefs.add_aead_prefs(symm, aead);
        }
#endif
    }
    if (primary && spec->generate_seipdv2) {
#if defined(ENABLE_CRYPTO_REFRESH)
        op->request().cert.key_features = PGP_KEY_FEATURE_MDC | PGP_KEY_FEATURE_SEIPDV2;
#endif
    }
    if (default_flags) {
        if (primary) {
            op->request().cert.flags = rnp::ffi::KeygenRequest::default_key_flags(alg, false);
        } else {
            op->request().binding.flags =
              rnp::ffi::KeygenRequest::default_key_flags(alg, true);
        }
    }
    return RNP_SUCCESS;
}
FFI_GUARD

#if defined(RNP_CRYPTO_REFRESH)
rnp_result_t
rnp_op_generate_set_v6_key(rnp_op_generate_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    op->request().keygen.set_version(PGP_V6);
    return RNP_SUCCESS;
}
FFI_GUARD
#endif

rnp_result_t
rnp_op_generate_execute(rnp_op_generate_t op)
try {
    if (!op) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp_result_t ret = op->begin_generate_execution();
    if (ret) {
        return ret;
    }
    if (op->request().request_password && !op->request().has_password) {
        FFI_LOG(op->ffi,
                "The password provider is not used for new key protection; call "
                "rnp_op_generate_set_protection_password()");
        op->abort_execution();
        return RNP_ERROR_NOT_SUPPORTED;
    }

    if (rnp::check_public_key_subject(
          op->ffi->context.profile,
          op->request().keygen.alg(),
          static_cast<uint32_t>(op->request().keygen.key_params().bits()),
          [&]() {
              if (auto *ecc =
                    dynamic_cast<pgp::ECCKeyParams *>(&op->request().keygen.key_params())) {
                  return ecc->curve();
              }
              return (pgp_curve_t) PGP_CURVE_UNKNOWN;
          }(),
          static_cast<uint8_t>(op->request().keygen.version()),
          rnp::SecurityAction::GenerateKey,
          op->ffi->context.time()) != rnp::SecurityVerdict::Allow) {
        FFI_LOG(op->ffi, "Refusing to generate key with deprecated/disallowed algorithm");
        op->abort_execution();
        return RNP_ERROR_DEPRECATED_ALGORITHM;
    }
    rnp::Key pub;
    rnp::Key sec;
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    const bool psk = op->request().keygen.alg() == PGP_PKA_PERSISTENT_SYMMETRIC;
#else
    const bool psk = false;
#endif

    if (op->request().primary) {
        if (psk) {
            pgp_key_pkt_t secpkt;
            if (!op->request().keygen.generate(secpkt, true)) {
                op->end_execution();
                return RNP_ERROR_KEY_GENERATION;
            }
            sec = rnp::Key(secpkt);
        } else if (!op->request().keygen.generate(
                     op->request().cert, sec, pub, op->ffi->secring->format)) {
            op->end_execution();
            return RNP_ERROR_KEY_GENERATION;
        }
    } else {
        /* subkey generation */
        if (!op->request().keygen.generate(op->request().binding,
                                           *op->primary_sec,
                                           *op->primary_pub,
                                           sec,
                                           pub,
                                           op->ffi->pass_provider,
                                           op->ffi->secring->format)) {
            op->end_execution();
            return RNP_ERROR_KEY_GENERATION;
        }
    }

    ret = RNP_ERROR_GENERIC;
    /* add public key part to the keyring (persistent symmetric keys have none) */
    if (!psk && !(op->result().gen_pub = op->ffi->pubring->add_key(pub))) {
        ret = RNP_ERROR_OUT_OF_MEMORY;
        goto done;
    }

    /* encrypt secret key if requested */
    if (op->request().has_password &&
        !sec.protect(
          op->request().protection,
          std::string(op->request().password.data(), op->request().password.size() - 1),
          op->ffi->context)) {
        FFI_LOG(op->ffi, "failed to encrypt the key");
        ret = RNP_ERROR_BAD_PARAMETERS;
        goto done;
    }

    /* add secret key to the keyring */
    if (!(op->result().gen_sec = op->ffi->secring->add_key(sec))) {
        ret = RNP_ERROR_OUT_OF_MEMORY;
        goto done;
    }
    ret = RNP_SUCCESS;
done:
    /* The explicit password is kept for the lifetime of the operation so that
     * re-execution protects the key consistently; it is wiped when the operation is
     * destroyed (and the secure allocator scrubs the released memory). */
    if (ret && op->result().gen_pub) {
        op->ffi->pubring->remove_key(*op->result().gen_pub);
        op->result().gen_pub = NULL;
    }
    if (ret && op->result().gen_sec) {
        op->ffi->secring->remove_key(*op->result().gen_sec);
        op->result().gen_sec = NULL;
    }
    op->end_execution();
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_get_key(rnp_op_generate_t op, rnp_key_handle_t *handle)
try {
    if (!op || !handle) {
        return RNP_ERROR_NULL_POINTER;
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    const bool psk = op->request().keygen.alg() == PGP_PKA_PERSISTENT_SYMMETRIC;
#else
    const bool psk = false;
#endif
    rnp_result_t guard = op->guard_get_key(psk);
    if (guard) {
        return guard;
    }

    *handle = new rnp_key_handle_st(op->ffi, op->result().gen_pub, op->result().gen_sec);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_op_generate_destroy(rnp_op_generate_t op)
try {
    delete op;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_handle_destroy(rnp_key_handle_t key)
try {
    delete key;
    return RNP_SUCCESS;
}
FFI_GUARD

void
rnp_buffer_destroy(void *ptr)
{
    free(ptr);
}

void
rnp_buffer_clear(void *ptr, size_t size)
{
    if (ptr) {
        secure_clear(ptr, size);
    }
}

static rnp::Key *
get_key_require_public(rnp_key_handle_t handle)
{
    if (!handle->pub && handle->sec) {
        // try fingerprint
        rnp::KeyFingerprintSearch fpsrch(handle->sec->fp());
        handle->pub = handle->ffi->key_provider.request_key(fpsrch);
        if (handle->pub) {
            return handle->pub;
        }

        // try keyid
        rnp::KeyIDSearch idsrch(handle->sec->keyid());
        handle->pub = handle->ffi->key_provider.request_key(idsrch);
    }
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    /* A persistent symmetric key has no public representation
     * (draft-ietf-openpgp-persistent-symmetric-keys, section 6), so it never
     * has a public keyring entry: its only representation answers the
     * key-property queries. A public key export is still refused by the
     * public-only copy guard. */
    if (!handle->pub && handle->sec && (handle->sec->alg() == PGP_PKA_PERSISTENT_SYMMETRIC)) {
        return handle->sec;
    }
#endif
    return handle->pub;
}

static rnp::Key *
get_key_prefer_public(rnp_key_handle_t handle)
{
    auto *pub = get_key_require_public(handle);
    return pub ? pub : get_key_require_secret(handle);
}

static rnp::Key *
get_key_require_secret(rnp_key_handle_t handle)
{
    if (!handle->sec && handle->pub) {
        // try fingerprint
        rnp::KeyFingerprintSearch fpsrch(handle->pub->fp());
        handle->sec = handle->ffi->key_provider.request_key(fpsrch, PGP_OP_UNKNOWN, true);
        if (handle->sec) {
            return handle->sec;
        }

        // try keyid
        rnp::KeyIDSearch idsrch(handle->pub->keyid());
        handle->sec = handle->ffi->key_provider.request_key(idsrch, PGP_OP_UNKNOWN, true);
    }
    return handle->sec;
}

/* Keys restored from the parsed-keyring cache carry no validation state until it is
 * first needed; compute it through the normal validation path, exactly as a fresh load
 * would have done. Keys from a normal load are already validated and this is a no-op. */
static void
ensure_key_validated(rnp_ffi_t ffi, rnp::Key *key)
{
    if (!ffi || !key || key->validated()) {
        return;
    }
    if (ffi->pubring && (ffi->pubring->get_key(key->fp()) == key)) {
        ffi->pubring->ensure_validated(*key);
        return;
    }
    if (ffi->secring && (ffi->secring->get_key(key->fp()) == key)) {
        ffi->secring->ensure_validated(*key);
        return;
    }
    if (ffi->pubring) {
        ffi->pubring->ensure_validated(*key);
    }
}

static void
ensure_key_validated(rnp_key_handle_t handle, rnp::Key *key)
{
    if (handle) {
        ensure_key_validated(handle->ffi, key);
    }
}

static rnp_result_t
key_get_uid_at(rnp::Key *key, size_t idx, char **uid)
{
    if (!key || !uid) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (idx >= key->uid_count()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return ret_str_value(key->get_uid(idx).str.c_str(), uid);
}

rnp_result_t
rnp_key_add_uid_packet(rnp_key_handle_t handle, const char *uid)
try {
    if (!handle || !uid) {
        return RNP_ERROR_NULL_POINTER;
    }
    size_t uidlen = strlen(uid);
    if (!uidlen || (uidlen > MAX_ID_LENGTH)) {
        FFI_LOG(handle->ffi, "Invalid UserID length");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    /* Resolve the secret-key counterpart as well, so that both keyrings stay in
     * sync if the handle was created before the secret key was loaded. */
    (void) get_key_require_secret(handle);
    if (!key->is_primary()) {
        FFI_LOG(handle->ffi, "cannot add a userid to a subkey");
        return RNP_ERROR_BAD_STATE;
    }
    if (key->format == rnp::KeyFormat::G10) {
        FFI_LOG(handle->ffi, "Unsupported key store type");
        return RNP_ERROR_BAD_STATE;
    }
    if (key->pkt().version < PGP_V4) {
        FFI_LOG(handle->ffi, "adding a userid to V2/V3 key is not supported");
        return RNP_ERROR_BAD_STATE;
    }
    if (key->alg() == PGP_PKA_PERSISTENT_SYMMETRIC) {
        FFI_LOG(handle->ffi, "cannot add a userid to a persistent symmetric key");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_transferable_userid_t tuid;
    tuid.uid.tag = PGP_PKT_USER_ID;
    tuid.uid.uid.assign(uid, uid + uidlen);
    /* Key::has_uid() only considers valid (self-signed) User IDs, while a bare
     * User ID packet added here remains invalid until it is certified. */
    if (key->uid_idx(tuid.uid) != rnp::UserID::None) {
        FFI_LOG(handle->ffi, "key already has this userid");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (handle->pub && (handle->pub->uid_idx(tuid.uid) == rnp::UserID::None)) {
        handle->pub->add_uid(tuid);
        handle->pub->refresh_data(handle->ffi->context);
    }
    if (handle->sec && (handle->sec->uid_idx(tuid.uid) == rnp::UserID::None)) {
        handle->sec->add_uid(tuid);
        handle->sec->refresh_data(handle->ffi->context);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_add_uid(rnp_key_handle_t handle,
                const char *     uid,
                const char *     hash,
                uint32_t         expiration,
                uint8_t          key_flags,
                bool             primary)
try {
    if (!handle || !uid) {
        return RNP_ERROR_NULL_POINTER;
    }
    /* setup parameters */
    if (!hash) {
        hash = DEFAULT_HASH_ALG;
    }
    pgp_hash_alg_t hash_alg = PGP_HASH_UNKNOWN;
    if (!str_to_hash_alg(hash, &hash_alg)) {
        FFI_LOG(handle->ffi, "Invalid hash: %s", hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (strlen(uid) > MAX_ID_LENGTH) {
        FFI_LOG(handle->ffi, "UserID too long");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::CertParams info;
    info.userid = uid;
    info.flags = key_flags;
    info.key_expiration = expiration;
    info.primary = primary;

    /* obtain and unlock secret key */
    auto *secret_key = get_key_require_secret(handle);
    if (!secret_key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    if (!secret_key->usable_for(PGP_OP_ADD_USERID)) {
        if (!secret_key->is_on_token()) {
            return RNP_ERROR_NO_SUITABLE_KEY;
        }
        if (!rnp::smartcard::key_available(*secret_key, PGP_OP_CERTIFY)) {
            return RNP_ERROR_KEY_ON_TOKEN;
        }
    }
    auto *public_key = get_key_prefer_public(handle);
    if (!public_key && secret_key->format == rnp::KeyFormat::G10) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    rnp::KeyLocker seclock(*secret_key);
    if (!secret_key->is_on_token() && !secret_key->has_tpm() && secret_key->is_locked()) {
        if (rnp_result_t policy = secret_key->check_protection_policy(
              handle->ffi->context, rnp::SecurityAction::Decrypt)) {
            FFI_LOG(handle->ffi,
                    "Key protection parameters are disallowed by the security "
                    "profile");
            return policy;
        }
        if (!secret_key->unlock(
              handle->ffi->pass_provider, PGP_OP_ADD_USERID, &handle->ffi->context)) {
            return RNP_ERROR_BAD_PASSWORD;
        }
    }
    /* add and certify userid */
    if (rnp::check_hash_subject(handle->ffi->context.profile,
                                hash_alg,
                                rnp::SecurityAction::SignKey,
                                rnp::SecurityUsage::SignatureKey,
                                handle->ffi->context.time())
          .verdict != rnp::SecurityVerdict::Allow) {
        FFI_LOG(handle->ffi, "Refusing to certify userid with weak hash algorithm");
        return RNP_ERROR_SIG_WEAK_HASH;
    }
    {
        uint32_t bits = 0;
        if (secret_key->material()) {
            bits = static_cast<uint32_t>(secret_key->material()->bits());
        }
        if (rnp::check_public_key_subject(handle->ffi->context.profile,
                                          secret_key->alg(),
                                          bits,
                                          secret_key->curve(),
                                          static_cast<uint8_t>(secret_key->version()),
                                          rnp::SecurityAction::SignKey,
                                          handle->ffi->context.time()) !=
            rnp::SecurityVerdict::Allow) {
            FFI_LOG(handle->ffi,
                    "Refusing to certify userid with deprecated/disallowed key alg");
            return RNP_ERROR_DEPRECATED_ALGORITHM;
        }
    }
    secret_key->add_uid_cert(
      info, hash_alg, handle->ffi->context, public_key, &handle->ffi->pass_provider);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_add_photo(rnp_key_handle_t handle,
                  const void *     photo,
                  size_t           photo_size,
                  const char *     hash,
                  uint32_t         expiration,
                  uint8_t          key_flags,
                  bool             primary)
try {
    if (!handle || !photo) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!photo_size) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* setup parameters */
    if (!hash) {
        hash = DEFAULT_HASH_ALG;
    }
    pgp_hash_alg_t hash_alg = PGP_HASH_UNKNOWN;
    if (!str_to_hash_alg(hash, &hash_alg)) {
        FFI_LOG(handle->ffi, "Invalid hash: %s", hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::CertParams info;
    info.flags = key_flags;
    info.key_expiration = expiration;
    info.primary = primary;

    /* obtain and unlock secret key */
    auto *secret_key = get_key_require_secret(handle);
    if (!secret_key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    if (!secret_key->usable_for(PGP_OP_ADD_USERID)) {
        if (!secret_key->is_on_token()) {
            return RNP_ERROR_NO_SUITABLE_KEY;
        }
        if (!rnp::smartcard::key_available(*secret_key, PGP_OP_CERTIFY)) {
            return RNP_ERROR_KEY_ON_TOKEN;
        }
    }
    auto *public_key = get_key_prefer_public(handle);
    /* Note: add_photo_cert() rejects G10 and non-primary keys. */
    rnp::KeyLocker seclock(*secret_key);
    if (!secret_key->is_on_token() && !secret_key->has_tpm() && secret_key->is_locked()) {
        if (rnp_result_t policy = secret_key->check_protection_policy(
              handle->ffi->context, rnp::SecurityAction::Decrypt)) {
            FFI_LOG(handle->ffi,
                    "Key protection parameters are disallowed by the security "
                    "profile");
            return policy;
        }
        if (!secret_key->unlock(
              handle->ffi->pass_provider, PGP_OP_ADD_USERID, &handle->ffi->context)) {
            return RNP_ERROR_BAD_PASSWORD;
        }
    }
    std::vector<uint8_t> image((const uint8_t *) photo, (const uint8_t *) photo + photo_size);
    secret_key->add_photo_cert(
      image, info, hash_alg, handle->ffi->context, public_key, &handle->ffi->pass_provider);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_primary_uid(rnp_key_handle_t handle, char **uid)
try {
    if (!handle || !uid) {
        return RNP_ERROR_NULL_POINTER;
    }

    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    if (key->has_primary_uid()) {
        return key_get_uid_at(key, key->get_primary_uid(), uid);
    }
    for (size_t i = 0; i < key->uid_count(); i++) {
        if (!key->get_uid(i).valid) {
            continue;
        }
        return key_get_uid_at(key, i, uid);
    }
    return RNP_ERROR_BAD_PARAMETERS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_uid_count(rnp_key_handle_t handle, size_t *count)
try {
    if (!handle || !count) {
        return RNP_ERROR_NULL_POINTER;
    }

    *count = get_key_prefer_public(handle)->uid_count();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_uid_at(rnp_key_handle_t handle, size_t idx, char **uid)
try {
    if (!handle || !uid) {
        return RNP_ERROR_NULL_POINTER;
    }

    auto *key = get_key_prefer_public(handle);
    return key_get_uid_at(key, idx, uid);
}
FFI_GUARD

rnp_result_t
rnp_key_get_uid_handle_at(rnp_key_handle_t key, size_t idx, rnp_uid_handle_t *uid)
try {
    if (!key || !uid) {
        return RNP_ERROR_NULL_POINTER;
    }

    auto *akey = get_key_prefer_public(key);
    if (!akey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (idx >= akey->uid_count()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    *uid = (rnp_uid_handle_t) malloc(sizeof(**uid));
    if (!*uid) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }

    (*uid)->ffi = key->ffi;
    (*uid)->key = akey;
    (*uid)->idx = idx;
    return RNP_SUCCESS;
}
FFI_GUARD

static rnp::UserID *
rnp_uid_handle_get_uid(rnp_uid_handle_t uid)
{
    if (!uid || !uid->key) {
        return NULL;
    }
    return &uid->key->get_uid(uid->idx);
}

rnp_result_t
rnp_uid_get_type(rnp_uid_handle_t uid, uint32_t *type)
try {
    if (!type) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto id = rnp_uid_handle_get_uid(uid);
    if (!id) {
        return RNP_ERROR_NULL_POINTER;
    }
    const auto &spec = pgp::packet_spec(id->pkt.tag);
    if (spec.has_flag(pgp::PACKET_USER_ID)) {
        *type = RNP_USER_ID;
        return RNP_SUCCESS;
    }
    if (spec.has_flag(pgp::PACKET_USER_ATTR)) {
        *type = RNP_USER_ATTR;
        return RNP_SUCCESS;
    }
    return RNP_ERROR_BAD_STATE;
}
FFI_GUARD

rnp_result_t
rnp_uid_get_data(rnp_uid_handle_t uid, void **data, size_t *size)
try {
    if (!data || !size) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto id = rnp_uid_handle_get_uid(uid);
    if (!id) {
        return RNP_ERROR_NULL_POINTER;
    }
    *data = malloc(id->pkt.uid.size());
    if (id->pkt.uid.size() && !*data) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    memcpy(*data, id->pkt.uid.data(), id->pkt.uid.size());
    *size = id->pkt.uid.size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_uid_get_photo(rnp_uid_handle_t uid, uint32_t *format, void **data, size_t *size)
try {
    if (!uid || !format || !data || !size) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto id = rnp_uid_handle_get_uid(uid);
    if (!id) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (id->pkt.tag != PGP_PKT_USER_ATTR) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::PhotoFormat     fmt = rnp::PhotoFormat::Unknown;
    std::vector<uint8_t> image;
    if (!rnp::parse_photo_attribute(id->pkt.uid, image, fmt)) {
        return RNP_ERROR_BAD_STATE;
    }
    *data = malloc(image.size());
    if (image.size() && !*data) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    memcpy(*data, image.data(), image.size());
    *size = image.size();
    *format = static_cast<uint32_t>(fmt);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_uid_is_primary(rnp_uid_handle_t uid, bool *primary)
try {
    if (!primary) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto id = rnp_uid_handle_get_uid(uid);
    if (!id) {
        return RNP_ERROR_NULL_POINTER;
    }
    ensure_key_validated(uid->ffi, uid->key);
    *primary = uid->key->has_primary_uid() && (uid->key->get_primary_uid() == uid->idx);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_uid_is_valid(rnp_uid_handle_t uid, bool *valid)
try {
    if (!valid) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto id = rnp_uid_handle_get_uid(uid);
    if (!id) {
        return RNP_ERROR_NULL_POINTER;
    }
    ensure_key_validated(uid->ffi, uid->key);
    *valid = id->valid;
    return RNP_SUCCESS;
}
FFI_GUARD

static rnp_result_t
rnp_key_return_signature(rnp_ffi_t               ffi,
                         rnp::Key *              key,
                         rnp::Signature *        subsig,
                         rnp_signature_handle_t *sig)
{
    try {
        *sig = new rnp_signature_handle_st(ffi, key, subsig);
    } catch (const std::exception &e) {
        /* LCOV_EXCL_START */
        FFI_LOG(ffi, "%s", e.what());
        return RNP_ERROR_OUT_OF_MEMORY;
        /* LCOV_EXCL_END */
    }
    return RNP_SUCCESS;
}

rnp_result_t
rnp_key_get_signature_count(rnp_key_handle_t handle, size_t *count)
try {
    if (!handle || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *count = key->keysig_count();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_signature_at(rnp_key_handle_t handle, size_t idx, rnp_signature_handle_t *sig)
try {
    if (!handle || !sig) {
        return RNP_ERROR_NULL_POINTER;
    }

    auto *key = get_key_prefer_public(handle);
    if (!key || (idx >= key->keysig_count())) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return rnp_key_return_signature(handle->ffi, key, &key->get_keysig(idx), sig);
}
FFI_GUARD

static rnp_result_t
create_key_signature(rnp_ffi_t               ffi,
                     rnp::Key &              sigkey,
                     rnp::Key &              tgkey,
                     uint32_t                uid,
                     rnp_signature_handle_t &sig,
                     pgp_sig_type_t          type)
{
    switch (type) {
    case PGP_CERT_POSITIVE:
    case PGP_CERT_CASUAL:
    case PGP_CERT_PERSONA:
    case PGP_CERT_GENERIC:
    case PGP_SIG_REV_CERT:
        assert(uid != rnp::UserID::None);
        if (!sigkey.is_primary() || !tgkey.is_primary()) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        break;
    case PGP_SIG_DIRECT:
        assert(uid == rnp::UserID::None);
        if (!tgkey.is_primary()) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        break;
    case PGP_SIG_REV_KEY:
        assert(uid == rnp::UserID::None);
        if (!tgkey.is_primary()) {
            type = PGP_SIG_REV_SUBKEY;
        }
        break;
    default:
        return RNP_ERROR_NOT_IMPLEMENTED;
    }
    pgp::pkt::Signature sigpkt;
    sigkey.sign_init(
      ffi->rng(), sigpkt, DEFAULT_PGP_HASH_ALG, ffi->context.time(), sigkey.version());
    sigpkt.set_type(type);
    std::unique_ptr<rnp::Signature> subsig(new rnp::Signature(sigpkt));
    subsig->uid = uid;
    sig = new rnp_signature_handle_st(ffi, &tgkey, nullptr, true, true);
    sig->sig = subsig.release();
    return RNP_SUCCESS;
}

static rnp_result_t
create_key_signature(rnp_key_handle_t        signer,
                     rnp_key_handle_t        target,
                     rnp_signature_handle_t *sig,
                     pgp_sig_type_t          type)
{
    if (!signer || !sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!target) {
        target = signer;
    }
    auto *sigkey = get_key_require_secret(signer);
    auto *tgkey = get_key_prefer_public(target);
    if (!sigkey || !tgkey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return create_key_signature(signer->ffi, *sigkey, *tgkey, rnp::UserID::None, *sig, type);
}

rnp_result_t
rnp_key_direct_signature_create(rnp_key_handle_t        signer,
                                rnp_key_handle_t        target,
                                rnp_signature_handle_t *sig)
try {
    return create_key_signature(signer, target, sig, PGP_SIG_DIRECT);
}
FFI_GUARD

rnp_result_t
rnp_key_certification_create(rnp_key_handle_t        signer,
                             rnp_uid_handle_t        uid,
                             const char *            type,
                             rnp_signature_handle_t *sig)
try {
    if (!signer || !uid || !sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *sigkey = get_key_require_secret(signer);
    auto *tgkey = uid->key;
    if (!sigkey || !tgkey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!type) {
        type =
          sigkey->fp() == tgkey->fp() ? RNP_CERTIFICATION_POSITIVE : RNP_CERTIFICATION_GENERIC;
    }
    auto sigtype = static_cast<pgp_sig_type_t>(id_str_pair::lookup(cert_type_map, type));
    if (!sigtype) {
        FFI_LOG(signer->ffi, "Invalid certification type: %s", type);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return create_key_signature(signer->ffi, *sigkey, *tgkey, uid->idx, *sig, sigtype);
}
FFI_GUARD

rnp_result_t
rnp_key_certification_revocation_create(rnp_key_handle_t        signer,
                                        rnp_uid_handle_t        uid,
                                        rnp_signature_handle_t *sig)
try {
    if (!signer || !uid || !sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *sigkey = get_key_require_secret(signer);
    auto *tgkey = uid->key;
    if (!sigkey || !tgkey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return create_key_signature(
      signer->ffi, *sigkey, *tgkey, uid->idx, *sig, PGP_SIG_REV_CERT);
}
FFI_GUARD

rnp_result_t
rnp_key_revocation_signature_create(rnp_key_handle_t        signer,
                                    rnp_key_handle_t        target,
                                    rnp_signature_handle_t *sig)
try {
    return create_key_signature(signer, target, sig, PGP_SIG_REV_KEY);
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_hash(rnp_signature_handle_t sig, const char *hash)
try {
    if (!sig || !hash) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!str_to_hash_alg(hash, &sig->sig->sig.halg)) {
        FFI_LOG(sig->ffi, "Invalid hash: %s", hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_creation(rnp_signature_handle_t sig, uint32_t ctime)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->sig->sig.set_creation(ctime);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_key_flags(rnp_signature_handle_t sig, uint32_t flags)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    uint32_t check = flags;
    extract_flag(check,
                 PGP_KF_SIGN | PGP_KF_CERTIFY | PGP_KF_ENCRYPT_COMMS | PGP_KF_ENCRYPT_STORAGE |
                   PGP_KF_SPLIT | PGP_KF_AUTH | PGP_KF_SHARED | PGP_KF_ADSK |
                   PGP_KF_TIMESTAMPING);
    if (check) {
        FFI_LOG(sig->ffi, "Unknown key flags: %#" PRIx32, check);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->sig->sig.set_key_flags(flags);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_key_expiration(rnp_signature_handle_t sig, uint32_t expiry)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->sig->sig.set_key_expiration(expiry);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_features(rnp_signature_handle_t sig, uint32_t features)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    uint32_t flags = features;
    extract_flag(flags, RNP_KEY_FEATURE_MDC | RNP_KEY_FEATURE_AEAD | RNP_KEY_FEATURE_V5);
    if (flags) {
        FFI_LOG(sig->ffi, "Unknown key features: %#" PRIx32, flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->sig->sig.set_key_features(features & 0xff);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_add_preferred_alg(rnp_signature_handle_t sig, const char *alg)
try {
    if (!sig || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    int symm_alg = alg_id_by_name(rnp::registry::AlgType::SymmetricCipher, alg);
    if (symm_alg < 0) {
        FFI_LOG(sig->ffi, "Unknown symmetric algorithm: %s", alg);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto algs = sig->sig->sig.preferred_symm_algs();
    algs.push_back(static_cast<uint8_t>(symm_alg));
    sig->sig->sig.set_preferred_symm_algs(algs);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_add_preferred_hash(rnp_signature_handle_t sig, const char *hash)
try {
    if (!sig || !hash) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    int hash_alg = alg_id_by_name(rnp::registry::AlgType::Hash, hash);
    if (hash_alg < 0) {
        FFI_LOG(sig->ffi, "Unknown hash algorithm: %s", hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto algs = sig->sig->sig.preferred_hash_algs();
    algs.push_back(static_cast<uint8_t>(hash_alg));
    sig->sig->sig.set_preferred_hash_algs(algs);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_add_preferred_zalg(rnp_signature_handle_t sig, const char *zalg)
try {
    if (!sig || !zalg) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto z_alg = id_str_pair::lookup(compress_alg_map, zalg, PGP_C_UNKNOWN);
    if (z_alg == PGP_C_UNKNOWN) {
        FFI_LOG(sig->ffi, "Unknown compression algorithm: %s", zalg);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto algs = sig->sig->sig.preferred_z_algs();
    algs.push_back(z_alg);
    sig->sig->sig.set_preferred_z_algs(algs);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_primary_uid(rnp_signature_handle_t sig, bool primary)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->sig->sig.set_primary_uid(primary);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_key_server(rnp_signature_handle_t sig, const char *keyserver)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!keyserver) {
        keyserver = "";
    }
    sig->sig->sig.set_key_server(keyserver);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_key_server_prefs(rnp_signature_handle_t sig, uint32_t flags)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    uint32_t check = flags;
    extract_flag(check, RNP_KEY_SERVER_NO_MODIFY);
    if (check) {
        FFI_LOG(sig->ffi, "Unknown key server prefs: %#" PRIx32, check);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->sig->sig.set_key_server_prefs(flags & 0xff);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_revocation_reason(rnp_signature_handle_t sig,
                                        const char *           code,
                                        const char *           reason)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::Revocation rev;
    if (!fill_revocation_reason(sig->ffi, rev, code, reason)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->sig->sig.set_revocation_reason(rev.code, rev.reason);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_revoker(rnp_signature_handle_t sig,
                              rnp_key_handle_t       revoker,
                              uint32_t               flags)
try {
    if (!sig || !revoker) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    bool sensitive = extract_flag(flags, RNP_REVOKER_SENSITIVE);
    if (flags) {
        FFI_LOG(sig->ffi, "Unsupported flags: %" PRIu32, flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto key = get_key_prefer_public(revoker);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->sig->sig.set_revoker(*key, sensitive);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_set_trust_level(rnp_signature_handle_t sig, uint8_t level, uint8_t amount)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    sig->sig->sig.set_trust(level, amount);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_signature_sign(rnp_signature_handle_t sig)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto &sigpkt = sig->sig->sig;
    /* Get signer and target */
    auto signer = sig->ffi->secring->get_signer(sigpkt);
    if (!signer) {
        return RNP_ERROR_BAD_STATE;
    }
    auto &profile = sig->ffi->context.profile;
    auto  now = sig->ffi->context.time();
    {
        uint32_t bits = 0;
        if (signer->material()) {
            bits = static_cast<uint32_t>(signer->material()->bits());
        }
        if (rnp::check_public_key_subject(profile,
                                          signer->alg(),
                                          bits,
                                          signer->curve(),
                                          static_cast<uint8_t>(signer->version()),
                                          rnp::SecurityAction::SignKey,
                                          now) != rnp::SecurityVerdict::Allow) {
            FFI_LOG(sig->ffi,
                    "Refusing to create key signature with deprecated/disallowed key alg");
            return RNP_ERROR_DEPRECATED_ALGORITHM;
        }
    }
    if (rnp::check_hash_subject(profile,
                                sigpkt.halg,
                                rnp::SecurityAction::SignKey,
                                rnp::SecurityUsage::SignatureKey,
                                now)
          .verdict != rnp::SecurityVerdict::Allow) {
        FFI_LOG(sig->ffi, "Refusing to create key signature with weak hash algorithm");
        return RNP_ERROR_SIG_WEAK_HASH;
    }
    /* Unlock if needed */
    rnp::KeyLocker seclock(*signer);
    if (!signer->has_tpm() && signer->is_locked()) {
        if (rnp_result_t policy = signer->check_protection_policy(
              sig->ffi->context, rnp::SecurityAction::Decrypt)) {
            FFI_LOG(sig->ffi,
                    "Key protection parameters are disallowed by the security profile");
            return policy;
        }
        if (!signer->unlock(sig->ffi->pass_provider, PGP_OP_UNLOCK, &sig->ffi->context)) {
            FFI_LOG(sig->ffi, "Failed to unlock secret key");
            return RNP_ERROR_BAD_PASSWORD;
        }
    }
    /* Sign */
    const pgp_userid_pkt_t *uidptr = nullptr;
    bool                    front = false;
    switch (sigpkt.type()) {
    case PGP_CERT_POSITIVE:
    case PGP_CERT_CASUAL:
    case PGP_CERT_PERSONA:
    case PGP_CERT_GENERIC:
    case PGP_SIG_REV_CERT: {
        assert(sig->sig->uid != rnp::UserID::None);
        assert(sig->sig->uid < sig->key->uid_count());
        if (sig->sig->uid >= sig->key->uid_count()) {
            return RNP_ERROR_BAD_STATE;
        }
        auto &uidpkt = sig->key->get_uid(sig->sig->uid).pkt;
        signer->sign_cert(
          sig->key->pkt(), uidpkt, sigpkt, sig->ffi->context, &sig->ffi->pass_provider);
        uidptr = &uidpkt;
        break;
    }
    case PGP_SIG_DIRECT:
        signer->sign_direct(
          sig->key->pkt(), sigpkt, sig->ffi->context, &sig->ffi->pass_provider);
        front = true;
        break;
    case PGP_SIG_REV_KEY:
        signer->sign_direct(
          sig->key->pkt(), sigpkt, sig->ffi->context, &sig->ffi->pass_provider);
        front = true;
        break;
    case PGP_SIG_REV_SUBKEY:
        signer->sign_binding(
          sig->key->pkt(), sigpkt, sig->ffi->context, &sig->ffi->pass_provider);
        front = true;
        break;
    default:
        FFI_LOG(sig->ffi, "Not yet supported signature type.");
        return RNP_ERROR_BAD_STATE;
    }
    /* Add to the keyring(s) */
    auto secsig = sig->ffi->secring->add_key_sig(sig->key->fp(), sigpkt, uidptr, front);
    auto pubsig = sig->ffi->pubring->add_key_sig(sig->key->fp(), sigpkt, uidptr, front);
    /* Should not happen but let's check */
    if (!secsig && !pubsig) {
        return RNP_ERROR_BAD_STATE;
    }
    /* Replace owned sig with pointer to the key's one */
    delete sig->sig;
    sig->sig = pubsig ? pubsig : secsig;
    sig->own_sig = false;
    sig->new_sig = false;

    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_revoker_count(rnp_key_handle_t handle, size_t *count)
try {
    if (!handle || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    *count = key->revoker_count();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_revoker_at(rnp_key_handle_t handle, size_t idx, char **revoker)
try {
    if (!handle || !revoker) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    if (idx >= key->revoker_count()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return ret_fingerprint(key->get_revoker(idx), revoker);
}
FFI_GUARD

rnp_result_t
rnp_key_get_revocation_signature(rnp_key_handle_t handle, rnp_signature_handle_t *sig)
try {
    if (!handle || !sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    if (!key->revoked()) {
        *sig = NULL;
        return RNP_SUCCESS;
    }
    if (!key->has_sig(key->revocation().sigid)) {
        return RNP_ERROR_BAD_STATE;
    }
    return rnp_key_return_signature(
      handle->ffi, key, &key->get_sig(key->revocation().sigid), sig);
}
FFI_GUARD

static std::vector<const pgp::pkt::sigsub::ReplacementKey::Target *>
replacement_key_targets(const rnp::Key *key)
{
    std::vector<const pgp::pkt::sigsub::ReplacementKey::Target *> targets;
    const auto *rk = key ? key->current_replacement_key() : nullptr;
    if (!rk) {
        return targets;
    }
    for (const auto &target : rk->targets()) {
        if (target.understood()) {
            targets.push_back(&target);
        }
    }
    return targets;
}

rnp_result_t
rnp_key_get_replacement_key_count(rnp_key_handle_t handle, bool *backward, size_t *count)
try {
    if (!handle || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const auto *rk = key->current_replacement_key();
    if (backward) {
        *backward = rk ? rk->backward_references() : false;
    }
    *count = rk ? replacement_key_targets(key).size() : 0;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_replacement_key_at(rnp_key_handle_t handle, size_t idx, char **fprint)
try {
    if (!fprint) {
        return RNP_ERROR_NULL_POINTER;
    }
    *fprint = NULL;
    if (!handle) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto targets = replacement_key_targets(key);
    if (idx >= targets.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const auto &target = *targets[idx];
    return hex_encode_value(target.fingerprint.data(), target.fingerprint.size(), fprint);
}
FFI_GUARD

rnp_result_t
rnp_key_matches_replacement_target(rnp_key_handle_t handle,
                                   rnp_key_handle_t candidate,
                                   bool *           result)
try {
    if (!handle || !candidate || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    auto *ckey = get_key_prefer_public(candidate);
    if (!key || !ckey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *result = key->replacement_key_refers_to(*ckey);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_is_identity_equivalent(rnp_key_handle_t handle, rnp_key_handle_t other, bool *result)
try {
    if (!handle || !other || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    auto *okey = get_key_prefer_public(other);
    if (!key || !okey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *result = key->replacement_key_bound(*okey, handle->ffi->context.time());
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_uid_get_signature_count(rnp_uid_handle_t handle, size_t *count)
try {
    if (!handle || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *count = handle->key->get_uid(handle->idx).sig_count();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_uid_get_signature_at(rnp_uid_handle_t handle, size_t idx, rnp_signature_handle_t *sig)
try {
    if (!handle || !sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto &uid = handle->key->get_uid(handle->idx);
    if (idx >= uid.sig_count()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto &sigid = uid.get_sig(idx);
    if (!handle->key->has_sig(sigid)) {
        return RNP_ERROR_BAD_STATE;
    }
    return rnp_key_return_signature(
      handle->ffi, handle->key, &handle->key->get_sig(sigid), sig);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_type(rnp_signature_handle_t handle, char **type)
try {
    if (!handle || !type) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto sigtype = id_str_pair::lookup(sig_type_map, handle->sig->sig.type());
    return ret_str_value(sigtype, type);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_alg(rnp_signature_handle_t handle, char **alg)
try {
    if (!handle || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return get_pk_alg_value(handle->sig->sig.palg, alg);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_hash_alg(rnp_signature_handle_t handle, char **alg)
try {
    if (!handle || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return get_alg_value(rnp::registry::AlgType::Hash, handle->sig->sig.halg, alg);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_creation(rnp_signature_handle_t handle, uint32_t *create)
try {
    if (!handle || !create) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *create = handle->sig->sig.creation();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_subpacket_count(rnp_signature_handle_t handle, size_t *count)
try {
    if (!handle || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *count = handle->sig->sig.subpkts.size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_subpacket_at(rnp_signature_handle_t handle,
                           size_t                 idx,
                           rnp_sig_subpacket_t *  subpkt)
try {
    if (!handle || !subpkt) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (idx >= handle->sig->sig.subpkts.size()) {
        return RNP_ERROR_NOT_FOUND;
    }
    *subpkt = new rnp_sig_subpacket_st(*handle->sig->sig.subpkts[idx]);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_subpacket_find(rnp_signature_handle_t handle,
                             uint8_t                type,
                             bool                   hashed,
                             size_t                 skip,
                             rnp_sig_subpacket_t *  subpkt)
try {
    if (!handle || !subpkt) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto idx = handle->sig->sig.find_subpkt(type, hashed, skip);
    return rnp_signature_subpacket_at(handle, idx, subpkt);
}
FFI_GUARD

rnp_result_t
rnp_signature_subpacket_info(rnp_sig_subpacket_t subpkt,
                             uint8_t *           type,
                             bool *              hashed,
                             bool *              critical)
try {
    if (!subpkt) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (type) {
        *type = subpkt->sub.raw_type();
    }
    if (hashed) {
        *hashed = subpkt->sub.hashed();
    }
    if (critical) {
        *critical = subpkt->sub.critical();
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_subpacket_data(rnp_sig_subpacket_t subpkt, uint8_t **data, size_t *size)
try {
    if (!subpkt || !data || !size) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto &subdata = subpkt->sub.data();
    if (!subdata.size()) {
        return RNP_ERROR_BAD_STATE;
    }
    return ret_vec_value(subdata, data, size);
}
FFI_GUARD

rnp_result_t
rnp_signature_subpacket_destroy(rnp_sig_subpacket_t subpkt)
try {
    delete subpkt;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_expiration(rnp_signature_handle_t handle, uint32_t *expires)
try {
    if (!handle || !expires) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *expires = handle->sig->sig.expiration();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_features(rnp_signature_handle_t handle, uint32_t *features)
try {
    if (!handle || !features) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *features = handle->sig->sig.key_get_features();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_preferred_alg_count(rnp_signature_handle_t sig, size_t *count)
try {
    if (!sig || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *count = sig->sig->sig.preferred_symm_algs().size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_preferred_alg(rnp_signature_handle_t sig, size_t idx, char **alg)
try {
    if (!sig || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto algs = sig->sig->sig.preferred_symm_algs();
    if (idx >= algs.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return get_alg_value(rnp::registry::AlgType::SymmetricCipher, algs[idx], alg);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_preferred_hash_count(rnp_signature_handle_t sig, size_t *count)
try {
    if (!sig || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *count = sig->sig->sig.preferred_hash_algs().size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_preferred_hash(rnp_signature_handle_t sig, size_t idx, char **alg)
try {
    if (!sig || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto algs = sig->sig->sig.preferred_hash_algs();
    if (idx >= algs.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return get_alg_value(rnp::registry::AlgType::Hash, algs[idx], alg);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_preferred_zalg_count(rnp_signature_handle_t sig, size_t *count)
try {
    if (!sig || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *count = sig->sig->sig.preferred_z_algs().size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_preferred_zalg(rnp_signature_handle_t sig, size_t idx, char **alg)
try {
    if (!sig || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto algs = sig->sig->sig.preferred_z_algs();
    if (idx >= algs.size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return get_map_value(compress_alg_map, algs[idx], alg);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_key_flags(rnp_signature_handle_t sig, uint32_t *flags)
try {
    if (!sig || !flags) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *flags = sig->sig->sig.key_flags();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_key_expiration(rnp_signature_handle_t sig, uint32_t *expiry)
try {
    if (!sig || !expiry) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *expiry = sig->sig->sig.key_expiration();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_primary_uid(rnp_signature_handle_t sig, bool *primary)
try {
    if (!sig || !primary) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *primary = sig->sig->sig.primary_uid();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_key_server(rnp_signature_handle_t sig, char **keyserver)
try {
    if (!sig || !keyserver) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return ret_str_value(sig->sig->sig.key_server().c_str(), keyserver);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_key_server_prefs(rnp_signature_handle_t sig, uint32_t *flags)
try {
    if (!sig || !flags) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *flags = sig->sig->sig.key_server_prefs();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_keyid(rnp_signature_handle_t handle, char **result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!handle->sig->sig.has_keyid()) {
        *result = NULL;
        return RNP_SUCCESS;
    }
    return ret_keyid(handle->sig->sig.keyid(), result);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_key_fprint(rnp_signature_handle_t handle, char **result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!handle->sig->sig.has_keyfp()) {
        *result = NULL;
        return RNP_SUCCESS;
    }
    return ret_fingerprint(handle->sig->sig.keyfp(), result);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_signer(rnp_signature_handle_t sig, rnp_key_handle_t *key)
try {
    if (!sig || !sig->sig || !key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *key = get_signer_handle(sig->ffi, sig->sig->sig);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_revoker(rnp_signature_handle_t handle, char **revoker)
try {
    if (!handle || !revoker) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto &sig = handle->sig->sig;
    if (!sig.has_revoker()) {
        *revoker = NULL;
        return RNP_SUCCESS;
    }
    return ret_fingerprint(sig.revoker(), revoker);
}
FFI_GUARD

rnp_result_t
rnp_signature_get_revocation_reason(rnp_signature_handle_t sig, char **code, char **reason)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    std::string rcode;
    std::string rreason;
    if (sig->sig->sig.has_revocation_reason()) {
        rcode = id_str_pair::lookup(revocation_code_map, sig->sig->sig.revocation_code(), "");
        rreason = sig->sig->sig.revocation_reason();
    }
    if (code) {
        rnp_result_t ret = ret_str_value(rcode.c_str(), code);
        if (ret) {
            return ret;
        }
    }
    if (reason) {
        rnp_result_t ret = ret_str_value(rreason.c_str(), reason);
        if (ret) {
            if (code) {
                free(*code);
                *code = NULL;
            }
            return ret;
        }
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_get_trust_level(rnp_signature_handle_t sig, uint8_t *level, uint8_t *amount)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (level) {
        *level = sig->sig->sig.trust_level();
    }
    if (amount) {
        *amount = sig->sig->sig.trust_amount();
    }
    return RNP_SUCCESS;
}
FFI_GUARD

static rnp_result_t
validation_status(const rnp::SigValidity &validity)
{
    if (!validity.validated()) {
        return RNP_ERROR_VERIFICATION_FAILED;
    }
    if (validity.expired()) {
        return RNP_ERROR_SIGNATURE_EXPIRED;
    }
    if (validity.no_signer()) {
        return RNP_ERROR_KEY_NOT_FOUND;
    }
    return validity.valid() ? RNP_SUCCESS : RNP_ERROR_SIGNATURE_INVALID;
}

rnp_result_t
rnp_signature_is_valid(rnp_signature_handle_t sig, uint32_t flags)
try {
    if (!sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig || sig->new_sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    bool revalidate = extract_flag(flags, RNP_SIGNATURE_REVALIDATE);
    if (flags) {
        RNP_LOG("Unknown flags: %" PRIu32, flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* We do not revalidate document or new signatures */
    if (sig->own_sig) {
        if (revalidate) {
            RNP_LOG("revalidate flag for document signature - ignoring");
        }
        return validation_status(sig->sig->validity);
    }

    auto ssig = sig->sig;
    if (revalidate) {
        ssig->validity.reset();
    }
    if (!ssig->validity.validated()) {
        auto *signer = sig->ffi->pubring->get_signer(ssig->sig, &sig->ffi->key_provider);
        if (!signer) {
            ssig->validity.mark_validated(RNP_ERROR_SIG_NO_SIGNER_KEY);
            return RNP_ERROR_KEY_NOT_FOUND;
        }
        ensure_key_validated(sig->ffi, signer);
        signer->validate_sig(*sig->key, *ssig, sig->ffi->context);
    }

    return validation_status(ssig->validity);
}
FFI_GUARD

rnp_result_t
rnp_signature_error_count(rnp_signature_handle_t sig, size_t *count)
try {
    if (!sig || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!sig->sig->validity.validated()) {
        return RNP_ERROR_VERIFICATION_FAILED;
    }
    *count = sig->sig->validity.errors().size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_error_at(rnp_signature_handle_t sig, size_t idx, rnp_result_t *error)
try {
    if (!sig || !error) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (idx >= sig->sig->validity.errors().size()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *error = sig->sig->validity.errors().at(idx);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_signature_packet_to_json(rnp_signature_handle_t sig, uint32_t flags, char **json)
try {
    if (!sig || !json) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    rnp::MemoryDest memdst;
    sig->sig->sig.write(memdst.dst());
    auto              vec = memdst.to_vector();
    rnp::MemorySource memsrc(vec);
    return rnp_dump_src_to_json(memsrc.src(), flags, json, NULL);
}
FFI_GUARD

rnp_result_t
rnp_signature_remove(rnp_key_handle_t key, rnp_signature_handle_t sig)
try {
    if (!key || !sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (sig->own_sig || !sig->sig) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *pkey = get_key_require_public(key);
    auto *skey = get_key_require_secret(key);
    if (!pkey && !skey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto sigid = sig->sig->sigid;
    bool ok = false;
    if (pkey) {
        ok = pkey->del_sig(sigid);
        pkey->revalidate(*key->ffi->pubring);
    }
    if (skey) {
        /* secret key may not have signature, but we still need to delete it at least once to
         * succeed */
        ok = skey->del_sig(sigid) || ok;
        skey->revalidate(*key->ffi->secring);
    }
    return ok ? RNP_SUCCESS : RNP_ERROR_NO_SIGNATURES_FOUND;
}
FFI_GUARD

static rnp_result_t
write_signature(rnp_signature_handle_t sig, pgp_dest_t &dst)
{
    sig->sig->raw.write(dst);
    dst_flush(&dst);
    return dst.werr;
}

rnp_result_t
rnp_signature_export(rnp_signature_handle_t sig, rnp_output_t output, uint32_t flags)
try {
    if (!sig || !sig->sig || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::ffi::ExportSignatureRequest request;
    rnp_result_t ret = rnp::ffi::export_signature_request(sig->ffi, flags, request);
    if (ret) {
        return ret;
    }
    if (request.armored) {
        /* an exported signature is armored as a signature, not as a key (RFC 9580,
         * 6.2.1) */
        rnp::ArmoredDest armor(output->dst, PGP_ARMORED_SIGNATURE);
        ret = write_signature(sig, armor.dst());
        /* the armor tail is written by the finish: its failure must not be lost,
         * see issue #1168 */
        if (!ret && dst_finish(&armor.dst())) {
            ret = RNP_ERROR_WRITE;
        }
    } else {
        ret = write_signature(sig, output->dst);
    }
    output->keep = !ret;
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_signature_handle_destroy(rnp_signature_handle_t sig)
try {
    if (sig && sig->own_sig) {
        delete sig->sig;
    }
    delete sig;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_uid_is_revoked(rnp_uid_handle_t uid, bool *result)
try {
    if (!uid || !result) {
        return RNP_ERROR_NULL_POINTER;
    }

    if (!uid->key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    ensure_key_validated(uid->ffi, uid->key);
    *result = uid->key->get_uid(uid->idx).revoked;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_uid_get_revocation_signature(rnp_uid_handle_t uid, rnp_signature_handle_t *sig)
try {
    if (!uid || !sig) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!uid->key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (uid->idx >= uid->key->uid_count()) {
        return RNP_ERROR_BAD_STATE;
    }
    ensure_key_validated(uid->ffi, uid->key);
    const auto &userid = uid->key->get_uid(uid->idx);
    if (!userid.revoked) {
        *sig = NULL;
        return RNP_SUCCESS;
    }
    if (!uid->key->has_sig(userid.revocation.sigid)) {
        return RNP_ERROR_BAD_STATE;
    }
    return rnp_key_return_signature(
      uid->ffi, uid->key, &uid->key->get_sig(userid.revocation.sigid), sig);
}
FFI_GUARD

rnp_result_t
rnp_uid_remove(rnp_key_handle_t key, rnp_uid_handle_t uid)
try {
    if (!key || !uid) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *pkey = get_key_require_public(key);
    auto *skey = get_key_require_secret(key);
    if (!pkey && !skey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if ((uid->key != pkey) && (uid->key != skey)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    bool ok = false;
    if (pkey && (pkey->uid_count() > uid->idx)) {
        pkey->del_uid(uid->idx);
        pkey->revalidate(*key->ffi->pubring);
        ok = true;
    }
    if (skey && (skey->uid_count() > uid->idx)) {
        skey->del_uid(uid->idx);
        skey->revalidate(*key->ffi->secring);
        ok = true;
    }
    return ok ? RNP_SUCCESS : RNP_ERROR_BAD_PARAMETERS;
}
FFI_GUARD

rnp_result_t
rnp_uid_handle_destroy(rnp_uid_handle_t uid)
try {
    free(uid);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_version(rnp_key_handle_t handle, uint32_t *version)
try {
    if (!handle || !version) {
        return RNP_ERROR_NULL_POINTER;
    }

    *version = get_key_prefer_public(handle)->version();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_key_flags(rnp_key_handle_t handle, uint32_t *flags)
try {
    if (!handle || !flags) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    *flags = key->flags();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_subkey_count(rnp_key_handle_t handle, size_t *count)
try {
    if (!handle || !count) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *count = key->subkey_count();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_subkey_at(rnp_key_handle_t handle, size_t idx, rnp_key_handle_t *subkey)
try {
    if (!handle || !subkey) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (idx >= key->subkey_count()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::KeyFingerprintSearch search(key->get_subkey_fp(idx));
    return rnp_locate_key_int(handle->ffi, search, subkey);
}
FFI_GUARD

rnp_result_t
rnp_key_get_default_key(rnp_key_handle_t  primary_key,
                        const char *      usage,
                        uint32_t          flags,
                        rnp_key_handle_t *default_key)
try {
    if (!primary_key || !usage || !default_key) {
        return RNP_ERROR_NULL_POINTER;
    }
    uint32_t keyflag = 0;
    if (!str_to_key_flag(usage, &keyflag)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    bool no_primary = extract_flag(flags, RNP_KEY_SUBKEYS_ONLY);
#if defined(ENABLE_PQC)
    bool prefer_pqc_enc_subkey = extract_flag(flags, RNP_KEY_PREFER_PQC_ENC_SUBKEY);
#else
    bool       prefer_pqc_enc_subkey = false;
#endif
    if (flags) {
        FFI_LOG(primary_key->ffi, "Invalid flags: %" PRIu32, flags);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_op_t op = PGP_OP_UNKNOWN;
    bool     secret = false;
    switch (keyflag) {
    case PGP_KF_SIGN:
        op = PGP_OP_SIGN;
        secret = true;
        break;
    case PGP_KF_CERTIFY:
        op = PGP_OP_CERTIFY;
        secret = true;
        break;
    case PGP_KF_ENCRYPT:
        op = PGP_OP_ENCRYPT;
        break;
    default:
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *key = get_key_prefer_public(primary_key);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *defkey = find_suitable_key(op,
                                     key,
                                     &primary_key->ffi->key_provider,
                                     no_primary,
                                     prefer_pqc_enc_subkey,
                                     false,
                                     &primary_key->ffi->context);
    if (!defkey) {
        *default_key = NULL;
        if (key_on_token_for_op(op, key, &primary_key->ffi->key_provider, no_primary)) {
            return RNP_ERROR_KEY_ON_TOKEN;
        }
        return RNP_ERROR_NO_SUITABLE_KEY;
    }

    rnp::KeyFingerprintSearch search(defkey->fp());
    rnp_result_t ret = rnp_locate_key_int(primary_key->ffi, search, default_key, secret);

    if (!*default_key && !ret) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_key_get_alg(rnp_key_handle_t handle, char **alg)
try {
    if (!handle || !alg) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return get_pk_alg_value(key->alg(), alg);
}
FFI_GUARD

rnp_result_t
rnp_key_get_bits(rnp_key_handle_t handle, uint32_t *bits)
try {
    if (!handle || !bits) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key || !key->material()) {
        return RNP_ERROR_BAD_PARAMETERS; // LCOV_EXCL_LINE
    }
    size_t _bits = key->material()->bits();
    if (!_bits) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *bits = _bits;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_dsa_qbits(rnp_key_handle_t handle, uint32_t *qbits)
try {
    if (!handle || !qbits) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto material = dynamic_cast<const pgp::DSAKeyMaterial *>(key->material());
    if (!material) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *qbits = material->qbits();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_curve(rnp_key_handle_t handle, char **curve)
try {
    if (!handle || !curve) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_curve_t _curve = key->curve();
    if (_curve == PGP_CURVE_UNKNOWN) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const char *curvename = NULL;
    if (!curve_type_to_str(_curve, &curvename)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return ret_str_value(curvename, curve);
}
FFI_GUARD

rnp_result_t
rnp_key_get_fprint(rnp_key_handle_t handle, char **fprint)
try {
    if (!handle || !fprint) {
        return RNP_ERROR_NULL_POINTER;
    }
    return ret_fingerprint(get_key_prefer_public(handle)->fp(), fprint);
}
FFI_GUARD

rnp_result_t
rnp_key_get_keyid(rnp_key_handle_t handle, char **keyid)
try {
    if (!handle || !keyid) {
        return RNP_ERROR_NULL_POINTER;
    }
    return ret_keyid(get_key_prefer_public(handle)->keyid(), keyid);
}
FFI_GUARD

rnp_result_t
rnp_key_get_grip(rnp_key_handle_t handle, char **grip)
try {
    if (!handle || !grip) {
        return RNP_ERROR_NULL_POINTER;
    }

    return ret_grip(get_key_prefer_public(handle)->grip(), grip);
}
FFI_GUARD

static const pgp::KeyGrip *
rnp_get_grip_by_fp(rnp_ffi_t ffi, const pgp::Fingerprint &fp)
{
    auto *key = ffi->pubring->get_key(fp);
    if (!key) {
        key = ffi->secring->get_key(fp);
    }
    return key ? &key->grip() : nullptr;
}

rnp_result_t
rnp_key_get_primary_grip(rnp_key_handle_t handle, char **grip)
try {
    if (!handle || !grip) {
        return RNP_ERROR_NULL_POINTER;
    }

    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!key->is_subkey()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!key->has_primary_fp()) {
        *grip = NULL;
        return RNP_SUCCESS;
    }
    const pgp::KeyGrip *pgrip = rnp_get_grip_by_fp(handle->ffi, key->primary_fp());
    if (!pgrip) {
        *grip = NULL;
        return RNP_SUCCESS;
    }
    return ret_grip(*pgrip, grip);
}
FFI_GUARD

rnp_result_t
rnp_key_get_primary_fprint(rnp_key_handle_t handle, char **fprint)
try {
    if (!handle || !fprint) {
        return RNP_ERROR_NULL_POINTER;
    }

    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!key->is_subkey()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!key->has_primary_fp()) {
        *fprint = NULL;
        return RNP_SUCCESS;
    }
    return ret_fingerprint(key->primary_fp(), fprint);
}
FFI_GUARD

rnp_result_t
rnp_key_allows_usage(rnp_key_handle_t handle, const char *usage, bool *result)
try {
    if (!handle || !usage || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    uint32_t flag = 0;
    if (!str_to_key_flag(usage, &flag)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    *result = key->flags() & flag;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_creation(rnp_key_handle_t handle, uint32_t *result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *result = key->creation();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_is_revoked(rnp_key_handle_t handle, bool *result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    *result = key->revoked();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_is_valid(rnp_key_handle_t handle, bool *result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_require_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    if (!key->validated()) {
        return RNP_ERROR_VERIFICATION_FAILED;
    }
    *result = key->valid();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_valid_till(rnp_key_handle_t handle, uint32_t *result)
try {
    if (!result) {
        return RNP_ERROR_NULL_POINTER;
    }
    uint64_t     res = 0;
    rnp_result_t ret = rnp_key_valid_till64(handle, &res);
    if (ret) {
        return ret;
    }
    if (res == UINT64_MAX) {
        *result = UINT32_MAX;
    } else if (res >= UINT32_MAX) {
        *result = UINT32_MAX - 1;
    } else {
        *result = (uint32_t) res;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_valid_till64(rnp_key_handle_t handle, uint64_t *result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_require_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (!key->validated()) {
        ensure_key_validated(handle, key);
    }
    if (!key->validated()) {
        return RNP_ERROR_VERIFICATION_FAILED;
    }

    if (key->is_subkey()) {
        /* check validity time of the primary key as well */
        auto *primary = handle->ffi->pubring->primary_key(*key);
        if (!primary) {
            /* no primary key - subkey considered as never valid */
            *result = 0;
            return RNP_SUCCESS;
        }
        if (!primary->validated()) {
            ensure_key_validated(handle, primary);
        }
        if (!primary->validated()) {
            return RNP_ERROR_VERIFICATION_FAILED;
        }
        *result = key->valid_till();
    } else {
        *result = key->valid_till();
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_expiration(rnp_key_handle_t handle, uint32_t *result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    *result = key->expiration();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_set_expiration(rnp_key_handle_t key, uint32_t expiry)
try {
    if (!key) {
        return RNP_ERROR_NULL_POINTER;
    }

    auto *pkey = get_key_prefer_public(key);
    if (!pkey) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *skey = get_key_require_secret(key);
    if (!skey) {
        FFI_LOG(key->ffi, "Secret key required.");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (pkey->is_primary()) {
        rnp_result_t ret = pgp_key_set_expiration(
          pkey, skey, expiry, key->ffi->pass_provider, key->ffi->context);
        if (ret) {
            return ret;
        }
        pkey->revalidate(*key->ffi->pubring);
        if (pkey != skey) {
            skey->revalidate(*key->ffi->secring);
        }
        return RNP_SUCCESS;
    }

    /* for subkey we need primary key */
    if (!pkey->has_primary_fp()) {
        FFI_LOG(key->ffi, "Primary key fp not available.");
        return RNP_ERROR_BAD_PARAMETERS;
    }

    rnp::KeyFingerprintSearch search(pkey->primary_fp());
    auto *                    prim_sec = find_key(key->ffi, search, true, true);
    if (!prim_sec) {
        FFI_LOG(key->ffi, "Primary secret key not found.");
        return RNP_ERROR_KEY_NOT_FOUND;
    }
    rnp_result_t ret = pgp_subkey_set_expiration(
      pkey, prim_sec, skey, expiry, key->ffi->pass_provider, key->ffi->context);
    if (ret) {
        return ret;
    }
    prim_sec->revalidate(*key->ffi->secring);
    auto *prim_pub = find_key(key->ffi, search, false, true);
    if (prim_pub) {
        prim_pub->revalidate(*key->ffi->pubring);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_revocation_reason(rnp_key_handle_t handle, char **result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    if (!key->revoked()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return ret_str_value(key->revocation().reason.c_str(), result);
}
FFI_GUARD

static rnp_result_t
rnp_key_is_revoked_with_code(rnp_key_handle_t handle, bool *result, int code)
{
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    ensure_key_validated(handle, key);
    /* a key which is not revoked at all is a normal state, reported as false */
    *result = key->revoked() && (key->revocation().code == code);
    return RNP_SUCCESS;
}

rnp_result_t
rnp_key_is_superseded(rnp_key_handle_t handle, bool *result)
try {
    return rnp_key_is_revoked_with_code(handle, result, PGP_REVOCATION_SUPERSEDED);
}
FFI_GUARD

rnp_result_t
rnp_key_is_compromised(rnp_key_handle_t handle, bool *result)
try {
    return rnp_key_is_revoked_with_code(handle, result, PGP_REVOCATION_COMPROMISED);
}
FFI_GUARD

rnp_result_t
rnp_key_is_retired(rnp_key_handle_t handle, bool *result)
try {
    return rnp_key_is_revoked_with_code(handle, result, PGP_REVOCATION_RETIRED);
}
FFI_GUARD

rnp_result_t
rnp_key_is_expired(rnp_key_handle_t handle, bool *result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);
    *result = key->expired();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_protection_type(rnp_key_handle_t key, char **type)
try {
    if (!key || !type) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!key->sec) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    const pgp_s2k_t &s2k = key->sec->pkt().sec_protection.s2k;
    const char *     res = "Unknown";
    if (s2k.usage == PGP_S2KU_NONE) {
        res = "None";
    }
    if ((s2k.usage == PGP_S2KU_ENCRYPTED) && (s2k.specifier != PGP_S2KS_EXPERIMENTAL)) {
        res = "Encrypted";
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    if ((s2k.usage == PGP_S2KU_AEAD) && (s2k.specifier != PGP_S2KS_EXPERIMENTAL)) {
        res = "AEAD-encrypted";
    }
#endif
    if ((s2k.usage == PGP_S2KU_ENCRYPTED_AND_HASHED) &&
        (s2k.specifier != PGP_S2KS_EXPERIMENTAL)) {
        res = "Encrypted-Hashed";
    }
    if ((s2k.specifier == PGP_S2KS_EXPERIMENTAL) &&
        (s2k.gpg_ext_num == PGP_S2K_GPG_NO_SECRET)) {
        res = "GPG-None";
    }
    if ((s2k.specifier == PGP_S2KS_EXPERIMENTAL) &&
        (s2k.gpg_ext_num == PGP_S2K_GPG_SMARTCARD)) {
        res = "GPG-Smartcard";
    }
    if (key->sec->has_tpm()) {
        res = "TPM";
    }

    return ret_str_value(res, type);
}
FFI_GUARD

rnp_result_t
rnp_key_get_protection_mode(rnp_key_handle_t key, char **mode)
try {
    if (!key || !mode) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!key->sec) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (key->sec->pkt().sec_protection.s2k.usage == PGP_S2KU_NONE) {
        return ret_str_value("None", mode);
    }
    if (key->sec->pkt().sec_protection.s2k.specifier == PGP_S2KS_EXPERIMENTAL) {
        return ret_str_value("Unknown", mode);
    }

    return get_map_value(cipher_mode_map, key->sec->pkt().sec_protection.cipher_mode, mode);
}
FFI_GUARD

static bool
pgp_key_has_encryption_info(const rnp::Key *key)
{
    return (key->pkt().sec_protection.s2k.usage != PGP_S2KU_NONE) &&
           (key->pkt().sec_protection.s2k.specifier != PGP_S2KS_EXPERIMENTAL);
}

rnp_result_t
rnp_key_get_protection_cipher(rnp_key_handle_t key, char **cipher)
try {
    if (!key || !cipher) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!key->sec) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!pgp_key_has_encryption_info(key->sec)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    return get_alg_value(rnp::registry::AlgType::SymmetricCipher,
                         key->sec->pkt().sec_protection.symm_alg,
                         cipher);
}
FFI_GUARD

rnp_result_t
rnp_key_get_protection_hash(rnp_key_handle_t key, char **hash)
try {
    if (!key || !hash) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!key->sec) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!pgp_key_has_encryption_info(key->sec)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    return get_alg_value(
      rnp::registry::AlgType::Hash, key->sec->pkt().sec_protection.s2k.hash_alg, hash);
}
FFI_GUARD

rnp_result_t
rnp_key_get_protection_iterations(rnp_key_handle_t key, size_t *iterations)
try {
    if (!key || !iterations) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!key->sec) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!pgp_key_has_encryption_info(key->sec)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    if (key->sec->pkt().sec_protection.s2k.specifier == PGP_S2KS_ITERATED_AND_SALTED) {
        *iterations = pgp_s2k_decode_iterations(key->sec->pkt().sec_protection.s2k.iterations);
    } else {
        *iterations = 1;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_is_locked(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL)
        return RNP_ERROR_NULL_POINTER;

    auto *key = get_key_require_secret(handle);
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    *result = key->is_locked();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_lock(rnp_key_handle_t handle)
try {
    if (handle == NULL)
        return RNP_ERROR_NULL_POINTER;

    auto *key = get_key_require_secret(handle);
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    if (!key->lock()) {
        return RNP_ERROR_GENERIC;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_unlock(rnp_key_handle_t handle, const char *password)
try {
    if (!handle) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_require_secret(handle);
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    if (key->is_on_token() || key->has_tpm()) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    if (key->is_locked()) {
        if (rnp_result_t policy = key->check_protection_policy(handle->ffi->context,
                                                               rnp::SecurityAction::Decrypt)) {
            FFI_LOG(handle->ffi,
                    "Key protection parameters are disallowed by the security "
                    "profile");
            return policy;
        }
    }
    bool ok = false;
    if (password) {
        pgp_password_provider_t prov(rnp_password_provider_string,
                                     reinterpret_cast<void *>(const_cast<char *>(password)));
        ok = key->unlock(prov, PGP_OP_UNLOCK, &handle->ffi->context);
    } else {
        ok = key->unlock(handle->ffi->pass_provider, PGP_OP_UNLOCK, &handle->ffi->context);
    }
    if (!ok) {
        // likely a bad password
        return RNP_ERROR_BAD_PASSWORD;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_is_protected(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL)
        return RNP_ERROR_NULL_POINTER;

    auto *key = get_key_require_secret(handle);
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    *result = key->is_protected();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_validate_material(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL)
        return RNP_ERROR_NULL_POINTER;
    auto *key = handle->sec ? handle->sec : handle->pub;
    if (!key || !key->material()) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    key->material()->validate(handle->ffi->context, true);
    *result = key->material()->valid();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_protect(rnp_key_handle_t handle,
                const char *     password,
                const char *     cipher,
                const char *     cipher_mode,
                const char *     hash,
                size_t           iterations)
try {
    rnp_key_protection_params_t protection = {};

    // checks
    if (!handle || !password) {
        return RNP_ERROR_NULL_POINTER;
    }

    if (cipher && !str_to_cipher(cipher, &protection.symm_alg)) {
        FFI_LOG(handle->ffi, "Invalid cipher: %s", cipher);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (cipher_mode && !str_to_cipher_mode(cipher_mode, &protection.cipher_mode)) {
        FFI_LOG(handle->ffi, "Invalid cipher mode: %s", cipher_mode);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (hash && !str_to_hash_alg(hash, &protection.hash_alg)) {
        FFI_LOG(handle->ffi, "Invalid hash: %s", hash);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    protection.iterations = iterations;

    // get the key
    auto *key = get_key_require_secret(handle);
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    if (key->is_on_token() || key->has_tpm()) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    pgp_key_pkt_t *   decrypted_key = NULL;
    const std::string pass = password;
    if (key->encrypted()) {
        if (rnp_result_t policy = key->check_protection_policy(handle->ffi->context,
                                                               rnp::SecurityAction::Decrypt)) {
            FFI_LOG(handle->ffi,
                    "Key protection parameters are disallowed by the security "
                    "profile");
            return policy;
        }
        /* The existing password is required to decrypt the key before re-protecting it;
         * this is an existing credential, so it comes from the password provider. */
        pgp_password_ctx_t ctx(PGP_OP_UNLOCK, key);
        decrypted_key =
          pgp_decrypt_seckey(*key, handle->ffi->pass_provider, ctx, &handle->ffi->context);
        if (!decrypted_key) {
            return RNP_ERROR_GENERIC;
        }
    }
    rnp_result_t policy_error = RNP_SUCCESS;
    bool         res =
      decrypted_key ?
                key->protect(*decrypted_key, protection, pass, handle->ffi->context, &policy_error) :
                key->protect(protection, pass, handle->ffi->context, &policy_error);
    delete decrypted_key;
    if (!res) {
        return policy_error ? policy_error : RNP_ERROR_GENERIC;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_protect_ex(rnp_key_handle_t               handle,
                   const char *                   password,
                   const rnp_protection_params_t *params)
try {
    if (!handle || !password) {
        return RNP_ERROR_NULL_POINTER;
    }
    /* Resolve FFI strings into enums. Defaults mirror rnp_key_protect. */
    pgp_symm_alg_t      symm_alg = DEFAULT_PGP_SYMM_ALG;
    pgp_cipher_mode_t   cipher_mode = DEFAULT_PGP_CIPHER_MODE;
    pgp_hash_alg_t      hash_alg = DEFAULT_PGP_HASH_ALG;
    unsigned            iterations = 0;
    pgp_s2k_specifier_t s2k_specifier = PGP_S2KS_ITERATED_AND_SALTED;
    pgp_s2k_usage_t     s2k_usage = PGP_S2KU_ENCRYPTED_AND_HASHED;
#if defined(ENABLE_CRYPTO_REFRESH)
    /* only read on AEAD/Argon2 paths, all of which require the
     * crypto-refresh build */
    pgp_aead_alg_t aead_alg = PGP_AEAD_NONE;
    uint8_t        argon2_t = 0;
    uint8_t        argon2_p = 0;
    uint8_t        argon2_m = 0;
#endif
    bool want_argon2 = false;

    if (params) {
        if (params->cipher && !str_to_cipher(params->cipher, &symm_alg)) {
            FFI_LOG(handle->ffi, "Invalid cipher: %s", params->cipher);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (params->cipher_mode && !str_to_cipher_mode(params->cipher_mode, &cipher_mode)) {
            FFI_LOG(handle->ffi, "Invalid cipher mode: %s", params->cipher_mode);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (params->hash && !str_to_hash_alg(params->hash, &hash_alg)) {
            FFI_LOG(handle->ffi, "Invalid hash: %s", params->hash);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        iterations = params->iterations;

        const char *stype = params->s2k_type ? params->s2k_type : "Iterated and salted";
        if (rnp::str_case_eq(stype, "Simple")) {
            s2k_specifier = PGP_S2KS_SIMPLE;
        } else if (rnp::str_case_eq(stype, "Salted")) {
            s2k_specifier = PGP_S2KS_SALTED;
        } else if (rnp::str_case_eq(stype, "Iterated and salted")) {
            s2k_specifier = PGP_S2KS_ITERATED_AND_SALTED;
        } else if (rnp::str_case_eq(stype, "Argon2")) {
#if !defined(ENABLE_CRYPTO_REFRESH)
            FFI_LOG(handle->ffi, "Argon2 S2K requires a build with ENABLE_CRYPTO_REFRESH");
            return RNP_ERROR_NOT_SUPPORTED;
#else
            want_argon2 = true;
            s2k_specifier = PGP_S2KS_ARGON2;
            s2k_usage = PGP_S2KU_AEAD;
            aead_alg =
              params->aead_alg ? PGP_AEAD_NONE /* set below */ : pgp_cipher_aead_default();
            if (params->aead_alg) {
                if (!str_to_aead_alg(params->aead_alg, &aead_alg) ||
                    aead_alg == PGP_AEAD_NONE) {
                    FFI_LOG(handle->ffi, "Invalid AEAD algorithm: %s", params->aead_alg);
                    return RNP_ERROR_BAD_PARAMETERS;
                }
            }
            /* Default Argon2 params follow the second recommended Argon2id
             * parameter set (RFC 9106 §4): t=3, p=4, m=2^16 (64 MiB), which
             * is fast to run and does not require large amounts of memory. */
            argon2_t = params->argon2_t ? (uint8_t) params->argon2_t :
                                                (uint8_t) PGP_S2K_ARGON2_DEFAULT_T;
            argon2_p = params->argon2_p ? (uint8_t) params->argon2_p :
                                                (uint8_t) PGP_S2K_ARGON2_DEFAULT_P;
            if (params->argon2_m_kib) {
                /* On-wire field is log2 of the memory in KiB (RFC 9580),
                 * matching Botan::Argon2 from_params(). */
                argon2_m = pgp_s2k_argon2_encode_m(params->argon2_m_kib);
            } else {
                argon2_m = PGP_S2K_ARGON2_DEFAULT_M;
            }
            /* reject parameters which would silently truncate or produce a key
             * which cannot be unlocked later */
            if (!pgp_s2k_argon2_params_valid(argon2_t, argon2_p, argon2_m)) {
                FFI_LOG(handle->ffi,
                        "Invalid Argon2 parameters: t = %d, p = %d, m = 2^%d KiB",
                        (int) argon2_t,
                        (int) argon2_p,
                        (int) argon2_m);
                return RNP_ERROR_BAD_PARAMETERS;
            }
#endif
        } else {
            FFI_LOG(handle->ffi, "Unknown S2K type: %s", stype);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        /* Non-Argon2 AEAD: caller may request AEAD explicitly */
        if (!want_argon2 && params->aead_alg) {
#if !defined(ENABLE_CRYPTO_REFRESH)
            FFI_LOG(handle->ffi, "AEAD secret-key protection requires ENABLE_CRYPTO_REFRESH");
            return RNP_ERROR_NOT_SUPPORTED;
#else
            if (!str_to_aead_alg(params->aead_alg, &aead_alg) || aead_alg == PGP_AEAD_NONE) {
                FFI_LOG(handle->ffi, "Invalid AEAD algorithm: %s", params->aead_alg);
                return RNP_ERROR_BAD_PARAMETERS;
            }
            s2k_usage = PGP_S2KU_AEAD;
#endif
        }
    }

    /* Get the key; decrypt if currently encrypted (same as rnp_key_protect) */
    auto *key = get_key_require_secret(handle);
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    if (key->is_on_token() || key->has_tpm()) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    pgp_key_pkt_t *   decrypted_key = NULL;
    const std::string pass = password;
    if (key->encrypted()) {
        if (rnp_result_t policy = key->check_protection_policy(handle->ffi->context,
                                                               rnp::SecurityAction::Decrypt)) {
            FFI_LOG(handle->ffi,
                    "Key protection parameters are disallowed by the security "
                    "profile");
            return policy;
        }
        /* The existing password is required to decrypt the key before re-protecting it;
         * this is an existing credential, so it comes from the password provider. */
        pgp_password_ctx_t ctx(PGP_OP_UNLOCK, key);
        decrypted_key =
          pgp_decrypt_seckey(*key, handle->ffi->pass_provider, ctx, &handle->ffi->context);
        if (!decrypted_key) {
            return RNP_ERROR_GENERIC;
        }
    }
    pgp_key_pkt_t target;
    if (decrypted_key) {
        target = std::move(*decrypted_key);
    } else {
        target = key->pkt();
    }
    if (!target.material || !target.material->secret()) {
        delete decrypted_key;
        return RNP_ERROR_BAD_PARAMETERS;
    }

    /* Populate sec_protection directly so we have full control over the
     * Argon2 / AEAD fields that Key::protect() does not expose. */
    auto &sp = target.sec_protection;
    sp = {};
    sp.s2k.usage = s2k_usage;
    sp.s2k.specifier = s2k_specifier;
    sp.symm_alg = symm_alg;
#if defined(ENABLE_CRYPTO_REFRESH)
    sp.cipher_mode = (s2k_usage == PGP_S2KU_AEAD) ? PGP_CIPHER_MODE_NONE : cipher_mode;
#else
    sp.cipher_mode = cipher_mode;
#endif
    sp.s2k.hash_alg = hash_alg;
#if defined(ENABLE_CRYPTO_REFRESH)
    sp.aead_alg = aead_alg;
    if (want_argon2) {
        sp.s2k.argon2_t = argon2_t;
        sp.s2k.argon2_p = argon2_p;
        sp.s2k.argon2_encoded_m = argon2_m;
    }
#endif
    /* Iteration count: for iterated-and-salted, derive a sane default if 0 */
    if (s2k_specifier == PGP_S2KS_ITERATED_AND_SALTED) {
        unsigned iter = iterations;
        if (!iter) {
            iter = handle->ffi->context.s2k_iterations(hash_alg);
        }
        sp.s2k.iterations = pgp_s2k_round_iterations(iter);
    } else {
        sp.s2k.iterations = 0;
    }
    if (rnp_result_t policy = rnp::check_key_protection_policy(handle->ffi->context.profile,
                                                               target.sec_protection,
                                                               rnp::SecurityAction::Encrypt,
                                                               handle->ffi->context.time())) {
        FFI_LOG(handle->ffi,
                "Refusing to protect key: S2K parameters are disallowed by the "
                "security profile");
        delete decrypted_key;
        return policy;
    }

    /* write_sec_rawpkt encrypts the secret material (in place for an
     * unprotected key) and refreshes the Key's raw packet, which unlock,
     * export and key-store writes all read. Calling encrypt_secret_key alone
     * would leave the stale raw packet in place, so unlocking would decrypt
     * the old, possibly unprotected data and succeed with any password. */
    rnp_result_t ret = key->write_sec_rawpkt(target, pass, handle->ffi->context) ?
                         RNP_SUCCESS :
                         RNP_ERROR_GENERIC;
    if (ret == RNP_SUCCESS) {
        key->set_pkt(std::move(target));
    }
    delete decrypted_key;
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_key_unprotect(rnp_key_handle_t handle, const char *password)
try {
    if (!handle) {
        return RNP_ERROR_NULL_POINTER;
    }

    // get the key
    auto *key = get_key_require_secret(handle);
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    if (key->is_on_token() || key->has_tpm()) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    if (key->is_locked()) {
        if (rnp_result_t policy = key->check_protection_policy(handle->ffi->context,
                                                               rnp::SecurityAction::Decrypt)) {
            FFI_LOG(handle->ffi,
                    "Key protection parameters are disallowed by the security "
                    "profile");
            return policy;
        }
    }
    bool ok = false;
    if (password) {
        pgp_password_provider_t prov(rnp_password_provider_string,
                                     reinterpret_cast<void *>(const_cast<char *>(password)));
        ok = key->unprotect(prov, handle->ffi->context);
    } else {
        ok = key->unprotect(handle->ffi->pass_provider, handle->ffi->context);
    }
    if (!ok) {
        // likely a bad password
        return RNP_ERROR_BAD_PASSWORD;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_passphrase_split(const char *       passphrase,
                     size_t             shares,
                     size_t             threshold,
                     const char *const *share_passphrases,
                     char ***           out_shares,
                     size_t *           out_count)
try {
    if (!passphrase || !out_shares || !out_count) {
        return RNP_ERROR_NULL_POINTER;
    }
    *out_shares = NULL;
    *out_count = 0;
    if ((shares < rnp::passphrase_split::MIN_SHARES) ||
        (shares > rnp::passphrase_split::MAX_SHARES) ||
        (threshold < rnp::passphrase_split::MIN_THRESHOLD) || (threshold > shares)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!*passphrase) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    std::vector<std::string> share_pw;
    if (share_passphrases) {
        share_pw.reserve(shares);
        for (size_t i = 0; i < shares; i++) {
            share_pw.emplace_back(share_passphrases[i] ? share_passphrases[i] : "");
        }
    }

    std::vector<std::string> docs;
    std::string              secret(passphrase);
    rnp_result_t ret = rnp::passphrase_split::split(secret, shares, threshold, share_pw, docs);
    rnp_buffer_clear(&secret[0], secret.size());
    for (auto &pw : share_pw) {
        if (!pw.empty()) {
            rnp_buffer_clear(&pw[0], pw.size());
        }
    }
    if (ret != RNP_SUCCESS) {
        return ret;
    }
    if (docs.size() != shares) {
        return RNP_ERROR_GENERIC;
    }

    char **list = (char **) calloc(shares, sizeof(char *));
    if (!list) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    for (size_t i = 0; i < docs.size(); i++) {
        list[i] = strdup(docs[i].c_str());
        if (!list[i]) {
            rnp_passphrase_shares_destroy(list, shares); // LCOV_EXCL_LINE
            return RNP_ERROR_OUT_OF_MEMORY;              // LCOV_EXCL_LINE
        }
    }
    *out_shares = list;
    *out_count = docs.size();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_passphrase_reconstruct(const char *const *shares,
                           const char *const *share_passphrases,
                           size_t             count,
                           char **            passphrase)
try {
    if (!shares || !passphrase) {
        return RNP_ERROR_NULL_POINTER;
    }
    *passphrase = NULL;
    if (!count) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    std::vector<std::string> docs;
    docs.reserve(count);
    for (size_t i = 0; i < count; i++) {
        if (!shares[i]) {
            return RNP_ERROR_NULL_POINTER;
        }
        docs.emplace_back(shares[i]);
    }

    std::vector<std::string> share_pw;
    if (share_passphrases) {
        share_pw.reserve(count);
        for (size_t i = 0; i < count; i++) {
            share_pw.emplace_back(share_passphrases[i] ? share_passphrases[i] : "");
        }
    }

    rnp::SecureBytes secret;
    rnp_result_t     ret = rnp::passphrase_split::reconstruct(docs, share_pw, secret);
    for (auto &pw : share_pw) {
        if (!pw.empty()) {
            rnp_buffer_clear(&pw[0], pw.size());
        }
    }
    if (ret != RNP_SUCCESS) {
        return ret;
    }

    char *out = (char *) malloc(secret.size() + 1);
    if (!out) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    memcpy(out, secret.data(), secret.size());
    out[secret.size()] = '\0';
    *passphrase = out;
    return RNP_SUCCESS;
}
FFI_GUARD

void
rnp_passphrase_shares_destroy(char **shares, size_t count)
{
    if (!shares) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        if (shares[i]) {
            rnp_buffer_clear(shares[i], strlen(shares[i]) + 1);
            free(shares[i]);
        }
    }
    free(shares);
}

rnp_result_t
rnp_key_is_primary(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL)
        return RNP_ERROR_NULL_POINTER;

    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (key->format == rnp::KeyFormat::G10) {
        // we can't currently determine this for a G10 secret key
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    *result = key->is_primary();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_is_sub(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL)
        return RNP_ERROR_NULL_POINTER;

    auto *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (key->format == rnp::KeyFormat::G10) {
        // we can't currently determine this for a G10 secret key
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    *result = key->is_subkey();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_have_secret(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL)
        return RNP_ERROR_NULL_POINTER;

    *result = handle->sec != NULL;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_have_public(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL)
        return RNP_ERROR_NULL_POINTER;
    *result = handle->pub != NULL;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_set_external(rnp_key_handle_t handle, bool external)
try {
    if (handle == NULL) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::Key *key = handle->pub ? handle->pub : handle->sec;
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    pgp::Fingerprint fp = key->fp();
    if (handle->pub) {
        handle->pub->set_external(external);
    }
    if (handle->sec) {
        handle->sec->set_external(external);
    }
    if (auto *k = handle->ffi->pubring->get_key(fp)) {
        k->set_external(external);
    }
    if (auto *k = handle->ffi->secring->get_key(fp)) {
        k->set_external(external);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_is_external(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->pub && !handle->sec) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    *result =
      (handle->pub && handle->pub->external()) || (handle->sec && handle->sec->external());
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_pkcs11_module(rnp_ffi_t ffi, const char *module_path)
try {
    if (ffi == NULL) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!rnp::pkcs11::set_module(module_path)) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_set_pkcs11(rnp_key_handle_t handle, const char *pkcs11_uri)
try {
    if (handle == NULL) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::Key *key = handle->pub ? handle->pub : handle->sec;
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    std::string uri;
    if (pkcs11_uri && *pkcs11_uri) {
        rnp::pkcs11::Binding binding;
        if (!rnp::pkcs11::parse_binding(pkcs11_uri, key->alg(), binding)) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        uri = pkcs11_uri;
    }
    pgp::Fingerprint fp = key->fp();
    if (handle->pub) {
        handle->pub->set_pkcs11_uri(uri);
    }
    if (handle->sec) {
        handle->sec->set_pkcs11_uri(uri);
    }
    if (auto *k = handle->ffi->pubring->get_key(fp)) {
        k->set_pkcs11_uri(uri);
    }
    if (auto *k = handle->ffi->secring->get_key(fp)) {
        k->set_pkcs11_uri(uri);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_is_on_pkcs11(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->pub && !handle->sec) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    *result =
      (handle->pub && handle->pub->has_pkcs11()) || (handle->sec && handle->sec->has_pkcs11());
    return RNP_SUCCESS;
}
FFI_GUARD

static bool
add_pkcs11_component_json(nlohmann::ordered_json &jso,
                          const char *            name,
                          bool                    software,
                          const rnp::pkcs11::Uri &uri,
                          const std::string &     raw_uri)
{
    nlohmann::ordered_json comp = nlohmann::ordered_json::object();
    if (!rnp::json::add(comp, "software", software) || !rnp::json::add(comp, "uri", raw_uri) ||
        !rnp::json::add(comp, "token", uri.token) ||
        !rnp::json::add(comp, "object", uri.object) ||
        !rnp::json::add_hex(comp, "id", uri.id)) {
        return false;
    }
    jso[name] = std::move(comp);
    return true;
}

rnp_result_t
rnp_key_get_pkcs11_info(rnp_key_handle_t handle, char **result)
try {
    if (handle == NULL || result == NULL) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::Key *key = handle->sec ? handle->sec : handle->pub;
    if (!key || !key->has_pkcs11()) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    rnp::pkcs11::Binding binding;
    if (!rnp::pkcs11::parse_binding(key->pkcs11_uri(), key->alg(), binding)) {
        return RNP_ERROR_GENERIC; // LCOV_EXCL_LINE
    }
    nlohmann::ordered_json jso = nlohmann::ordered_json::object();
    if (binding.composite) {
        if (!rnp::json::add(jso, "protection", "PKCS#11") ||
            !rnp::json::add(jso, "uri", key->pkcs11_uri()) ||
            !rnp::json::add(jso, "composite", true) ||
            !add_pkcs11_component_json(jso,
                                       "classical",
                                       binding.classical_software,
                                       binding.classical,
                                       binding.classical_uri) ||
            !add_pkcs11_component_json(
              jso, "post-quantum", binding.pq_software, binding.pq, binding.pq_uri)) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    } else if (!rnp::json::add(jso, "protection", "PKCS#11") ||
               !rnp::json::add(jso, "uri", key->pkcs11_uri()) ||
               !rnp::json::add(jso, "token", binding.classical.token) ||
               !rnp::json::add(jso, "object", binding.classical.object) ||
               !rnp::json::add_hex(jso, "id", binding.classical.id)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    return ret_str_value(rnp::json::dump_pretty(jso).c_str(), result);
}
FFI_GUARD

rnp_result_t
rnp_ffi_set_tpm_tcti(rnp_ffi_t ffi, const char *tcti)
try {
    if (ffi == NULL) {
        return RNP_ERROR_NULL_POINTER;
    }
#if !defined(ENABLE_TPM)
    (void) tcti;
    return RNP_ERROR_NOT_SUPPORTED;
#else
    if (!rnp::tpm::set_tcti(tcti)) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    return RNP_SUCCESS;
#endif
}
FFI_GUARD

#if defined(ENABLE_TPM)
/* Release TPM key objects created for an OpenPGP key that could not be
 * completed (for example a policy that denies the self-certification or a key
 * storage failure), so failed attempts do not consume persistent TPM slots. */
struct TpmKeyGuard {
    std::vector<rnp::tpm::KeyInfo> keys;
    bool                           keep{false};

    ~TpmKeyGuard()
    {
        if (keep) {
            return;
        }
        for (auto it = keys.rbegin(); it != keys.rend(); ++it) {
            rnp::tpm::destroy_key(*it);
        }
    }
};

static rnp_result_t
tpm_generate_key_rsa(rnp_ffi_t         ffi,
                     const char *      userid,
                     uint32_t          bits,
                     const char *      curve,
                     const char *      auth,
                     const char *      policy,
                     rnp_key_handle_t *handle)
{
    if (curve && *curve) {
        FFI_LOG(ffi, "The curve is not applicable to a TPM-backed RSA key");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!bits) {
        bits = 2048;
    }
    if ((bits != 2048) && (bits != 3072) && (bits != 4096)) {
        FFI_LOG(ffi, "Unsupported RSA key size for a TPM-backed key: %u", bits);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    std::string            auth_str = auth ? auth : "";
    std::string            policy_str = policy ? policy : "";
    rnp::tpm::KeyInfo      info;
    rnp::tpm::RsaPublicKey rsapub;
    rnp_result_t ret = rnp::tpm::create_rsa_key(bits, auth_str, policy_str, info, rsapub);
    if (ret) {
        return ret;
    }
    TpmKeyGuard guard;
    guard.keys.push_back(info);
    if (rsapub.n.empty()) {
        return RNP_ERROR_KEY_GENERATION; // LCOV_EXCL_LINE
    }
    pgp_key_pkt_t secpkt;
    secpkt.tag = PGP_PKT_SECRET_KEY;
    secpkt.version = PGP_V4;
    secpkt.creation_time = ffi->context.time();
    secpkt.alg = PGP_PKA_RSA;
    pgp::rsa::Key rsakey;
    rsakey.n.assign(rsapub.n.data(), rsapub.n.size());
    std::vector<uint8_t> ebytes;
    for (int shift = 24; shift >= 0; shift -= 8) {
        uint8_t b = static_cast<uint8_t>((rsapub.e >> shift) & 0xff);
        if (!ebytes.empty() || b) {
            ebytes.push_back(b);
        }
    }
    if (ebytes.empty()) {
        ebytes.push_back(0);
    }
    rsakey.e.assign(ebytes.data(), ebytes.size());
    secpkt.material = pgp::KeyMaterial::create(PGP_PKA_RSA, rsakey);
    if (!secpkt.material) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    rnp::tpm::encode_stub(secpkt, info);
    secpkt.fill_hashed_data();

    rnp::KeygenParams keygen(PGP_PKA_RSA, ffi->context);
    keygen.set_version(PGP_V4);
    keygen.set_hash(PGP_HASH_SHA256);
    keygen.check_defaults();
    rnp::CertParams cert;
    cert.userid = userid;
    cert.flags = PGP_KF_CERTIFY | PGP_KF_SIGN | PGP_KF_ENCRYPT;
    cert.check_defaults(keygen);
    if (!keygen.validate(cert)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::Key                sec(secpkt);
    rnp::Key                pub(sec, true);
    pgp_password_provider_t prov(rnp_password_provider_string,
                                 reinterpret_cast<void *>(&auth_str[0]));
    sec.add_uid_cert(cert, keygen.hash(), ffi->context, &pub, &prov);
    sec.mark_valid();
    pub.mark_valid();
    if (!pub.refresh_data(ffi->context) || !sec.refresh_data(ffi->context)) {
        return RNP_ERROR_KEY_GENERATION;
    }
    rnp::Key *pub_added = ffi->pubring->add_key(pub);
    if (!pub_added) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    rnp::Key *sec_added = ffi->secring->add_key(sec);
    if (!sec_added) {
        ffi->pubring->remove_key(*pub_added);
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    *handle = new rnp_key_handle_st(ffi, pub_added, sec_added);
    guard.keep = true;
    return RNP_SUCCESS;
}

static rnp_result_t
tpm_generate_key_ec(rnp_ffi_t         ffi,
                    const char *      userid,
                    uint32_t          bits,
                    const char *      curve,
                    const char *      auth,
                    const char *      policy,
                    rnp_key_handle_t *handle)
{
    if (bits) {
        FFI_LOG(ffi, "RSA key size is not applicable to a TPM-backed ECDSA key");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    const char *curve_name = (curve && *curve) ? curve : DEFAULT_CURVE;
    pgp_curve_t curve_id = pgp::ec::Curve::by_name(curve_name);
    if ((curve_id == PGP_CURVE_UNKNOWN) || (curve_id == PGP_CURVE_MAX)) {
        FFI_LOG(ffi, "Unsupported curve for a TPM-backed key: %s", curve_name);
        return RNP_ERROR_BAD_PARAMETERS;
    }
    std::string           auth_str = auth ? auth : "";
    std::string           policy_str = policy ? policy : "";
    rnp::tpm::KeyInfo     prim_info;
    rnp::tpm::EcPublicKey prim_pub;
    rnp::tpm::KeyInfo     sub_info;
    rnp::tpm::EcPublicKey sub_pub;
    rnp_result_t          ret = rnp::tpm::create_ec_key_pair(
      curve_id, auth_str, policy_str, prim_info, prim_pub, sub_info, sub_pub);
    if (ret) {
        return ret;
    }
    TpmKeyGuard guard;
    guard.keys.push_back(prim_info);
    guard.keys.push_back(sub_info);
    /* primary ECDSA key */
    pgp_key_pkt_t secpkt;
    secpkt.tag = PGP_PKT_SECRET_KEY;
    secpkt.version = PGP_V4;
    secpkt.creation_time = ffi->context.time();
    secpkt.alg = PGP_PKA_ECDSA;
    {
        pgp::ec::Key eckey;
        eckey.curve = curve_id;
        eckey.p.assign(prim_pub.point.data(), prim_pub.point.size());
        secpkt.material = pgp::KeyMaterial::create(PGP_PKA_ECDSA, eckey);
        if (!secpkt.material) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    }
    rnp::tpm::encode_stub(secpkt, prim_info);
    secpkt.fill_hashed_data();

    rnp::KeygenParams keygen(PGP_PKA_ECDSA, ffi->context);
    keygen.set_version(PGP_V4);
    keygen.set_hash(PGP_HASH_SHA256);
    dynamic_cast<pgp::ECCKeyParams &>(keygen.key_params()).set_curve(curve_id);
    keygen.check_defaults();
    rnp::CertParams cert;
    cert.userid = userid;
    cert.flags = PGP_KF_CERTIFY | PGP_KF_SIGN;
    cert.check_defaults(keygen);
    if (!keygen.validate(cert)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::Key                sec(secpkt);
    rnp::Key                pub(sec, true);
    pgp_password_provider_t prov(rnp_password_provider_string,
                                 reinterpret_cast<void *>(&auth_str[0]));
    sec.add_uid_cert(cert, keygen.hash(), ffi->context, &pub, &prov);
    sec.mark_valid();
    pub.mark_valid();
    if (!pub.refresh_data(ffi->context) || !sec.refresh_data(ffi->context)) {
        return RNP_ERROR_KEY_GENERATION;
    }

    /* ECDH encryption subkey */
    pgp_key_pkt_t subsecpkt;
    subsecpkt.tag = PGP_PKT_SECRET_SUBKEY;
    subsecpkt.version = PGP_V4;
    subsecpkt.creation_time = secpkt.creation_time;
    subsecpkt.alg = PGP_PKA_ECDH;
    {
        pgp::ec::Key subeckey;
        subeckey.curve = curve_id;
        subeckey.p.assign(sub_pub.point.data(), sub_pub.point.size());
        if (!pgp::ecdh::set_params(subeckey, curve_id)) {
            FFI_LOG(ffi, "Unsupported ECDH curve for a TPM-backed key: %s", curve_name);
            return RNP_ERROR_NOT_SUPPORTED;
        }
        subsecpkt.material = pgp::KeyMaterial::create(PGP_PKA_ECDH, subeckey);
        if (!subsecpkt.material) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    }
    rnp::tpm::encode_stub(subsecpkt, sub_info);
    subsecpkt.fill_hashed_data();
    rnp::KeygenParams subkeygen(PGP_PKA_ECDH, ffi->context);
    subkeygen.set_version(PGP_V4);
    subkeygen.check_defaults();
    rnp::BindingParams binding;
    binding.key_expiration = DEFAULT_KEY_EXPIRATION;
    binding.flags = PGP_KF_ENCRYPT;
    binding.check_defaults(subkeygen);
    if (!subkeygen.validate(binding)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::Key      subsec(subsecpkt, sec);
    pgp_key_pkt_t subpubpkt(subsecpkt, true);
    rnp::Key      subpub(subpubpkt, pub);
    sec.add_sub_binding(subsec, subpub, binding, keygen.hash(), ffi->context, &prov);
    subsec.mark_valid();
    subpub.mark_valid();
    if (!subpub.refresh_data(&pub, ffi->context) || !subsec.refresh_data(&sec, ffi->context)) {
        return RNP_ERROR_KEY_GENERATION;
    }
    rnp::Key *pub_added = ffi->pubring->add_key(pub);
    if (!pub_added) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    rnp::Key *sec_added = ffi->secring->add_key(sec);
    if (!sec_added) {
        ffi->pubring->remove_key(*pub_added);
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    rnp::Key *subpub_added = ffi->pubring->add_key(subpub);
    if (!subpub_added) {
        ffi->secring->remove_key(*sec_added);
        ffi->pubring->remove_key(*pub_added);
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    rnp::Key *subsec_added = ffi->secring->add_key(subsec);
    if (!subsec_added) {
        ffi->pubring->remove_key(*subpub_added);
        ffi->secring->remove_key(*sec_added);
        ffi->pubring->remove_key(*pub_added);
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    *handle = new rnp_key_handle_st(ffi, pub_added, sec_added);
    guard.keep = true;
    return RNP_SUCCESS;
}
#endif

rnp_result_t
rnp_generate_key_tpm(
  rnp_ffi_t ffi, const char *userid, uint32_t bits, const char *auth, rnp_key_handle_t *handle)
try {
    return rnp_generate_key_tpm_ex(
      ffi, userid, RNP_ALGNAME_RSA, bits, NULL, auth, NULL, handle);
}
FFI_GUARD

rnp_result_t
rnp_generate_key_tpm_ex(rnp_ffi_t         ffi,
                        const char *      userid,
                        const char *      alg,
                        uint32_t          bits,
                        const char *      curve,
                        const char *      auth,
                        const char *      policy,
                        rnp_key_handle_t *handle)
try {
    if ((ffi == NULL) || (userid == NULL) || (handle == NULL)) {
        return RNP_ERROR_NULL_POINTER;
    }
    *handle = NULL;
#if !defined(ENABLE_TPM)
    (void) alg;
    (void) bits;
    (void) curve;
    (void) auth;
    (void) policy;
    return RNP_ERROR_NOT_SUPPORTED;
#else
    if (!*userid || (strlen(userid) > MAX_ID_LENGTH)) {
        FFI_LOG(ffi, "Invalid userid for a TPM-backed key");
        return RNP_ERROR_BAD_PARAMETERS;
    }
    pgp_pubkey_alg_t key_alg = PGP_PKA_RSA;
    if (alg && *alg) {
        int alg_id = pk_alg_id_by_name(alg);
        if (alg_id < 0) {
            FFI_LOG(ffi, "Unknown TPM key algorithm: %s", alg);
            return RNP_ERROR_BAD_PARAMETERS;
        }
        key_alg = static_cast<pgp_pubkey_alg_t>(alg_id);
    }
    switch (key_alg) {
    case PGP_PKA_RSA:
        return tpm_generate_key_rsa(ffi, userid, bits, curve, auth, policy, handle);
    case PGP_PKA_ECDSA:
        return tpm_generate_key_ec(ffi, userid, bits, curve, auth, policy, handle);
    default:
        FFI_LOG(ffi, "TPM-backed keys do not support algorithm %s", alg ? alg : "");
        return RNP_ERROR_NOT_SUPPORTED;
    }
#endif
}
FFI_GUARD

rnp_result_t
rnp_key_is_tpm(rnp_key_handle_t handle, bool *result)
try {
    if ((handle == NULL) || (result == NULL)) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->pub && !handle->sec) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    auto *sec = get_key_require_secret(handle);
    *result = sec && sec->has_tpm();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_tpm_info(rnp_key_handle_t handle, char **result)
try {
    if ((handle == NULL) || (result == NULL)) {
        return RNP_ERROR_NULL_POINTER;
    }
#if !defined(ENABLE_TPM)
    return RNP_ERROR_NO_SUITABLE_KEY;
#else
    auto *key = get_key_require_secret(handle);
    if (!key || !key->has_tpm()) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    rnp::tpm::KeyInfo info;
    if (!rnp::tpm::parse_stub(key->pkt(), info)) {
        return RNP_ERROR_GENERIC; // LCOV_EXCL_LINE
    }
    char handle_str[16];
    char parent_str[16];
    snprintf(handle_str, sizeof(handle_str), "%08x", info.handle);
    snprintf(parent_str, sizeof(parent_str), "%08x", info.parent);
    nlohmann::ordered_json jso = nlohmann::ordered_json::object();
    if (!rnp::json::add(jso, "protection", "TPM") ||
        !rnp::json::add(jso, "handle", handle_str) ||
        !rnp::json::add(jso, "parent", parent_str) ||
        !rnp::json::add(jso, "authorization", info.policy.empty() ? "user" : "policy")) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    if (!info.policy.empty()) {
        try {
            jso["policy"] = nlohmann::ordered_json::parse(info.policy);
        } catch (const std::exception &) {
            return RNP_ERROR_GENERIC;
        }
    }
    return ret_str_value(rnp::json::dump_pretty(jso).c_str(), result);
#endif
}
FFI_GUARD

rnp_result_t
rnp_key_is_on_token(rnp_key_handle_t handle, bool *result)
try {
    if (handle == NULL || result == NULL) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!handle->pub && !handle->sec) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    auto *sec = get_key_require_secret(handle);
    *result = sec && sec->is_on_token();
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_key_get_token_info(rnp_key_handle_t handle, char **result)
try {
    if (handle == NULL || result == NULL) {
        return RNP_ERROR_NULL_POINTER;
    }
    auto *key = get_key_require_secret(handle);
    if (!key || !key->is_on_token()) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    const pgp_s2k_t &s2k = key->pkt().sec_protection.s2k;
    size_t           len = s2k.gpg_serial_len;
    if (len > sizeof(s2k.gpg_serial)) {
        len = sizeof(s2k.gpg_serial);
    }
    char serial[sizeof(s2k.gpg_serial) * 2 + 1] = {0};
    if (len && !rnp::hex_encode(s2k.gpg_serial, len, serial, sizeof(serial))) {
        return RNP_ERROR_GENERIC; // LCOV_EXCL_LINE
    }
    nlohmann::ordered_json jso = nlohmann::ordered_json::object();
    if (!rnp::json::add(jso, "protection", "GPG-Smartcard") ||
        !rnp::json::add(jso, "serial", serial) ||
        !rnp::json::add(jso, "serial length", (uint64_t) len)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    return ret_str_value(rnp::json::dump_pretty(jso).c_str(), result);
}
FFI_GUARD

rnp_result_t
rnp_token_open(rnp_ffi_t ffi, const char *serial, rnp_token_t *token)
try {
    if (!ffi || !token) {
        return RNP_ERROR_NULL_POINTER;
    }
    *token = NULL;
    std::vector<uint8_t> want;
    if (serial && *serial) {
        want = rnp::hex_to_bin(serial);
        if (want.size() != 16) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    std::vector<uint8_t> aid;
    rnp_result_t         ret = rnp::smartcard::token_find(want, aid);
    if (ret) {
        return ret;
    }
    *token = new rnp_token_st(ffi, std::move(aid));
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_token_destroy(rnp_token_t token)
try {
    delete token;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_token_get_info(rnp_token_t token, char **result)
try {
    if (!token || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::smartcard::TokenInfo info;
    rnp_result_t              ret = rnp::smartcard::token_info(token->serial, info);
    if (ret) {
        return ret;
    }
    nlohmann::ordered_json jso = nlohmann::ordered_json::object();
    jso["serial"] = rnp::bin_to_hex(info.serial);
    jso["version"] = info.version;
    nlohmann::ordered_json retries = nlohmann::ordered_json::object();
    retries["user"] = static_cast<int>(info.pins.retry_pw1);
    retries["reset"] = static_cast<int>(info.pins.retry_rc);
    retries["admin"] = static_cast<int>(info.pins.retry_pw3);
    jso["pin retries"] = retries;
    jso["pin kdf"] = info.pin_kdf;
    jso["key import"] = info.caps.key_import;
    jso["algorithm attributes changeable"] = info.caps.algo_attr_change;
    jso["lifecycle"] = info.lifecycle;
    nlohmann::ordered_json attrs = nlohmann::ordered_json::object();
    attrs["sign"] = rnp::bin_to_hex(info.attrs[0]);
    attrs["decrypt"] = rnp::bin_to_hex(info.attrs[1]);
    attrs["auth"] = rnp::bin_to_hex(info.attrs[2]);
    jso["algorithm attributes"] = attrs;
    nlohmann::ordered_json fprs = nlohmann::ordered_json::object();
    fprs["sign"] = rnp::bin_to_hex(info.fprs[0]);
    fprs["decrypt"] = rnp::bin_to_hex(info.fprs[1]);
    fprs["auth"] = rnp::bin_to_hex(info.fprs[2]);
    jso["fingerprints"] = fprs;
    return ret_str_value(rnp::json::dump_pretty(jso).c_str(), result);
}
FFI_GUARD

rnp_result_t
rnp_token_change_pin(rnp_token_t token,
                     const char *pin,
                     const char *old_pin,
                     const char *new_pin)
try {
    if (!token || !pin || !old_pin || !new_pin) {
        return RNP_ERROR_NULL_POINTER;
    }
    bool admin = false;
    if (rnp::str_case_eq(pin, "user")) {
        admin = false;
    } else if (rnp::str_case_eq(pin, "admin")) {
        admin = true;
    } else {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return rnp::smartcard::token_change_pin(token->serial, admin, old_pin, new_pin);
}
FFI_GUARD

rnp_result_t
rnp_token_reset_pin(rnp_token_t token, const char *admin_pin, const char *new_pin)
try {
    if (!token || !admin_pin || !new_pin) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp::smartcard::token_reset_pin(token->serial, admin_pin, new_pin);
}
FFI_GUARD

rnp_result_t
rnp_token_set_kdf(rnp_token_t token, const char *admin_pin, bool enable)
try {
    if (!token || !admin_pin) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp::smartcard::token_set_kdf(token->serial, admin_pin, enable);
}
FFI_GUARD

rnp_result_t
rnp_token_erase(rnp_token_t token, bool confirm)
try {
    if (!token) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (!confirm) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return rnp::smartcard::token_erase(token->serial);
}
FFI_GUARD

static bool
token_slot_from_str(const char *slot, int &out)
{
    if (rnp::str_case_eq(slot, "sign")) {
        out = 0;
        return true;
    }
    if (rnp::str_case_eq(slot, "decrypt")) {
        out = 1;
        return true;
    }
    if (rnp::str_case_eq(slot, "auth")) {
        out = 2;
        return true;
    }
    return false;
}

rnp_result_t
rnp_token_generate_key(rnp_token_t token,
                       const char *params,
                       const char *admin_pin,
                       char **     result)
try {
    if (!token || !params || !admin_pin || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    nlohmann::ordered_json jso;
    try {
        jso = nlohmann::ordered_json::parse(params);
    } catch (const nlohmann::ordered_json::parse_error &e) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!jso.is_object()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    rnp::smartcard::TokenKeyGenParams kg;
    std::string                       slot = "sign";
    if (jso.contains("slot")) {
        if (!jso["slot"].is_string()) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        slot = jso["slot"].get<std::string>();
    }
    if (!token_slot_from_str(slot.c_str(), kg.slot)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (jso.contains("algorithm")) {
        if (!jso["algorithm"].is_string()) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        const std::string alg = jso["algorithm"].get<std::string>();
        if (rnp::str_case_eq(alg.c_str(), "RSA")) {
            kg.algorithm = PGP_PKA_RSA;
            int64_t bits = 2048;
            if (jso.contains("bits")) {
                if (!jso["bits"].is_number_integer()) {
                    return RNP_ERROR_BAD_PARAMETERS;
                }
                bits = jso["bits"].get<int64_t>();
            }
            if ((bits < 1024) || (bits > 4096)) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            kg.rsa_bits = static_cast<uint16_t>(bits);
        } else {
            if (rnp::str_case_eq(alg.c_str(), "ECDSA")) {
                kg.algorithm = PGP_PKA_ECDSA;
            } else if (rnp::str_case_eq(alg.c_str(), "ECDH")) {
                kg.algorithm = PGP_PKA_ECDH;
            } else if (rnp::str_case_eq(alg.c_str(), "EdDSA")) {
                kg.algorithm = PGP_PKA_EDDSA;
            } else {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            if (!jso.contains("curve") || !jso["curve"].is_string()) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
            std::string curve = jso["curve"].get<std::string>();
            kg.curve = pgp::ec::Curve::by_name(curve.c_str());
            if (kg.curve == PGP_CURVE_MAX) {
                return RNP_ERROR_BAD_PARAMETERS;
            }
        }
    }
    std::vector<uint8_t> packet;
    std::vector<uint8_t> fp;
    rnp_result_t         ret =
      rnp::smartcard::token_generate_key(token->serial, kg, admin_pin, packet, fp);
    if (ret) {
        return ret;
    }
    nlohmann::ordered_json out = nlohmann::ordered_json::object();
    out["public key"] = rnp::bin_to_hex(packet);
    out["fingerprint"] = rnp::bin_to_hex(fp);
    return ret_str_value(rnp::json::dump_pretty(out).c_str(), result);
}
FFI_GUARD

rnp_result_t
rnp_token_import_key(rnp_token_t      token,
                     const char *     slot,
                     const char *     admin_pin,
                     rnp_key_handle_t key)
try {
    if (!token || !slot || !admin_pin || !key) {
        return RNP_ERROR_NULL_POINTER;
    }
    int islot = 0;
    if (!token_slot_from_str(slot, islot)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto *sec = get_key_require_secret(key);
    if (!sec || !sec->is_secret()) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    if (sec->is_on_token()) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }
    if (sec->is_locked()) {
        if (rnp_result_t policy = sec->check_protection_policy(token->ffi->context,
                                                               rnp::SecurityAction::Decrypt)) {
            return policy;
        }
        if (!sec->unlock(token->ffi->pass_provider, PGP_OP_UNLOCK, &token->ffi->context)) {
            return RNP_ERROR_BAD_PASSWORD;
        }
    }
    if (!sec->material() || !sec->material()->secret()) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    return rnp::smartcard::token_import_key(token->serial, islot, admin_pin, *sec);
}
FFI_GUARD

static rnp_result_t
key_to_bytes(rnp::Key *key, uint8_t **buf, size_t *buf_len)
{
    auto vec = key->write_vec();
    return ret_vec_value(vec, buf, buf_len);
}

rnp_result_t
rnp_get_public_key_data(rnp_key_handle_t handle, uint8_t **buf, size_t *buf_len)
try {
    // checks
    if (!handle || !buf || !buf_len) {
        return RNP_ERROR_NULL_POINTER;
    }

    rnp::Key *key = handle->pub;
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    return key_to_bytes(key, buf, buf_len);
}
FFI_GUARD

rnp_result_t
rnp_get_secret_key_data(rnp_key_handle_t handle, uint8_t **buf, size_t *buf_len)
try {
    // checks
    if (!handle || !buf || !buf_len) {
        return RNP_ERROR_NULL_POINTER;
    }

    rnp::Key *key = handle->sec;
    if (!key) {
        return RNP_ERROR_NO_SUITABLE_KEY;
    }
    return key_to_bytes(key, buf, buf_len);
}
FFI_GUARD

static bool
add_json_key_usage(nlohmann::ordered_json &jso, uint32_t key_flags)
{
    nlohmann::ordered_json jsoarr = nlohmann::ordered_json::array();
    for (size_t i = 0; i < ARRAY_SIZE(key_usage_map); i++) {
        if ((key_usage_map[i].id & key_flags) &&
            !rnp::json::array_add(jsoarr, key_usage_map[i].str)) {
            return false;
        }
    }
    if (!jsoarr.empty()) {
        jso["usage"] = std::move(jsoarr);
    }
    return true;
}

static bool
add_json_key_flags(nlohmann::ordered_json &jso, uint32_t key_flags)
{
    nlohmann::ordered_json jsoarr = nlohmann::ordered_json::array();
    for (size_t i = 0; i < ARRAY_SIZE(key_flags_map); i++) {
        if ((key_flags_map[i].id & key_flags) &&
            !rnp::json::array_add(jsoarr, key_flags_map[i].str)) {
            return false;
        }
    }
    if (!jsoarr.empty()) {
        jso["flags"] = std::move(jsoarr);
    }
    return true;
}

static rnp_result_t
add_json_mpis(nlohmann::ordered_json *                                         jso,
              std::initializer_list<std::pair<const char *, const pgp::mpi *>> mpis)
{
    for (auto &entry : mpis) {
        if (!entry.second) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (!rnp::json::add_hex(
              *jso, entry.first, entry.second->data(), entry.second->size())) {
            return RNP_ERROR_OUT_OF_MEMORY;
        }
    }
    return RNP_SUCCESS;
}

#if defined(ENABLE_CRYPTO_REFRESH) || defined(ENABLE_PQC)
static rnp_result_t
add_json_bytes(nlohmann::ordered_json &jso, const char *name, const std::vector<uint8_t> &data)
{
    if (!rnp::json::add_hex(jso, name, data)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    return RNP_SUCCESS;
}
#endif

#if defined(ENABLE_CRYPTO_REFRESH)
/* Key material which stores the key as a plain byte string: X25519, Ed25519, X448, Ed448 */
template <typename Material>
static rnp_result_t
add_json_native_key(nlohmann::ordered_json &jso, const Material &km, bool secret)
{
    return secret ? add_json_bytes(jso, "priv", km.priv()) :
                    add_json_bytes(jso, "pub", km.pub());
}
#endif

#if defined(ENABLE_PQC)
/* the private key encoding is returned in secure memory */
static rnp_result_t
add_json_bytes(nlohmann::ordered_json &jso, const char *name, const rnp::SecureBytes &data)
{
    if (!rnp::json::add_hex(jso, name, data.data(), data.size())) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    return RNP_SUCCESS;
}

/* Key material with the encoded public/private key: ML-KEM, ML-DSA, SLH-DSA */
template <typename Material>
static rnp_result_t
add_json_encoded_key(nlohmann::ordered_json &jso, const Material &km, bool secret)
{
    return secret ? add_json_bytes(jso, "priv", km.priv().get_encoded()) :
                    add_json_bytes(jso, "pub", km.pub().get_encoded());
}
#endif

static rnp_result_t
add_json_mpis(nlohmann::ordered_json &jso, rnp::Key *key, bool secret = false)
{
    if (!key->material()) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    auto &km = *key->material();
    switch (km.alg()) {
    case PGP_PKA_RSA_SIGN_ONLY:
    case PGP_PKA_RSA_ENCRYPT_ONLY:
    case PGP_PKA_RSA: {
        auto &rsa = dynamic_cast<pgp::RSAKeyMaterial &>(km);
        if (!secret) {
            return add_json_mpis(&jso, {{"n", &rsa.n()}, {"e", &rsa.e()}});
        }
        return add_json_mpis(
          &jso, {{"d", &rsa.d()}, {"p", &rsa.p()}, {"q", &rsa.q()}, {"u", &rsa.u()}});
    }
    case PGP_PKA_ELGAMAL:
    case PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN: {
        auto &eg = dynamic_cast<pgp::EGKeyMaterial &>(km);
        if (!secret) {
            return add_json_mpis(&jso, {{"p", &eg.p()}, {"g", &eg.g()}, {"y", &eg.y()}});
        }
        return add_json_mpis(&jso, {{"x", &eg.x()}});
    }
    case PGP_PKA_DSA: {
        auto &dsa = dynamic_cast<pgp::DSAKeyMaterial &>(km);
        if (!secret) {
            return add_json_mpis(
              &jso, {{"p", &dsa.p()}, {"q", &dsa.q()}, {"g", &dsa.g()}, {"y", &dsa.y()}});
        }
        return add_json_mpis(&jso, {{"x", &dsa.x()}});
    }
    case PGP_PKA_ECDH:
    case PGP_PKA_ECDSA:
    case PGP_PKA_EDDSA:
    case PGP_PKA_SM2: {
        auto &ec = dynamic_cast<pgp::ECKeyMaterial &>(km);
        if (!secret) {
            return add_json_mpis(&jso, {{"point", &ec.p()}});
        }
        return add_json_mpis(&jso, {{"x", &ec.x()}});
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_ED25519:
        return add_json_native_key(jso, dynamic_cast<pgp::Ed25519KeyMaterial &>(km), secret);
    case PGP_PKA_X25519:
        return add_json_native_key(jso, dynamic_cast<pgp::X25519KeyMaterial &>(km), secret);
    case PGP_PKA_ED448:
        return add_json_native_key(jso, dynamic_cast<pgp::Ed448KeyMaterial &>(km), secret);
    case PGP_PKA_X448:
        return add_json_native_key(jso, dynamic_cast<pgp::X448KeyMaterial &>(km), secret);
#endif
#if defined(ENABLE_PQC)
    case PGP_PKA_KYBER768_X25519:
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_KYBER1024_X448:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_KYBER768_P384:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_KYBER1024_P521:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_KYBER768_BP384:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_KYBER1024_BP512:
#endif
        return add_json_encoded_key(
          jso, dynamic_cast<pgp::MlkemEcdhKeyMaterial &>(km), secret);
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_DILITHIUM3_ED25519:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM5_ED448:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM3_P384:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM5_P521:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM3_BP384:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM5_BP512:
        return add_json_encoded_key(
          jso, dynamic_cast<pgp::DilithiumEccKeyMaterial &>(km), secret);
    case PGP_PKA_SPHINCSPLUS_SHAKE_128f:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_SPHINCSPLUS_SHAKE_128s:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_SPHINCSPLUS_SHAKE_256s:
        return add_json_encoded_key(jso, dynamic_cast<pgp::SlhdsaKeyMaterial &>(km), secret);
#endif
    default:
        return RNP_ERROR_NOT_SUPPORTED;
    }
    return RNP_SUCCESS;
}

static rnp_result_t
add_json_sig_mpis(nlohmann::ordered_json &jso, const pgp::pkt::Signature *sig)
{
    auto material = sig->parse_material();
    if (!material) {
        return RNP_ERROR_NOT_SUPPORTED;
    }
    switch (sig->palg) {
    case PGP_PKA_RSA_SIGN_ONLY:
    case PGP_PKA_RSA_ENCRYPT_ONLY:
    case PGP_PKA_RSA: {
        auto &rsa = dynamic_cast<const pgp::RSASigMaterial &>(*material);
        return add_json_mpis(&jso, {{"sig", &rsa.sig.s}});
    }
    case PGP_PKA_ELGAMAL:
    case PGP_PKA_ELGAMAL_ENCRYPT_OR_SIGN: {
        auto &eg = dynamic_cast<const pgp::EGSigMaterial &>(*material);
        return add_json_mpis(&jso, {{"r", &eg.sig.r}, {"s", &eg.sig.s}});
    }
    case PGP_PKA_DSA: {
        auto &dsa = dynamic_cast<const pgp::DSASigMaterial &>(*material);
        return add_json_mpis(&jso, {{"r", &dsa.sig.r}, {"s", &dsa.sig.s}});
    }
    case PGP_PKA_ECDSA:
    case PGP_PKA_EDDSA:
    case PGP_PKA_SM2: {
        auto &ec = dynamic_cast<const pgp::ECSigMaterial &>(*material);
        return add_json_mpis(&jso, {{"r", &ec.sig.r}, {"s", &ec.sig.s}});
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_ED25519: {
        auto &ed = dynamic_cast<const pgp::Ed25519SigMaterial &>(*material);
        return add_json_bytes(jso, "sig", ed.sig.sig);
    }
    case PGP_PKA_ED448: {
        auto &ed = dynamic_cast<const pgp::Ed448SigMaterial &>(*material);
        return add_json_bytes(jso, "sig", ed.sig.sig);
    }
#endif
#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_DILITHIUM3_ED25519:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM5_ED448:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM3_P384:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM5_P521:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM3_BP384:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_DILITHIUM5_BP512: {
        auto &dilithium = dynamic_cast<const pgp::DilithiumSigMaterial &>(*material);
        return add_json_bytes(jso, "sig", dilithium.sig.sig);
    }
    case PGP_PKA_SPHINCSPLUS_SHAKE_128f:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_SPHINCSPLUS_SHAKE_128s:
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_SPHINCSPLUS_SHAKE_256s: {
        auto &slhdsa = dynamic_cast<const pgp::SlhdsaSigMaterial &>(*material);
        return add_json_bytes(jso, "sig", slhdsa.sig.sig);
    }
#endif
    default:
        // TODO: we could use info->unknown and add a hex string of raw data here
        return RNP_ERROR_NOT_SUPPORTED;
    }
    return RNP_SUCCESS;
}

static bool
add_json_array_lookup(nlohmann::ordered_json &jso,
                      std::vector<uint8_t>    vals,
                      const char *            name,
                      const id_str_pair *     map)
{
    if (vals.empty()) {
        return true;
    }
    auto &arr = jso[name] = nlohmann::ordered_json::array();
    for (auto val : vals) {
        const char *vname = id_str_pair::lookup(map, val, "Unknown");
        if (!rnp::json::array_add(arr, vname)) {
            return false;
        }
    }
    return true;
}

static bool
add_json_alg_array_lookup(nlohmann::ordered_json &jso,
                          std::vector<uint8_t>    vals,
                          const char *            name,
                          rnp::registry::AlgType  type)
{
    if (vals.empty()) {
        return true;
    }
    auto &arr = jso[name] = nlohmann::ordered_json::array();
    for (auto val : vals) {
        const char *vname = alg_name_by_id(type, val);
        if (!rnp::json::array_add(arr, vname ? vname : "Unknown")) {
            return false;
        }
    }
    return true;
}

static bool
add_json_user_prefs(nlohmann::ordered_json &jso, const rnp::UserPrefs &prefs)
{
    // TODO: instead of using a string "Unknown" as a fallback for these,
    // we could add a string of hex/dec (or even an int)
    if (!add_json_alg_array_lookup(
          jso, prefs.symm_algs, "ciphers", rnp::registry::AlgType::SymmetricCipher)) {
        return false;
    }
    if (!add_json_alg_array_lookup(
          jso, prefs.hash_algs, "hashes", rnp::registry::AlgType::Hash)) {
        return false;
    }
    if (!add_json_array_lookup(jso, prefs.z_algs, "compression", compress_alg_map)) {
        return false;
    }
    if (!add_json_array_lookup(
          jso, prefs.ks_prefs, "key server preferences", key_server_prefs_map)) {
        return false;
    }
    if (!prefs.key_server.empty()) {
        if (!rnp::json::add(jso, "key server", prefs.key_server.c_str())) {
            return false;
        }
    }
    return true;
}

static rnp_result_t
add_json_subsig(nlohmann::ordered_json &jso,
                bool                    is_sub,
                uint32_t                flags,
                const rnp::Signature *  subsig)
{
    // userid (if applicable)
    if (!is_sub && !rnp::json::add(jso, "userid", (int) subsig->uid)) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // trust
    auto &jsotrust = jso["trust"] = nlohmann::ordered_json::object();
    // trust level and amount
    if (!rnp::json::add(jsotrust, "level", (int) subsig->sig.trust_level()) ||
        !rnp::json::add(jsotrust, "amount", (int) subsig->sig.trust_amount())) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // key flags (usage)
    if (!add_json_key_usage(jso, subsig->sig.key_flags())) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // key flags (other)
    if (!add_json_key_flags(jso, subsig->sig.key_flags())) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // preferences
    const rnp::UserPrefs prefs(subsig->sig);
    if (!prefs.symm_algs.empty() || !prefs.hash_algs.empty() || !prefs.z_algs.empty() ||
        !prefs.ks_prefs.empty() || !prefs.key_server.empty()) {
        auto &jsoprefs = jso["preferences"] = nlohmann::ordered_json::object();
        if (!add_json_user_prefs(jsoprefs, prefs)) {
            return RNP_ERROR_OUT_OF_MEMORY;
        }
    }
    const pgp::pkt::Signature *sig = &subsig->sig;
    // version
    if (!rnp::json::add(jso, "version", (int) sig->version)) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // signature type
    auto type = id_str_pair::lookup(sig_type_map, sig->type());
    if (!rnp::json::add(jso, "type", type)) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // signer key type
    const char *key_type = pk_alg_name_by_id(sig->palg);
    if (!rnp::json::add(jso, "key type", key_type ? key_type : "unknown")) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // hash
    const char *hash = alg_name_by_id(rnp::registry::AlgType::Hash, sig->halg);
    if (!rnp::json::add(jso, "hash", hash ? hash : "unknown")) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // creation time
    if (!rnp::json::add(jso, "creation time", (uint64_t) sig->creation())) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // expiration (seconds)
    if (!rnp::json::add(jso, "expiration", (uint64_t) sig->expiration())) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    // signer
    // TODO: add signer fingerprint as well (no support internally yet)
    if (sig->has_keyid()) {
        auto &     jsosigner = jso["signer"] = nlohmann::ordered_json::object();
        char       keyid[PGP_KEY_ID_SIZE * 2 + 1];
        pgp::KeyID signer = sig->keyid();
        if (!rnp::hex_encode(signer.data(), signer.size(), keyid, sizeof(keyid))) {
            return RNP_ERROR_GENERIC;
        }
        if (!rnp::json::add(jsosigner, "keyid", keyid)) {
            return RNP_ERROR_OUT_OF_MEMORY;
        }
    } else {
        jso["signer"] = nullptr;
    }
    // mpis
    if (flags & RNP_JSON_SIGNATURE_MPIS) {
        auto &       jsompis = jso["mpis"] = nlohmann::ordered_json::object();
        rnp_result_t tmpret;
        if ((tmpret = add_json_sig_mpis(jsompis, sig))) {
            return tmpret;
        }
    } else {
        jso["mpis"] = nullptr;
    }
    return RNP_SUCCESS;
}

static rnp_result_t
key_to_json(nlohmann::ordered_json &jso, rnp_key_handle_t handle, uint32_t flags)
{
    rnp::Key *key = get_key_prefer_public(handle);
    if (!key) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    ensure_key_validated(handle, key);

    // type
    const char *str = pk_alg_name_by_id(key->alg());
    if (!str) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!rnp::json::add(jso, "type", str)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // length
    auto km = key->material();
    if (!km) {
        return RNP_ERROR_BAD_PARAMETERS; // LCOV_EXCL_LINE
    }
    if (!rnp::json::add(jso, "length", (int) km->bits())) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // curve / alg-specific items
    switch (key->alg()) {
    case PGP_PKA_ECDH: {
        auto ecdh = dynamic_cast<pgp::ECDHKeyMaterial *>(km);
        if (!ecdh) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        const char *hash_name =
          alg_name_by_id(rnp::registry::AlgType::Hash, ecdh->kdf_hash_alg());
        if (!hash_name) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        const char *cipher_name =
          alg_name_by_id(rnp::registry::AlgType::SymmetricCipher, ecdh->key_wrap_alg());
        if (!cipher_name) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (!rnp::json::add(jso, "kdf hash", hash_name) ||
            !rnp::json::add(jso, "key wrap cipher", cipher_name)) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    }
        FALLTHROUGH_STATEMENT;
    case PGP_PKA_ECDSA:
    case PGP_PKA_EDDSA:
    case PGP_PKA_SM2: {
        const char *curve_name = NULL;
        if (!curve_type_to_str(km->curve(), &curve_name)) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (!rnp::json::add(jso, "curve", curve_name)) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    } break;
    default:
        /* no curve or other algorithm-specific items to add */
        break;
    }

    // keyid
    char keyid[PGP_KEY_ID_SIZE * 2 + 1];
    if (!rnp::hex_encode(key->keyid().data(), key->keyid().size(), keyid, sizeof(keyid))) {
        return RNP_ERROR_GENERIC;
    }
    if (!rnp::json::add(jso, "keyid", keyid)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // fingerprint
    char fpr[PGP_FINGERPRINT_HEX_SIZE] = {0};
    if (!rnp::hex_encode(key->fp().data(), key->fp().size(), fpr, sizeof(fpr))) {
        return RNP_ERROR_GENERIC;
    }
    if (!rnp::json::add(jso, "fingerprint", fpr)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // grip
    char grip[PGP_KEY_GRIP_SIZE * 2 + 1];
    if (!rnp::hex_encode(key->grip().data(), key->grip().size(), grip, sizeof(grip))) {
        return RNP_ERROR_GENERIC;
    }
    if (!rnp::json::add(jso, "grip", grip)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // revoked
    if (!rnp::json::add(jso, "revoked", key->revoked())) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // designated revokers
    if (size_t revoker_count = key->revoker_count()) {
        auto &jsorevokers = jso["revokers"] = nlohmann::ordered_json::array();
        for (size_t i = 0; i < revoker_count; i++) {
            char fpr[PGP_FINGERPRINT_HEX_SIZE] = {0};
            if (!rnp::hex_encode(
                  key->get_revoker(i).data(), key->get_revoker(i).size(), fpr, sizeof(fpr))) {
                return RNP_ERROR_GENERIC;
            }
            if (!rnp::json::array_add(jsorevokers, fpr)) {
                return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
            }
        }
    }
    // creation time
    if (!rnp::json::add(jso, "creation time", (uint64_t) key->creation())) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // expiration
    if (!rnp::json::add(jso, "expiration", (uint64_t) key->expiration())) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // key flags (usage)
    if (!add_json_key_usage(jso, key->flags())) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // key flags (other)
    if (!add_json_key_flags(jso, key->flags())) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    // parent / subkeys
    if (key->is_primary()) {
        auto &jsosubkeys_arr = jso["subkey grips"] = nlohmann::ordered_json::array();
        for (auto &subfp : key->subkey_fps()) {
            const pgp::KeyGrip *subgrip = rnp_get_grip_by_fp(handle->ffi, subfp);
            if (!subgrip) {
                continue;
            }
            if (!rnp::hex_encode(subgrip->data(), subgrip->size(), grip, sizeof(grip))) {
                return RNP_ERROR_GENERIC;
            }
            if (!rnp::json::array_add(jsosubkeys_arr, grip)) {
                return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
            }
        }
    } else if (key->has_primary_fp()) {
        auto pgrip = rnp_get_grip_by_fp(handle->ffi, key->primary_fp());
        if (pgrip) {
            if (!rnp::hex_encode(pgrip->data(), pgrip->size(), grip, sizeof(grip))) {
                return RNP_ERROR_GENERIC;
            }
            if (!rnp::json::add(jso, "primary key grip", grip)) {
                return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
            }
        }
    }
    // public
    auto &jsopublic = jso["public key"] = nlohmann::ordered_json::object();
    bool  have_sec = handle->sec != NULL;
    bool  have_pub = handle->pub != NULL;
    if (!rnp::json::add(jsopublic, "present", have_pub)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    if (flags & RNP_JSON_PUBLIC_MPIS) {
        auto &       jsompis = jsopublic["mpis"] = nlohmann::ordered_json::object();
        rnp_result_t tmpret;
        if ((tmpret = add_json_mpis(jsompis, key))) {
            return tmpret;
        }
    }
    // secret
    auto &jsosecret = jso["secret key"] = nlohmann::ordered_json::object();
    if (!rnp::json::add(jsosecret, "present", have_sec)) {
        return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
    }
    if (have_sec) {
        bool locked = handle->sec->is_locked();
        if (flags & RNP_JSON_SECRET_MPIS) {
            if (locked) {
                jsosecret["mpis"] = nullptr;
            } else {
                auto &       jsompis = jsosecret["mpis"] = nlohmann::ordered_json::object();
                rnp_result_t tmpret;
                if ((tmpret = add_json_mpis(jsompis, handle->sec, true))) {
                    return tmpret;
                }
            }
        }
        if (!rnp::json::add(jsosecret, "locked", locked) ||
            !rnp::json::add(jsosecret, "protected", handle->sec->is_protected())) {
            return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
        }
    }
    // userids
    if (key->is_primary()) {
        auto &jsouids_arr = jso["userids"] = nlohmann::ordered_json::array();
        for (size_t i = 0; i < key->uid_count(); i++) {
            if (!rnp::json::array_add(jsouids_arr, key->get_uid(i).str.c_str())) {
                return RNP_ERROR_OUT_OF_MEMORY; // LCOV_EXCL_LINE
            }
        }
    }
    // signatures
    if (flags & RNP_JSON_SIGNATURES) {
        auto &jsosigs_arr = jso["signatures"] = nlohmann::ordered_json::array();
        for (size_t i = 0; i < key->sig_count(); i++) {
            auto &       jsosig = jsosigs_arr.emplace_back(nlohmann::ordered_json::object());
            rnp_result_t tmpret;
            if ((tmpret =
                   add_json_subsig(jsosig, key->is_subkey(), flags, &key->get_sig(i)))) {
                return tmpret;
            }
        }
    }
    return RNP_SUCCESS;
}

rnp_result_t
rnp_key_to_json(rnp_key_handle_t handle, uint32_t flags, char **result)
try {
    // checks
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    nlohmann::ordered_json jso = nlohmann::ordered_json::object();
    rnp_result_t           ret = RNP_ERROR_GENERIC;
    if ((ret = key_to_json(jso, handle, flags))) {
        return ret;
    }
    return ret_str_value(rnp::json::dump_pretty(jso).c_str(), result);
}
FFI_GUARD

static rnp_result_t
rnp_dump_src_to_json(pgp_source_t &src, uint32_t flags, char **result, rnp_ffi_t ffi)
{
    nlohmann::ordered_json jso;
    rnp::DumpContextJson   dumpctx(src, &jso);

    dumpctx.set_dump_mpi(extract_flag(flags, RNP_JSON_DUMP_MPI));
    bool raw = extract_flag(flags, RNP_JSON_DUMP_RAW);
    dumpctx.set_dump_packets(raw);
    dumpctx.set_dump_grips(extract_flag(flags, RNP_JSON_DUMP_GRIP));
    bool strip = extract_flag(flags, RNP_JSON_DUMP_STRIP_CONFIDENTIAL);
    dumpctx.set_strip_confidential(strip);
    bool decrypt = extract_flag(flags, RNP_JSON_DUMP_DECRYPT);
    if (decrypt && !ffi) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (raw && strip) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (flags) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    rnp_result_t ret;
    if (decrypt) {
        /* the context must be alive during the dump */
        rnp_ctx_t rnpctx(ffi->context, ffi->key_provider, ffi->pass_provider);
        rnpctx.external_decryptor.cb = ffi->external_decryptor_cb;
        rnpctx.external_decryptor.app_ctx = ffi->external_decryptor_ctx;
        dumpctx.set_decrypt_params(&ffi->pass_provider, &ffi->key_provider, &rnpctx);
        ret = dumpctx.dump();
    } else {
        ret = dumpctx.dump();
    }
    if (ret) {
        return ret;
    }

    return ret_str_value(rnp::json::dump_pretty(jso).c_str(), result);
}

rnp_result_t
rnp_key_packets_to_json(rnp_key_handle_t handle, bool secret, uint32_t flags, char **result)
try {
    if (!handle || !result) {
        return RNP_ERROR_NULL_POINTER;
    }

    rnp::Key *key = secret ? handle->sec : handle->pub;
    if (!key || (key->format == rnp::KeyFormat::G10)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    auto              vec = key->write_vec();
    rnp::MemorySource mem(vec);
    return rnp_dump_src_to_json(mem.src(), flags, result, NULL);
}
FFI_GUARD

rnp_result_t
rnp_dump_packets_to_json(rnp_input_t input, uint32_t flags, char **result)
try {
    if (!input || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_dump_src_to_json(input->src, flags, result, NULL);
}
FFI_GUARD

rnp_result_t
rnp_dump_packets_to_json_ex(rnp_ffi_t ffi, rnp_input_t input, uint32_t flags, char **result)
try {
    if (!input || !result) {
        return RNP_ERROR_NULL_POINTER;
    }
    return rnp_dump_src_to_json(input->src, flags, result, ffi);
}
FFI_GUARD

static rnp_result_t
rnp_dump_src_to_output(rnp_input_t input, rnp_output_t output, uint32_t flags, rnp_ffi_t ffi)
{
    rnp::DumpContextDst dumpctx(input->src, output->dst);
    dumpctx.set_dump_mpi(extract_flag(flags, RNP_JSON_DUMP_MPI));
    bool raw = extract_flag(flags, RNP_JSON_DUMP_RAW);
    dumpctx.set_dump_packets(raw);
    dumpctx.set_dump_grips(extract_flag(flags, RNP_JSON_DUMP_GRIP));
    bool strip = extract_flag(flags, RNP_JSON_DUMP_STRIP_CONFIDENTIAL);
    dumpctx.set_strip_confidential(strip);
    bool decrypt = extract_flag(flags, RNP_JSON_DUMP_DECRYPT);
    if (decrypt && !ffi) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (raw && strip) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (flags) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    rnp_result_t ret;
    if (decrypt) {
        /* the context must be alive during the dump */
        rnp_ctx_t rnpctx(ffi->context, ffi->key_provider, ffi->pass_provider);
        rnpctx.external_decryptor.cb = ffi->external_decryptor_cb;
        rnpctx.external_decryptor.app_ctx = ffi->external_decryptor_ctx;
        dumpctx.set_decrypt_params(&ffi->pass_provider, &ffi->key_provider, &rnpctx);
        ret = dumpctx.dump();
    } else {
        ret = dumpctx.dump();
    }
    output->keep = true;
    return ret;
}

rnp_result_t
rnp_dump_packets_to_output(rnp_input_t input, rnp_output_t output, uint32_t flags)
try {
    if (!input || !output) {
        return RNP_ERROR_NULL_POINTER;
    }

    return rnp_dump_src_to_output(input, output, flags, NULL);
}
FFI_GUARD

rnp_result_t
rnp_dump_packets_to_output_ex(rnp_ffi_t    ffi,
                              rnp_input_t  input,
                              rnp_output_t output,
                              uint32_t     flags)
try {
    if (!input || !output) {
        return RNP_ERROR_NULL_POINTER;
    }

    return rnp_dump_src_to_output(input, output, flags, ffi);
}
FFI_GUARD

// move to next key
static bool
key_iter_next_key(rnp_identifier_iterator_t it)
{
    // check if we not reached the end of the ring
    *it->keyp = std::next(*it->keyp);
    if (*it->keyp != it->store->keys.end()) {
        it->uididx = 0;
        return true;
    }
    // if we are currently on pubring, switch to secring (if not empty)
    if (it->store == it->ffi->pubring && !it->ffi->secring->keys.empty()) {
        it->store = it->ffi->secring;
        *it->keyp = it->store->keys.begin();
        it->uididx = 0;
        return true;
    }
    // we've gone through both rings
    it->store = NULL;
    return false;
}

// move to next item (key or userid)
static bool
key_iter_next_item(rnp_identifier_iterator_t it)
{
    switch (it->type) {
    case rnp::KeySearch::Type::KeyID:
    case rnp::KeySearch::Type::Fingerprint:
    case rnp::KeySearch::Type::Grip:
        return key_iter_next_key(it);
    case rnp::KeySearch::Type::UserID:
        it->uididx++;
        while (it->uididx >= (*it->keyp)->uid_count()) {
            if (!key_iter_next_key(it)) {
                return false;
            }
            it->uididx = 0;
        }
        break;
    default:
        assert(false);
        break;
    }
    return true;
}

static bool
key_iter_first_key(rnp_identifier_iterator_t it)
{
    if (it->ffi->pubring->key_count()) {
        it->store = it->ffi->pubring;
    } else if (it->ffi->secring->key_count()) {
        it->store = it->ffi->secring;
    } else {
        it->store = NULL;
        return false;
    }
    *it->keyp = it->store->keys.begin();
    it->uididx = 0;
    return true;
}

static bool
key_iter_first_item(rnp_identifier_iterator_t it)
{
    switch (it->type) {
    case rnp::KeySearch::Type::KeyID:
    case rnp::KeySearch::Type::Fingerprint:
    case rnp::KeySearch::Type::Grip:
        return key_iter_first_key(it);
    case rnp::KeySearch::Type::UserID:
        if (!key_iter_first_key(it)) {
            return false;
        }
        it->uididx = 0;
        while (it->uididx >= (*it->keyp)->uid_count()) {
            if (!key_iter_next_key(it)) {
                return false;
            }
        }
        break;
    default:
        assert(false);
        break;
    }
    return true;
}

static std::string
key_iter_get_item(const rnp_identifier_iterator_t it)
{
    auto &key = **it->keyp;
    switch (it->type) {
    case rnp::KeySearch::Type::KeyID:
        return rnp::bin_to_hex(key.keyid().data(), key.keyid().size());
    case rnp::KeySearch::Type::Fingerprint:
        return rnp::bin_to_hex(key.fp().data(), key.fp().size());
    case rnp::KeySearch::Type::Grip:
        return rnp::bin_to_hex(key.grip().data(), key.grip().size());
    case rnp::KeySearch::Type::UserID:
        if (it->uididx >= key.uid_count()) {
            return "";
        }
        return key.get_uid(it->uididx).str;
    default:
        assert(false);
        return "";
    }
}

rnp_result_t
rnp_identifier_iterator_create(rnp_ffi_t                  ffi,
                               rnp_identifier_iterator_t *it,
                               const char *               identifier_type)
try {
    // checks
    if (!ffi || !it || !identifier_type) {
        return RNP_ERROR_NULL_POINTER;
    }
    // create iterator
    auto type = rnp::KeySearch::find_type(identifier_type);
    if (type == rnp::KeySearch::Type::Unknown) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    *it = new rnp_identifier_iterator_st(ffi, type);
    // move to first item (if any)
    key_iter_first_item(*it);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_identifier_iterator_next(rnp_identifier_iterator_t it, const char **identifier)
try {
    // checks
    if (!it || !identifier) {
        return RNP_ERROR_NULL_POINTER;
    }
    // initialize the result to NULL
    *identifier = NULL;
    // this means we reached the end of the rings
    if (!it->store) {
        return RNP_SUCCESS;
    }
    // get the item
    it->item = key_iter_get_item(it);
    if (it->item.empty()) {
        return RNP_ERROR_GENERIC;
    }
    bool exists;
    bool iterator_valid = true;
    while ((exists = (it->tbl.find(it->item) != it->tbl.end()))) {
        if (!((iterator_valid = key_iter_next_item(it)))) {
            break;
        }
        it->item = key_iter_get_item(it);
        if (it->item.empty()) {
            return RNP_ERROR_GENERIC;
        }
    }
    // see if we actually found a new entry
    if (!exists) {
        it->tbl.insert(it->item);
        *identifier = it->item.c_str();
    }
    // prepare for the next one
    if (iterator_valid) {
        key_iter_next_item(it);
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_identifier_iterator_destroy(rnp_identifier_iterator_t it)
try {
    if (it) {
        delete it;
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_guess_contents(rnp_input_t input, char **contents)
try {
    if (!input || !contents) {
        return RNP_ERROR_NULL_POINTER;
    }

    pgp_armored_msg_t msgtype = PGP_ARMORED_UNKNOWN;
    if (input->src.is_cleartext()) {
        msgtype = PGP_ARMORED_CLEARTEXT;
    } else if (input->src.is_armored()) {
        msgtype = rnp_armored_get_type(&input->src);
    } else {
        msgtype = rnp_armor_guess_type(&input->src);
    }
    const char *msg = id_str_pair::lookup(armor_type_map, msgtype);
    size_t      len = strlen(msg);
    *contents = (char *) calloc(1, len + 1);
    if (!*contents) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    memcpy(*contents, msg, len);
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_enarmor(rnp_input_t input, rnp_output_t output, const char *type)
try {
    pgp_armored_msg_t msgtype = PGP_ARMORED_UNKNOWN;
    if (!input || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (type) {
        msgtype = static_cast<pgp_armored_msg_t>(
          id_str_pair::lookup(armor_type_map, type, PGP_ARMORED_UNKNOWN));
        if (msgtype == PGP_ARMORED_UNKNOWN) {
            RNP_LOG("Unsupported armor type: %s", type);
            return RNP_ERROR_BAD_PARAMETERS;
        }
    } else {
        msgtype = rnp_armor_guess_type(&input->src);
        if (!msgtype) {
            RNP_LOG("Unrecognized data to armor (try specifying a type)");
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }
    rnp_result_t ret = rnp_armor_source(&input->src, &output->dst, msgtype);
    output->keep = !ret;
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_dearmor(rnp_input_t input, rnp_output_t output)
try {
    if (!input || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp_result_t ret = rnp_dearmor_source(&input->src, &output->dst);
    output->keep = !ret;
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_output_pipe(rnp_input_t input, rnp_output_t output)
try {
    if (!input || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp_result_t ret = dst_write_src(&input->src, &output->dst);
    output->keep = !ret;
    return ret;
}
FFI_GUARD

rnp_result_t
rnp_output_armor_set_line_length(rnp_output_t output, size_t llen)
try {
    if (!output || !llen) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return armored_dst_set_line_length(&output->dst, llen);
}
FFI_GUARD

const char *
rnp_backend_string()
{
    return rnp::backend_string();
}

const char *
rnp_backend_version()
{
    return rnp::backend_version();
}

/* ===================== Entropy encoding ===================== */

static void
normalize_entropy_params(const rnp_entropy_encoding_params_t *in,
                         rnp_entropy_encoding_params_t &      out)
{
    out = {};
    if (in) {
        out = *in;
    }
    if (!out.alphabet) {
        out.alphabet = "0123456789ABCDEF";
    }
    if (out.entropy_bits == 0) {
        out.entropy_bits = 256;
    }
    if (out.group_size == 0) {
        out.group_size = 4;
    }
    /* disable_* fields are bool; user-supplied value stands. NULL params
     * defaults to "include" (false). */
    out.disable_group_ids = in ? in->disable_group_ids : false;
    out.disable_checksum = in ? in->disable_checksum : false;
    if (out.checksum_bits == 0) {
        out.checksum_bits = 16;
    }
    if (!out.separator) {
        out.separator = " ";
    }
}

static bool
params_to_cfg(const rnp_entropy_encoding_params_t *params,
              rnp::EntropyEncodingConfig &         cfg,
              std::string &                        error)
{
    rnp_entropy_encoding_params_t norm;
    normalize_entropy_params(params, norm);
    cfg.alphabet = norm.alphabet;
    cfg.entropy_bits = norm.entropy_bits;
    cfg.group_size = norm.group_size;
    cfg.disable_group_ids = norm.disable_group_ids;
    cfg.disable_checksum = norm.disable_checksum;
    cfg.checksum_bits = norm.checksum_bits;
    cfg.checksum_id = norm.checksum_id;
    cfg.separator = norm.separator;
    return cfg.validate(error);
}

static char *
alloc_cstr(const std::string &s)
{
    char *out = static_cast<char *>(malloc(s.size() + 1));
    if (!out) {
        return nullptr;
    }
    memcpy(out, s.data(), s.size());
    out[s.size()] = '\0';
    return out;
}

rnp_result_t
rnp_entropy_encode_human_readable(rnp_ffi_t                            ffi,
                                  const rnp_entropy_encoding_params_t *params,
                                  char **                              structured_form,
                                  char **                              flat_form)
try {
    if (!ffi || (!structured_form && !flat_form)) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::EntropyEncodingConfig cfg;
    std::string                error;
    if (!params_to_cfg(params, cfg, error)) {
        FFI_LOG(ffi, "entropy encoding params invalid: %s", error.c_str());
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* Generate entropy via the FFI RNG. */
    std::vector<uint8_t> entropy(cfg.entropy_bytes());
    ffi->context.rng.get(entropy.data(), entropy.size());
    std::string flat;
    if (!rnp::entropy_to_flat_string(entropy, cfg, flat)) {
        return RNP_ERROR_GENERIC;
    }
    if (flat_form) {
        *flat_form = alloc_cstr(flat);
        if (!*flat_form) {
            return RNP_ERROR_OUT_OF_MEMORY;
        }
    }
    if (structured_form) {
        std::string structured;
        if (!rnp::encode_structured(entropy, cfg, structured)) {
            if (flat_form) {
                free(*flat_form);
                *flat_form = nullptr;
            }
            return RNP_ERROR_GENERIC;
        }
        *structured_form = alloc_cstr(structured);
        if (!*structured_form) {
            if (flat_form) {
                free(*flat_form);
                *flat_form = nullptr;
            }
            return RNP_ERROR_OUT_OF_MEMORY;
        }
    }
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_entropy_decode_human_readable(const char *                         structured_form,
                                  const rnp_entropy_encoding_params_t *params,
                                  char **                              flat_form)
try {
    if (!structured_form || !flat_form) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::EntropyEncodingConfig cfg;
    std::string                error;
    if (!params_to_cfg(params, cfg, error)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    std::string flat;
    bool        checksum_ok = true;
    if (!rnp::decode_structured(std::string(structured_form), cfg, flat, checksum_ok)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!checksum_ok) {
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    char *out = alloc_cstr(flat);
    if (!out) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    *flat_form = out;
    return RNP_SUCCESS;
}
FFI_GUARD

rnp_result_t
rnp_entropy_encoding_validate(const char *                         structured_form,
                              const rnp_entropy_encoding_params_t *params)
try {
    if (!structured_form) {
        return RNP_ERROR_NULL_POINTER;
    }
    rnp::EntropyEncodingConfig cfg;
    std::string                error;
    if (!params_to_cfg(params, cfg, error)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    std::string flat;
    bool        checksum_ok = true;
    if (!rnp::decode_structured(std::string(structured_form), cfg, flat, checksum_ok)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    return checksum_ok ? RNP_SUCCESS : RNP_ERROR_SIGNATURE_INVALID;
}
FFI_GUARD

/* ===================== Backup archive ===================== */

rnp_result_t
rnp_backup_archive_create(rnp_ffi_t                          ffi,
                          rnp_key_handle_t *                 keys_to_backup,
                          size_t                             key_count,
                          rnp_key_handle_t                   signing_key,
                          rnp_key_handle_t                   encryption_key,
                          const rnp_backup_archive_params_t *params,
                          rnp_output_t                       output)
try {
    if (!ffi || !keys_to_backup || !signing_key || !encryption_key || !output) {
        return RNP_ERROR_NULL_POINTER;
    }
    if (key_count == 0) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    /* Step 1: export each key as a transferable secret key into a single
     * memory buffer. */
    rnp_output_t keys_output = NULL;
    if (rnp_output_to_memory(&keys_output, 0)) {
        return RNP_ERROR_GENERIC;
    }
    for (size_t i = 0; i < key_count; i++) {
        if (!keys_to_backup[i]) {
            rnp_output_destroy(keys_output);
            return RNP_ERROR_NULL_POINTER;
        }
        uint32_t     flags = RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS;
        rnp_result_t r = rnp_key_export(keys_to_backup[i], keys_output, flags);
        if (r) {
            rnp_output_destroy(keys_output);
            return r;
        }
    }
    uint8_t *keys_buf = NULL;
    size_t   keys_len = 0;
    if (rnp_output_memory_get_buf(keys_output, &keys_buf, &keys_len, false)) {
        rnp_output_destroy(keys_output);
        return RNP_ERROR_GENERIC;
    }

    /* Step 2: build a signed, encrypted OpenPGP message containing the
     * concatenated transferable keys as the literal data. */
    rnp_input_t  payload_input = NULL;
    rnp_result_t r = rnp_input_from_memory(&payload_input, keys_buf, keys_len, true);
    rnp_output_destroy(keys_output);
    if (r) {
        return r;
    }

    rnp_op_encrypt_t op = NULL;
    r = rnp_op_encrypt_create(&op, ffi, payload_input, output);
    if (r) {
        rnp_input_destroy(payload_input);
        return r;
    }
    /* Add recipient (the encryption_key). */
    r = rnp_op_encrypt_add_recipient(op, encryption_key);
    if (r) {
        rnp_op_encrypt_destroy(op);
        rnp_input_destroy(payload_input);
        return r;
    }
    /* Add signature with signing_key. */
    r = rnp_op_encrypt_add_signature(op, signing_key, NULL);
    if (r) {
        rnp_op_encrypt_destroy(op);
        rnp_input_destroy(payload_input);
        return r;
    }
    if (params) {
        if (params->cipher) {
            r = rnp_op_encrypt_set_cipher(op, params->cipher);
            if (r) {
                goto enc_cleanup;
            }
        }
        if (params->aead) {
            r = rnp_op_encrypt_set_aead(op, params->aead);
            if (r) {
                goto enc_cleanup;
            }
        }
        if (params->hash) {
            r = rnp_op_encrypt_set_hash(op, params->hash);
            if (r) {
                goto enc_cleanup;
            }
        }
    }
    r = rnp_op_encrypt_execute(op);
enc_cleanup:
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(payload_input);
    output->keep = (r == RNP_SUCCESS);
    return r;
}
FFI_GUARD

rnp_result_t
rnp_backup_archive_load(rnp_ffi_t        ffi,
                        rnp_input_t      input,
                        rnp_key_handle_t decryption_key,
                        rnp_key_handle_t signing_key_public)
try {
    if (!ffi || !input || !decryption_key || !signing_key_public) {
        return RNP_ERROR_NULL_POINTER;
    }
    /* Unlock the decryption key (caller may have already unlocked it). */
    bool locked = false;
    {
        bool is_locked = false;
        if (rnp_key_is_locked(decryption_key, &is_locked) == RNP_SUCCESS && is_locked) {
            locked = true;
        }
    }
    (void) locked; /* The caller is responsible for unlocking. */

    /* Decrypt via rnp_op_verify, which returns both the plaintext and
     * signature verification status. */
    rnp_output_t plaintext_output = NULL;
    if (rnp_output_to_memory(&plaintext_output, 0)) {
        return RNP_ERROR_GENERIC;
    }
    rnp_op_verify_t verify = NULL;
    rnp_result_t    r = rnp_op_verify_create(&verify, ffi, input, plaintext_output);
    if (r) {
        FFI_LOG(ffi, "backup archive: failed to create verify op: %d", (int) r);
        rnp_output_destroy(plaintext_output);
        return r;
    }
    r = rnp_op_verify_execute(verify);
    if (r) {
        FFI_LOG(ffi, "backup archive: decrypt/verify failed: %d", (int) r);
        rnp_op_verify_destroy(verify);
        rnp_output_destroy(plaintext_output);
        return r;
    }
    /* Verify the signature using the signing key's public component. */
    size_t sig_count = 0;
    rnp_op_verify_get_signature_count(verify, &sig_count);
    if (sig_count == 0) {
        FFI_LOG(ffi, "backup archive: no signatures");
        rnp_op_verify_destroy(verify);
        rnp_output_destroy(plaintext_output);
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    bool any_good = false;
    for (size_t i = 0; i < sig_count; i++) {
        rnp_op_verify_signature_t sig = NULL;
        if (rnp_op_verify_get_signature_at(verify, i, &sig)) {
            continue;
        }
        rnp_signature_handle_t sig_handle = NULL;
        if (rnp_op_verify_signature_get_handle(sig, &sig_handle)) {
            continue;
        }
        rnp_key_handle_t sig_key = NULL;
        rnp_result_t     sig_r = rnp_signature_get_signer(sig_handle, &sig_key);
        rnp_signature_handle_destroy(sig_handle);
        if (sig_r) {
            continue;
        }
        char *keyid = NULL;
        rnp_key_get_keyid(sig_key, &keyid);
        char *expected_keyid = NULL;
        rnp_key_get_keyid(signing_key_public, &expected_keyid);
        bool match = keyid && expected_keyid && strcmp(keyid, expected_keyid) == 0;
        free(keyid);
        free(expected_keyid);
        rnp_key_handle_destroy(sig_key);
        if (match) {
            rnp_result_t status = rnp_op_verify_signature_get_status(sig);
            if (status == RNP_SUCCESS) {
                any_good = true;
                break;
            }
        }
    }
    if (!any_good) {
        FFI_LOG(ffi, "backup archive: signing key signature missing or invalid");
        rnp_op_verify_destroy(verify);
        rnp_output_destroy(plaintext_output);
        return RNP_ERROR_SIGNATURE_INVALID;
    }
    /* Import the recovered keys from the decrypted plaintext. */
    uint8_t *keys_buf = NULL;
    size_t   keys_len = 0;
    r = rnp_output_memory_get_buf(plaintext_output, &keys_buf, &keys_len, false);
    if (r) {
        FFI_LOG(ffi, "backup archive: failed to get plaintext: %d", (int) r);
        rnp_op_verify_destroy(verify);
        rnp_output_destroy(plaintext_output);
        return r;
    }
    rnp_input_t keys_input = NULL;
    r = rnp_input_from_memory(&keys_input, keys_buf, keys_len, true);
    if (r) {
        rnp_op_verify_destroy(verify);
        rnp_output_destroy(plaintext_output);
        return r;
    }
    char *results = NULL;
    r = rnp_import_keys(ffi, keys_input, RNP_LOAD_SAVE_SECRET_KEYS, &results);
    if (r) {
        FFI_LOG(ffi,
                "backup archive: key import failed: %d (plaintext %zu bytes)",
                (int) r,
                keys_len);
    }
    free(results);
    rnp_input_destroy(keys_input);
    rnp_op_verify_destroy(verify);
    rnp_output_destroy(plaintext_output);
    return r;
}
FFI_GUARD
