/*
 * Copyright (c) 2026 Ribose Inc.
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
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "key_listing.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

#include "fficli.h"
#include "str-utils.h"
#include "time-utils.h"

namespace rnp {
namespace listing {

Format
format_from_name(const std::string &name)
{
    if (name == "gpg") {
        return Format::Gpg;
    }
    if (name == "json") {
        return Format::Json;
    }
    return Format::Pretty;
}

std::string
lowercase_string(const std::string &src)
{
    std::string out = src;
    for (auto &ch : out) {
        ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

const char *
normalize_algorithm(const char *alg)
{
    if (!alg) {
        return "";
    }
    if (!strcmp(alg, RNP_ALGNAME_EDDSA)) {
        return "EdDSA";
    }
    if (!strcmp(alg, RNP_ALGNAME_ELGAMAL)) {
        return "ElGamal";
    }
    return alg;
}

std::string
format_date(time_t when)
{
    struct tm tm = {};
    rnp_gmtime(when, tm);
    /* Keep the historical "%Y-%m-%d" UTC form used by the CLI output and
     * tests; the prefix marks timestamps beyond the 32-bit range. */
    const int   year = tm.tm_year + 1900;
    const int   month = tm.tm_mon + 1;
    const int   mday = tm.tm_mday;
    const char *prefix = rnp_y2k38_warning(when) ? ">=" : "";
    char        buf[64] = {0};
    snprintf(buf, sizeof(buf), "%s%04d-%02d-%02d", prefix, year, month, mday);
    return buf;
}

std::string
group_fingerprint(const std::string &fingerprint)
{
    std::string hex = lowercase_string(fingerprint);
    std::string out;
    out.reserve(hex.size() + hex.size() / 4);
    for (size_t i = 0; i < hex.size(); i++) {
        if ((i > 0) && ((i % 4) == 0)) {
            out += ' ';
        }
        out += hex[i];
    }
    return out;
}

std::string
KeyInfo::usage_string() const
{
    std::string out;
    if (allow_encrypt) {
        out += 'E';
    }
    if (allow_sign) {
        out += 'S';
    }
    if (allow_certify) {
        out += 'C';
    }
    if (allow_authenticate) {
        out += 'A';
    }
    return out;
}

namespace {

typedef rnp_result_t (*key_str_getter)(rnp_key_handle_t, char **);
typedef rnp_result_t (*key_u32_getter)(rnp_key_handle_t, uint32_t *);

bool
key_get_string(rnp_key_handle_t handle, key_str_getter getter, std::string &value)
{
    char *str = NULL;
    if (getter(handle, &str) || !str) {
        if (str) {
            rnp_buffer_destroy(str);
        }
        return false;
    }
    value = str;
    rnp_buffer_destroy(str);
    return true;
}

bool
key_get_uint32(rnp_key_handle_t handle, key_u32_getter getter, uint32_t &value)
{
    uint32_t val = 0;
    if (getter(handle, &val)) {
        return false;
    }
    value = val;
    return true;
}

bool
collect_signature(rnp_ffi_t ffi, rnp_signature_handle_t sig, SignatureInfo &info)
{
    info = SignatureInfo();
    uint32_t creation = 0;
    if (!rnp_signature_get_creation(sig, &creation)) {
        info.creation = creation;
    }
    char *keyfp = NULL;
    char *keyid = NULL;
    (void) rnp_signature_get_key_fprint(sig, &keyfp);
    (void) rnp_signature_get_keyid(sig, &keyid);
    if (keyfp) {
        info.signer_fingerprint = keyfp;
    }
    if (keyid) {
        info.keyid = keyid;
    }

    char *           signer_uid = NULL;
    rnp_key_handle_t signer = NULL;
    if (keyfp) {
        /* Fingerprint lookup is faster. */
        (void) rnp_locate_key(ffi, "fingerprint", keyfp, &signer);
    } else if (keyid) {
        (void) rnp_locate_key(ffi, "keyid", keyid, &signer);
    }
    if (signer) {
        (void) rnp_key_get_primary_uid(signer, &signer_uid);
    }
    if (signer_uid) {
        info.signer_userid = signer_uid;
    }
    rnp_buffer_destroy(signer_uid);
    rnp_buffer_destroy(keyid);
    rnp_buffer_destroy(keyfp);
    if (signer) {
        rnp_key_handle_destroy(signer);
    }

    rnp_result_t validity = rnp_signature_is_valid(sig, 0);
    switch (validity) {
    case RNP_SUCCESS:
        info.status = "valid";
        break;
    case RNP_ERROR_SIGNATURE_EXPIRED:
        info.status = "expired";
        break;
    case RNP_ERROR_SIGNATURE_INVALID:
        info.status = "invalid";
        break;
    default:
        info.status = "unverified";
    }
    return true;
}

void
collect_key_signatures(rnp_ffi_t                   ffi,
                       rnp_key_handle_t            key,
                       std::vector<SignatureInfo> &signatures)
{
    size_t count = 0;
    if (rnp_key_get_signature_count(key, &count)) {
        return;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_signature_handle_t sig = NULL;
        if (rnp_key_get_signature_at(key, idx, &sig) || !sig) {
            continue;
        }
        SignatureInfo info;
        if (collect_signature(ffi, sig, info)) {
            signatures.push_back(std::move(info));
        }
        rnp_signature_handle_destroy(sig);
    }
}

void
collect_uid_signatures(rnp_ffi_t                   ffi,
                       rnp_uid_handle_t            uid,
                       std::vector<SignatureInfo> &signatures)
{
    size_t count = 0;
    if (rnp_uid_get_signature_count(uid, &count)) {
        return;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_signature_handle_t sig = NULL;
        if (rnp_uid_get_signature_at(uid, idx, &sig) || !sig) {
            continue;
        }
        SignatureInfo info;
        if (collect_signature(ffi, sig, info)) {
            signatures.push_back(std::move(info));
        }
        rnp_signature_handle_destroy(sig);
    }
}

void
collect_revokers(rnp_key_handle_t key, std::vector<std::string> &revokers)
{
    size_t count = 0;
    if (rnp_key_get_revoker_count(key, &count)) {
        return;
    }
    for (size_t idx = 0; idx < count; idx++) {
        char *revoker = NULL;
        if (!rnp_key_get_revoker_at(key, idx, &revoker) && revoker) {
            revokers.push_back(revoker);
        }
        rnp_buffer_destroy(revoker);
    }
}

void
collect_userids(rnp_ffi_t                ffi,
                rnp_key_handle_t         key,
                bool                     with_sigs,
                std::vector<UserIdInfo> &userids)
{
    size_t count = 0;
    if (rnp_key_get_uid_count(key, &count)) {
        return;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_uid_handle_t uid = NULL;
        if (rnp_key_get_uid_handle_at(key, idx, &uid)) {
            continue;
        }
        char *uid_str = NULL;
        if (rnp_key_get_uid_at(key, idx, &uid_str) || !uid_str) {
            rnp_buffer_destroy(uid_str);
            rnp_uid_handle_destroy(uid);
            continue;
        }
        UserIdInfo info;
        info.userid = uid_str;
        rnp_buffer_destroy(uid_str);
        bool flag = false;
        if (!rnp_uid_is_primary(uid, &flag)) {
            info.primary = flag;
        }
        flag = false;
        if (!rnp_uid_is_valid(uid, &flag)) {
            info.valid = flag;
        }
        flag = false;
        if (!rnp_uid_is_revoked(uid, &flag)) {
            info.revoked = flag;
        }
        if (with_sigs) {
            collect_uid_signatures(ffi, uid, info.signatures);
        }
        rnp_uid_handle_destroy(uid);
        userids.push_back(std::move(info));
    }
}

void
collect_usage(rnp_key_handle_t key, KeyInfo &info)
{
    bool allow = false;
    if (!rnp_key_allows_usage(key, "encrypt", &allow)) {
        info.allow_encrypt = allow;
    }
    allow = false;
    if (!rnp_key_allows_usage(key, "sign", &allow)) {
        info.allow_sign = allow;
    }
    allow = false;
    if (!rnp_key_allows_usage(key, "certify", &allow)) {
        info.allow_certify = allow;
    }
    allow = false;
    if (!rnp_key_allows_usage(key, "authenticate", &allow)) {
        info.allow_authenticate = allow;
    }
}

std::string
primary_fingerprint(rnp_key_handle_t key)
{
    char *fp = NULL;
    if (rnp_key_get_primary_fprint(key, &fp) || !fp) {
        rnp_buffer_destroy(fp);
        return std::string();
    }
    std::string res = fp;
    rnp_buffer_destroy(fp);
    return res;
}

std::string
pad_column(const std::string &value, size_t width)
{
    std::string out = value;
    if (out.size() < width) {
        out.append(width - out.size(), ' ');
    }
    return out;
}

std::string
pretty_algorithm(const KeyInfo &key)
{
    std::string out = normalize_algorithm(key.algorithm.c_str());
    if (key.has_bits) {
        out += " " + std::to_string(key.bits);
    }
    if (key.has_curve) {
        out += " (" + key.curve + ")";
    }
    return out;
}

std::string
pretty_flags(const KeyInfo &key)
{
    if (!(key.valid || key.expired || key.revoked)) {
        return "[INVALID]";
    }
    return "[" + key.usage_string() + "]";
}

std::string
pretty_kind(const KeyInfo &key, bool show_secret)
{
    if (show_secret && key.has_secret) {
        return key.is_primary ? "sec" : "ssb";
    }
    return key.is_primary ? "pub" : "sub";
}

std::string
signature_status_suffix(const std::string &status)
{
    if (status == "expired") {
        return " [expired]";
    }
    if (status == "invalid") {
        return " [invalid]";
    }
    if (status == "unverified") {
        return " [unverified]";
    }
    return std::string();
}

std::string
render_sig_gpg(const SignatureInfo &sig)
{
    std::string out = "sig           ";
    out += sig.keyid.empty() ? "[no key id]" : lowercase_string(sig.keyid);
    out += " ";
    out += format_date(sig.creation);
    out += " ";
    out += sig.signer_userid.empty() ? "[unknown]" : escape_terminal_text(sig.signer_userid);
    out += signature_status_suffix(sig.status);
    out += "\n";
    return out;
}

std::string
pretty_sig_text(const SignatureInfo &sig)
{
    std::string out;
    out += sig.keyid.empty() ? "[no key id]" : lowercase_string(sig.keyid);
    out += "  ";
    out += format_date(sig.creation);
    out += "  ";
    out += sig.signer_userid.empty() ? "[unknown]" : cli_rnp_escape_string(sig.signer_userid);
    out += signature_status_suffix(sig.status);
    return out;
}

void
add_json_signatures(nlohmann::ordered_json &jobj, const std::vector<SignatureInfo> &signatures)
{
    jobj["signatures"] = nlohmann::ordered_json::array();
    for (const auto &sig : signatures) {
        nlohmann::ordered_json jsig;
        jsig["keyid"] = sig.keyid;
        if (!sig.signer_fingerprint.empty()) {
            jsig["fingerprint"] = sig.signer_fingerprint;
        }
        if (!sig.signer_userid.empty()) {
            jsig["signer_userid"] = sig.signer_userid;
        }
        jsig["creation"] = sig.creation;
        jsig["status"] = sig.status;
        jobj["signatures"].push_back(jsig);
    }
}

nlohmann::ordered_json
key_to_json(const KeyInfo &key)
{
    nlohmann::ordered_json jkey;
    jkey["role"] = key.is_primary ? "primary" : "subkey";
    jkey["secret"] = key.has_secret;
    jkey["fingerprint"] = key.fingerprint;
    jkey["keyid"] = key.keyid;
    jkey["version"] = key.version;
    jkey["algorithm"] = key.algorithm;
    if (key.has_bits) {
        jkey["bits"] = key.bits;
    }
    if (key.has_curve) {
        jkey["curve"] = key.curve;
    }
    jkey["creation"] = key.creation;
    jkey["expiration"] = key.expiration;
    jkey["key_flags"] = key.key_flags;
    jkey["usage"] = nlohmann::ordered_json::array();
    if (key.allow_certify) {
        jkey["usage"].push_back("certify");
    }
    if (key.allow_sign) {
        jkey["usage"].push_back("sign");
    }
    if (key.allow_encrypt) {
        jkey["usage"].push_back("encrypt");
    }
    if (key.allow_authenticate) {
        jkey["usage"].push_back("authenticate");
    }
    jkey["valid"] = key.valid;
    jkey["expired"] = key.expired;
    jkey["revoked"] = key.revoked;
    if (!key.revocation_reason.empty()) {
        jkey["revocation_reason"] = key.revocation_reason;
    }
    jkey["revokers"] = key.revokers;
    jkey["userids"] = nlohmann::ordered_json::array();
    for (const auto &uid : key.userids) {
        nlohmann::ordered_json juid;
        juid["userid"] = uid.userid;
        juid["primary"] = uid.primary;
        juid["valid"] = uid.valid;
        juid["revoked"] = uid.revoked;
        add_json_signatures(juid, uid.signatures);
        jkey["userids"].push_back(juid);
    }
    add_json_signatures(jkey, key.signatures);
    jkey["subkeys"] = nlohmann::ordered_json::array();
    return jkey;
}

} // namespace

bool
collect_key(rnp_ffi_t ffi, rnp_key_handle_t key, bool with_sigs, KeyInfo &info)
{
    info = KeyInfo();
    bool secret = false;
    bool primary = false;
    if (rnp_key_have_secret(key, &secret) || rnp_key_is_primary(key, &primary)) {
        return false;
    }
    info.has_secret = secret;
    info.is_primary = primary;

    if (!key_get_string(key, rnp_key_get_fprint, info.fingerprint) ||
        info.fingerprint.empty()) {
        return false;
    }
    (void) key_get_string(key, rnp_key_get_keyid, info.keyid);
    (void) key_get_string(key, rnp_key_get_alg, info.algorithm);
    (void) key_get_uint32(key, rnp_key_get_version, info.version);

    uint32_t bits = 0;
    if (key_get_uint32(key, rnp_key_get_bits, bits) && bits) {
        info.has_bits = true;
        info.bits = bits;
    }
    std::string curve;
    if (key_get_string(key, rnp_key_get_curve, curve) && !curve.empty()) {
        info.has_curve = true;
        info.curve = curve;
    }
    (void) key_get_uint32(key, rnp_key_get_creation, info.creation);
    (void) key_get_uint32(key, rnp_key_get_expiration, info.expiration);
    (void) key_get_uint32(key, rnp_key_get_key_flags, info.key_flags);

    bool flag = false;
    if (!rnp_key_is_valid(key, &flag)) {
        info.valid = flag;
    }
    flag = false;
    if (!rnp_key_is_expired(key, &flag)) {
        info.expired = flag;
    }
    flag = false;
    if (!rnp_key_is_revoked(key, &flag)) {
        info.revoked = flag;
    }
    collect_usage(key, info);
    if (info.revoked) {
        std::string reason;
        if (key_get_string(key, rnp_key_get_revocation_reason, reason)) {
            info.revocation_reason = reason;
        }
    }
    collect_revokers(key, info.revokers);
    if (with_sigs) {
        collect_key_signatures(ffi, key, info.signatures);
    }
    collect_userids(ffi, key, with_sigs, info.userids);
    return true;
}

std::vector<Entry>
build_entries(rnp_ffi_t ffi, const std::vector<rnp_key_handle_t> &keys, bool with_sigs)
{
    std::vector<Entry> entries;
    for (auto handle : keys) {
        KeyInfo info;
        bool    ok = collect_key(ffi, handle, with_sigs, info);
        if (ok && !info.is_primary) {
            std::string primary_fp = primary_fingerprint(handle);
            if (!primary_fp.empty() && !entries.empty() && !entries.back().error &&
                str_case_eq(primary_fp, entries.back().key.fingerprint)) {
                entries.back().subkeys.push_back(std::move(info));
                continue;
            }
        }
        Entry entry;
        entry.error = !ok;
        if (ok) {
            entry.key = std::move(info);
        }
        entries.push_back(std::move(entry));
    }
    return entries;
}

std::string
render_key_gpg(const KeyInfo &key, bool show_secret)
{
    std::string header;
    if (show_secret && key.has_secret) {
        header = key.is_primary ? "sec" : "ssb";
    } else {
        header = key.is_primary ? "pub" : "sub";
    }
    std::string out;
    if (key.is_primary) {
        out += "\n";
    }
    out += header;
    out += "   ";
    out += std::to_string(key.bits);
    out += "/";
    out += normalize_algorithm(key.algorithm.c_str());
    out += " ";
    out += lowercase_string(key.keyid);
    out += " ";
    out += format_date(key.creation);
    if (key.valid || key.expired || key.revoked) {
        out += " [" + key.usage_string() + "]";
    } else {
        out += " [INVALID]";
    }
    if (key.expiration) {
        out += " [";
        out += key.expired ? "EXPIRED " : "EXPIRES ";
        out += format_date(key.creation + key.expiration);
        out += "]";
    }
    if (key.revoked) {
        out += " [REVOKED]";
    }
    out += "\n      ";
    out += lowercase_string(key.fingerprint);
    out += "\n";
    for (const auto &revoker : key.revokers) {
        out += "revoker       ";
        out += lowercase_string(revoker);
        out += "\n";
    }
    for (const auto &sig : key.signatures) {
        out += render_sig_gpg(sig);
    }
    for (const auto &uid : key.userids) {
        out += "uid           ";
        out += cli_rnp_escape_string(uid.userid);
        if (uid.revoked) {
            out += " [REVOKED]";
        } else if (!uid.valid) {
            out += " [INVALID]";
        }
        out += "\n";
        for (const auto &sig : uid.signatures) {
            out += render_sig_gpg(sig);
        }
    }
    return out;
}

std::string
render_gpg(const std::vector<Entry> &entries, bool show_secret)
{
    std::string out;
    for (const auto &entry : entries) {
        if (entry.error) {
            out += "Key error.\n";
            continue;
        }
        out += render_key_gpg(entry.key, show_secret);
        for (const auto &sub : entry.subkeys) {
            out += render_key_gpg(sub, show_secret);
        }
    }
    return out;
}

std::string
render_pretty(const std::vector<Entry> &entries, bool show_secret)
{
    const size_t label_width = strlen("fingerprint");
    size_t       alg_width = 0;
    size_t       flags_width = 0;
    auto         measure = [&](const KeyInfo &key) {
        alg_width = std::max(alg_width, pretty_algorithm(key).size());
        flags_width = std::max(flags_width, pretty_flags(key).size());
    };
    for (const auto &entry : entries) {
        if (entry.error) {
            continue;
        }
        measure(entry.key);
        for (const auto &sub : entry.subkeys) {
            measure(sub);
        }
    }

    std::string out;
    auto        label = [&](const char *name) {
        return std::string("      ") + pad_column(name, label_width) + "  ";
    };
    auto emit_key = [&](const KeyInfo &key) {
        out += pad_column(pretty_kind(key, show_secret), 3);
        out += "  ";
        out += pad_column(pretty_algorithm(key), alg_width);
        out += "  ";
        out += pad_column(pretty_flags(key), flags_width);
        out += "  created ";
        out += format_date(key.creation);
        if (key.expiration) {
            out += key.expired ? ", expired " : ", expires ";
            out += format_date(key.creation + key.expiration);
        }
        if (key.revoked) {
            out += ", revoked";
        }
        out += "\n";
        out += label("fingerprint");
        out += group_fingerprint(key.fingerprint);
        out += "\n";
        for (const auto &revoker : key.revokers) {
            out += label("revoker");
            out += group_fingerprint(revoker);
            out += "\n";
        }
        for (const auto &sig : key.signatures) {
            out += label("sig");
            out += pretty_sig_text(sig);
            out += "\n";
        }
        for (const auto &uid : key.userids) {
            out += label("uid");
            out += cli_rnp_escape_string(uid.userid);
            if (uid.revoked) {
                out += " [REVOKED]";
            } else if (!uid.valid) {
                out += " [INVALID]";
            }
            out += "\n";
            for (const auto &sig : uid.signatures) {
                out += label("sig");
                out += pretty_sig_text(sig);
                out += "\n";
            }
        }
    };

    for (const auto &entry : entries) {
        out += "\n";
        if (entry.error) {
            out += "Key error.\n";
            continue;
        }
        emit_key(entry.key);
        for (const auto &sub : entry.subkeys) {
            emit_key(sub);
        }
    }
    return out;
}

std::string
render_json(const std::vector<Entry> &entries)
{
    nlohmann::ordered_json root;
    root["schema_version"] = 1;
    root["keys"] = nlohmann::ordered_json::array();
    size_t total = 0;
    size_t primaries = 0;
    size_t subkeys = 0;
    for (const auto &entry : entries) {
        if (entry.error) {
            continue;
        }
        nlohmann::ordered_json jkey = key_to_json(entry.key);
        total++;
        if (entry.key.is_primary) {
            primaries++;
        } else {
            subkeys++;
        }
        for (const auto &sub : entry.subkeys) {
            jkey["subkeys"].push_back(key_to_json(sub));
            total++;
            subkeys++;
        }
        root["keys"].push_back(jkey);
    }
    nlohmann::ordered_json summary;
    summary["keys"] = total;
    summary["primary_keys"] = primaries;
    summary["subkeys"] = subkeys;
    root["summary"] = summary;
    return root.dump(2, ' ', false, nlohmann::ordered_json::error_handler_t::replace) + "\n";
}

void
print_key_info(FILE *fp, rnp_ffi_t ffi, rnp_key_handle_t key, bool psecret, bool psigs)
{
    KeyInfo info;
    if (!collect_key(ffi, key, psigs, info)) {
        fprintf(fp, "Key error.\n");
        return;
    }
    std::string out = render_key_gpg(info, psecret);
    (void) fwrite(out.data(), 1, out.size(), fp);
}

} // namespace listing
} // namespace rnp
