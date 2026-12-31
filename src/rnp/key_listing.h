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

#ifndef RNP_KEY_LISTING_H_
#define RNP_KEY_LISTING_H_

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>
#include <vector>

#include "rnp/rnp.h"

namespace rnp {
namespace listing {

/** Output format selected for rnpkeys --list-keys. */
enum class Format { Pretty, Gpg, Json };

/** Parse a --list-keys format name; an empty or unknown name selects Pretty. */
Format format_from_name(const std::string &name);

/** One signature shown for a key or a user id. */
struct SignatureInfo {
    std::string keyid;
    std::string signer_fingerprint;
    std::string signer_userid;
    uint32_t    creation = 0;
    /* One of "valid", "expired", "invalid" or "unverified". */
    std::string status;
};

/** One User ID of a key. */
struct UserIdInfo {
    std::string                userid;
    bool                       primary = false;
    bool                       valid = false;
    bool                       revoked = false;
    std::vector<SignatureInfo> signatures;
};

/** Everything the listing renderers need about one key or subkey. */
struct KeyInfo {
    bool        is_primary = false;
    bool        has_secret = false;
    std::string fingerprint;
    std::string keyid;
    /* Algorithm name as reported by rnp_key_get_alg(). */
    std::string algorithm;
    uint32_t    version = 0;
    bool        has_bits = false;
    uint32_t    bits = 0;
    bool        has_curve = false;
    std::string curve;
    uint32_t    creation = 0;
    /* Expiration in seconds after creation; 0 means no expiration. */
    uint32_t                   expiration = 0;
    uint32_t                   key_flags = 0;
    bool                       valid = false;
    bool                       expired = false;
    bool                       revoked = false;
    bool                       allow_encrypt = false;
    bool                       allow_sign = false;
    bool                       allow_certify = false;
    bool                       allow_authenticate = false;
    std::string                revocation_reason;
    std::vector<std::string>   revokers;
    std::vector<UserIdInfo>    userids;
    std::vector<SignatureInfo> signatures;

    /* Key usage flags in the historical "ESCA" order. */
    std::string usage_string() const;
};

/** A top-level listing item: a primary key together with its subkeys.  An
 *  orphan subkey (whose primary key is not in the keyring) has is_primary
 *  false and no subkeys. */
struct Entry {
    bool                 error = false;
    KeyInfo              key;
    std::vector<KeyInfo> subkeys;
};

/** Collect the display information for a single key handle.  Returns false
 *  when the handle cannot be inspected (the legacy renderer prints "Key
 *  error." in that case). */
bool collect_key(rnp_ffi_t ffi, rnp_key_handle_t key, bool with_sigs, KeyInfo &info);

/** Build listing entries from handles returned by cli_rnp_t::keys_matching().
 *  Handles must be freed by the caller after this call. */
std::vector<Entry> build_entries(rnp_ffi_t                            ffi,
                                 const std::vector<rnp_key_handle_t> &keys,
                                 bool                                 with_sigs);

/** Legacy GnuPG-like rendering of one key (leading blank line for primaries).
 *  show_secret selects sec/ssb labels over pub/sub. */
std::string render_key_gpg(const KeyInfo &key, bool show_secret);

/** Legacy GnuPG-like rendering of all entries. */
std::string render_gpg(const std::vector<Entry> &entries, bool show_secret);

/** Human-readable rendering of all entries. */
std::string render_pretty(const std::vector<Entry> &entries, bool show_secret);

/** Machine-readable JSON rendering of all entries (schema_version 1, see
 *  docs/key-listing-schema.json). */
std::string render_json(const std::vector<Entry> &entries);

/** Print one key in the legacy format; entry point for cli_rnp_print_key_info. */
void print_key_info(FILE *fp, rnp_ffi_t ffi, rnp_key_handle_t key, bool psecret, bool psigs);

/** CLI display name for an algorithm ("EdDSA", "ElGamal", ...). */
const char *normalize_algorithm(const char *alg);

/** Lowercase hex fingerprint grouped in four-character words. */
std::string group_fingerprint(const std::string &fingerprint);

/** Format a Unix timestamp as YYYY-MM-DD in UTC (with the CLI y2k38 marker). */
std::string format_date(time_t when);

/** Lowercase ASCII string helper. */
std::string lowercase_string(const std::string &src);

} // namespace listing
} // namespace rnp

#endif /* RNP_KEY_LISTING_H_ */
