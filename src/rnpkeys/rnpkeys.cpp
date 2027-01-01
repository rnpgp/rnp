/*
 * Copyright (c) 2017-2026, Ribose Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/* Command line program to perform rnp operations */

#ifdef _MSC_VER
#include "uniwin.h"
#endif
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include "cli/cli_options.h"
#include "rnpkeys.h"
#include "../rnp/key_listing.h"
#include "defaults.h"
#include "str-utils.h"
#include <set>
#include <string>
#include <vector>

/* list keys */
static bool
print_keys_info(cli_rnp_t *rnp, FILE *fp, const char *filter)
{
    bool psecret = rnp->cfg().get_bool(CFG_SECRET);
    bool psigs = rnp->cfg().get_bool(CFG_WITH_SIGS);
    int  flags = CLI_SEARCH_SUBKEYS_AFTER | (psecret ? CLI_SEARCH_SECRET : 0);
    std::vector<rnp_key_handle_t> keys;
    rnp::listing::Format          format =
      rnp::listing::format_from_name(rnp->cfg().get_str(CFG_LIST_FORMAT));

    if (!rnp->keys_matching(keys, filter ? filter : "", flags)) {
        clear_key_handles(keys);
        if (format == rnp::listing::Format::Json) {
            std::vector<rnp::listing::Entry> empty;
            std::string                      out = rnp::listing::render_json(empty);
            (void) fwrite(out.data(), 1, out.size(), fp);
        } else {
            fprintf(fp, "Key(s) not found.\n");
        }
        return false;
    }
    size_t                           count = keys.size();
    std::vector<rnp::listing::Entry> entries =
      rnp::listing::build_entries(rnp->ffi, keys, psigs);
    clear_key_handles(keys);

    if (format == rnp::listing::Format::Json) {
        std::string out = rnp::listing::render_json(entries);
        (void) fwrite(out.data(), 1, out.size(), fp);
        return true;
    }

    const char *plural = count == 1 ? "" : "s";
    fprintf(fp, "%zu key%s found\n", count, plural);
    std::string out = format == rnp::listing::Format::Gpg ?
                        rnp::listing::render_gpg(entries, psecret) :
                        rnp::listing::render_pretty(entries, psecret);
    (void) fwrite(out.data(), 1, out.size(), fp);
    fprintf(fp, "\n");
    return true;
}

/* Under --verbose, report which key rnpkeys is about to process, so a failure in the
 * middle of a multi-key import can be traced to the specific key (see issue #1146). */
static void
verbose_processing_key(const rnp_cfg &cfg, size_t keynum, const std::string &inname)
{
    if (!cfg.get_bool(CFG_VERBOSE)) {
        return;
    }
    ERR_MSG("Processing key %zu from '%s'.", keynum, inname.c_str());
}

/* Under --verbose, report at which key the import stopped, naming the last key which was
 * processed successfully. */
static void
verbose_stopped_at_key(const rnp_cfg &    cfg,
                       size_t             keynum,
                       const std::string &inname,
                       const std::string &prev_fprint)
{
    if (!cfg.get_bool(CFG_VERBOSE)) {
        return;
    }
    if (prev_fprint.empty()) {
        ERR_MSG("Stopped at key %zu from '%s', no keys were processed before it.",
                keynum,
                inname.c_str());
    } else {
        ERR_MSG("Stopped at key %zu from '%s', which follows the key with fingerprint %s.",
                keynum,
                inname.c_str(),
                prev_fprint.c_str());
    }
}

static bool
import_keys(cli_rnp_t *rnp, rnp_input_t input, const std::string &inname)
{
    std::set<std::string> new_pub_keys;
    std::set<std::string> new_sec_keys;
    std::set<std::string> updated_keys;
    bool                  res = false;
    bool                  updated = false;
    size_t                unchanged_keys = 0;
    size_t                processed_keys = 0;
    /* number of the last successfully processed key, starts from 1 */
    size_t keynum = 0;
    /* fingerprint of the last successfully processed key */
    std::string last_fprint;

    uint32_t flags = RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS |
                     RNP_LOAD_SAVE_SINGLE | RNP_LOAD_SAVE_BASE64;

    bool permissive = rnp->cfg().get_bool(CFG_PERMISSIVE);
    if (permissive) {
        flags |= RNP_LOAD_SAVE_PERMISSIVE;
    }

    do {
        /* load keys one-by-one */
        char *       results = NULL;
        rnp_result_t ret = rnp_import_keys(rnp->ffi, input, flags, &results);
        if (ret == RNP_ERROR_EOF) {
            res = true;
            break;
        }
        if (ret && updated) {
            /* some keys were imported, but then error occurred */
            ERR_MSG("warning: not all data was processed.");
            verbose_stopped_at_key(rnp->cfg(), keynum + 1, inname, last_fprint);
            res = true;
            break;
        }
        if (ret) {
            ERR_MSG("failed to import key(s) from %s, stopping.", inname.c_str());
            verbose_stopped_at_key(rnp->cfg(), keynum + 1, inname, last_fprint);
            break;
        }
        /* the key is announced only once it is imported: the attempt which hits the end
         * of the input does not correspond to a key */
        verbose_processing_key(rnp->cfg(), ++keynum, inname);

        // print information about imported key(s)
        nlohmann::ordered_json jso;
        try {
            jso = nlohmann::ordered_json::parse(results);
        } catch (const nlohmann::ordered_json::parse_error &) {
            rnp_buffer_destroy(results);
            ERR_MSG("invalid key import resulting JSON");
            break;
        }
        rnp_buffer_destroy(results);
        if (!jso.is_object() || !jso.contains("keys") || !jso["keys"].is_array()) {
            ERR_MSG("invalid key import JSON contents");
            break;
        }
        processed_keys += jso["keys"].size();
        for (auto &keyinfo : jso["keys"]) {
            rnp_key_handle_t key = NULL;
            std::string      pub_status = keyinfo.value("public", "");
            std::string      sec_status = keyinfo.value("secret", "");
            const char *     fphex =
              keyinfo.contains("fingerprint") && keyinfo["fingerprint"].is_string() ?
                     keyinfo["fingerprint"].get_ptr<const std::string *>()->c_str() :
                     nullptr;
            if (fphex) {
                last_fprint = fphex;
            }

            if (pub_status == "new") {
                new_pub_keys.insert(fphex);
                updated = true;
            }
            if (sec_status == "new") {
                new_sec_keys.insert(fphex);
                updated = true;
            }
            if (pub_status == "updated" || sec_status == "updated") {
                updated_keys.insert(fphex);
                updated = true;
            }
            if (pub_status == "unchanged" || sec_status == "unchanged") {
                if (!new_pub_keys.count(fphex) && !new_sec_keys.count(fphex) &&
                    !updated_keys.count(fphex)) {
                    unchanged_keys++;
                    continue;
                }
            }
            if (rnp_locate_key(rnp->ffi, "fingerprint", fphex, &key) || !key) {
                ERR_MSG("failed to locate key with fingerprint %s", fphex);
                continue;
            }
            cli_rnp_print_key_info(stdout, rnp->ffi, key, true, false);
            rnp_key_handle_destroy(key);
        }
    } while (1);

    // print statistics
    ERR_MSG("Import finished: %zu key%s processed, %zu new public keys, %zu new secret keys, "
            "%zu updated, %zu unchanged.",
            processed_keys,
            (processed_keys != 1) ? "s" : "",
            new_pub_keys.size(),
            new_sec_keys.size(),
            updated_keys.size(),
            unchanged_keys);

    if (updated) {
        // set default key if we didn't have one
        if (rnp->defkey().empty()) {
            rnp->set_defkey();
        }

        // save public and secret keyrings
        if (!cli_rnp_save_keyrings(rnp)) {
            ERR_MSG("failed to save keyrings");
            /* keys were imported to the memory only, so the operation is failed */
            res = false;
        }
    }
    return res;
}

static bool
import_sigs(cli_rnp_t *rnp, rnp_input_t input, const std::string &inname)
{
    bool                    res = false;
    char *                  results = NULL;
    nlohmann::ordered_json  jso;
    nlohmann::ordered_json *sigs = nullptr;
    int                     unknown_sigs = 0;
    int                     new_sigs = 0;
    int                     old_sigs = 0;

    if (rnp_import_signatures(rnp->ffi, input, 0, &results)) {
        ERR_MSG("Failed to import signatures from %s", inname.c_str());
        goto done;
    }
    // print information about imported signature(s)
    try {
        jso = nlohmann::ordered_json::parse(results);
    } catch (const nlohmann::ordered_json::parse_error &) {
        ERR_MSG("Invalid signature import result");
        goto done;
    }
    if (!jso.is_object() || !jso.contains("sigs") || !jso["sigs"].is_array()) {
        ERR_MSG("Invalid signature import result");
        goto done;
    }
    sigs = &jso["sigs"];

    for (auto &siginfo : *sigs) {
        std::string pub_status = siginfo.value("public", "unknown");
        std::string sec_status = siginfo.value("secret", "unknown");

        if ((pub_status == "new") || (sec_status == "new")) {
            new_sigs++;
        } else if ((pub_status == "unchanged") || (sec_status == "unchanged")) {
            old_sigs++;
        } else {
            unknown_sigs++;
        }
    }

    // print status information
    ERR_MSG("Import finished: %d new signature%s, %d unchanged, %d unknown.",
            new_sigs,
            (new_sigs != 1) ? "s" : "",
            old_sigs,
            unknown_sigs);

    // save public and secret keyrings
    if ((new_sigs > 0) && !cli_rnp_save_keyrings(rnp)) {
        ERR_MSG("Failed to save keyrings");
        goto done;
    }
    res = true;
done:
    rnp_buffer_destroy(results);
    return res;
}

static bool
import(cli_rnp_t *rnp, const std::string &spec, int cmd)
{
    if (spec.empty()) {
        ERR_MSG("Import path isn't specified");
        return false;
    }
    rnp_input_t input = cli_rnp_input_from_specifier(*rnp, spec, NULL);
    if (!input) {
        ERR_MSG("Failed to create input for %s", spec.c_str());
        return false;
    }
    if (cmd == CMD_IMPORT) {
        char *contents = NULL;
        if (rnp_guess_contents(input, &contents)) {
            ERR_MSG("Warning! Failed to guess content type to import. Assuming keys.");
        }
        cmd = (contents && !strcmp(contents, "signature")) ? CMD_IMPORT_SIGS : CMD_IMPORT_KEYS;
        rnp_buffer_destroy(contents);
    }

    if (rnp->cfg().get_bool(CFG_VERBOSE)) {
        ERR_MSG("Importing %s from '%s'.",
                (cmd == CMD_IMPORT_SIGS) ? "signatures" : "keys",
                spec.c_str());
    }

    bool res = false;
    switch (cmd) {
    case CMD_IMPORT_KEYS:
        res = import_keys(rnp, input, spec);
        break;
    case CMD_IMPORT_SIGS:
        res = import_sigs(rnp, input, spec);
        break;
    default:
        ERR_MSG("Unexpected command: %d", cmd);
    }
    rnp_input_destroy(input);
    return res;
}

#if defined(ENABLE_PQC) && defined(ENABLE_CRYPTO_REFRESH)

static bool
migrate_key_fprint(rnp_key_handle_t key, std::string &fpr)
{
    char *raw = NULL;
    if (rnp_key_get_fprint(key, &raw) || !raw) {
        return false;
    }
    fpr = raw;
    rnp_buffer_destroy(raw);
    return true;
}

static std::string
migrate_key_label(rnp_key_handle_t key)
{
    std::string fpr;
    if (!migrate_key_fprint(key, fpr)) {
        fpr = "?";
    }
    std::string label = "key " + fpr;
    char *      uid = NULL;
    if (!rnp_key_get_primary_uid(key, &uid) && uid) {
        label += " \"" + rnp::escape_terminal_text(std::string(uid)) + "\"";
    }
    rnp_buffer_destroy(uid);
    return label;
}

struct migrate_uid_info {
    std::string text;
    size_t      raw_index{};
    bool        primary{};
    bool        valid{};
};

static bool
migrate_collect_uids(rnp_key_handle_t key, std::vector<migrate_uid_info> &uids)
{
    size_t count = 0;
    if (rnp_key_get_uid_count(key, &count)) {
        return false;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_uid_handle_t uid = NULL;
        if (rnp_key_get_uid_handle_at(key, idx, &uid) || !uid) {
            return false;
        }
        uint32_t type = 0;
        void *   data = NULL;
        size_t   size = 0;
        bool     primary = false;
        bool     valid = false;
        if (!rnp_uid_get_type(uid, &type) && (type == RNP_USER_ID) &&
            !rnp_uid_get_data(uid, &data, &size)) {
            migrate_uid_info info;
            if (data && size) {
                info.text.assign(static_cast<const char *>(data), size);
            }
            info.raw_index = idx;
            if (!rnp_uid_is_primary(uid, &primary)) {
                info.primary = primary;
            }
            if (!rnp_uid_is_valid(uid, &valid)) {
                info.valid = valid;
            }
            if (!info.text.empty()) {
                uids.push_back(info);
            }
        }
        rnp_buffer_destroy(data);
        rnp_uid_handle_destroy(uid);
    }
    return true;
}

static size_t
migrate_primary_uid_index(const std::vector<migrate_uid_info> &uids)
{
    for (size_t i = 0; i < uids.size(); i++) {
        if (uids[i].primary) {
            return i;
        }
    }
    for (size_t i = 0; i < uids.size(); i++) {
        if (uids[i].valid) {
            return i;
        }
    }
    return 0;
}

static bool
migrate_find_subkey(rnp_key_handle_t primary,
                    const char *     alg,
                    const char *     usage,
                    std::string &    found_fpr)
{
    size_t count = 0;
    if (rnp_key_get_subkey_count(primary, &count)) {
        return false;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_key_handle_t sub = NULL;
        if (rnp_key_get_subkey_at(primary, idx, &sub) || !sub) {
            continue;
        }
        bool  match = false;
        char *subalg = NULL;
        bool  revoked = false;
        bool  expired = false;
        bool  allowed = false;
        if (!rnp_key_is_revoked(sub, &revoked) && !revoked &&
            !rnp_key_is_expired(sub, &expired) && !expired && !rnp_key_get_alg(sub, &subalg) &&
            subalg && !strcmp(subalg, alg) && !rnp_key_allows_usage(sub, usage, &allowed) &&
            allowed) {
            match = migrate_key_fprint(sub, found_fpr);
        }
        rnp_buffer_destroy(subalg);
        rnp_key_handle_destroy(sub);
        if (match) {
            return true;
        }
    }
    return false;
}

static bool
migrate_primary_is_pqc_signer(rnp_key_handle_t primary)
{
    char *alg = NULL;
    bool  allowed = false;
    bool  match = false;
    if (!rnp_key_get_alg(primary, &alg) && alg &&
        !strcmp(alg, RNP_ALGNAME_DILITHIUM3_ED25519) &&
        !rnp_key_allows_usage(primary, "sign", &allowed) && allowed) {
        match = true;
    }
    rnp_buffer_destroy(alg);
    return match;
}

static bool
migrate_has_password_source(cli_rnp_t *rnp)
{
    return rnp->cfg().has(CFG_PASSWD) || (rnp->cfg().get_int(CFG_PASSFD, -1) >= 0);
}

static bool
migrate_confirm(cli_rnp_t *rnp, const std::string &prompt)
{
    char reply[10] = {0};
    fprintf(rnp->userio_out, "%s (y/N) ", prompt.c_str());
    fflush(rnp->userio_out);
    if (!fgets(reply, sizeof(reply), rnp->userio_in)) {
        return false;
    }
    rnp::strip_eol(reply);
    return (strlen(reply) > 0) && (toupper((unsigned char) reply[0]) == 'Y');
}

static bool
migrate_request_password(cli_rnp_t *rnp, rnp_key_handle_t key, std::string &password)
{
    char *raw = NULL;
    if (rnp_request_password(rnp->ffi, key, "migrate", &raw) || !raw) {
        ERR_MSG("Failed to obtain password for key.");
        return false;
    }
    password = raw;
    rnp_buffer_clear(raw, strlen(raw) + 1);
    rnp_buffer_destroy(raw);
    return true;
}

/* Quote a value for a POSIX shell command line shown to the user. */
static std::string
shell_quote(const std::string &value)
{
    std::string out = "'";
    for (char c : value) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out += c;
        }
    }
    out += "'";
    return out;
}

static std::string
migrate_export_command(cli_rnp_t *rnp, const std::string &fpr)
{
    std::string cmd = "rnpkeys";
    if (rnp->cfg().has(CFG_HOMEDIR)) {
        cmd += " --homedir " + shell_quote(rnp->cfg().get_str(CFG_HOMEDIR));
    }
    cmd += " --export-key " + fpr;
    return cmd;
}

static bool
migrate_generate_subkey(cli_rnp_t *        rnp,
                        rnp_key_handle_t   primary,
                        const char *       alg,
                        const char *       usage,
                        uint32_t           expiration,
                        bool               protect,
                        const std::string &password,
                        rnp_key_handle_t & subkey)
{
    rnp_op_generate_t op = NULL;
    if (rnp_op_generate_subkey_create(&op, rnp->ffi, primary, alg)) {
        ERR_MSG("Failed to initialize generation of the %s subkey.", alg);
        return false;
    }
    bool ok = false;
    do {
        if (rnp_op_generate_add_usage(op, usage)) {
            ERR_MSG("Failed to set usage of the %s subkey.", alg);
            break;
        }
        if (rnp_op_generate_set_expiration(op, expiration)) {
            ERR_MSG("Failed to set expiration of the %s subkey.", alg);
            break;
        }
        if (protect && rnp_op_generate_set_protection_password(op, password.c_str())) {
            ERR_MSG("Failed to set protection password of the %s subkey.", alg);
            break;
        }
        if (rnp_op_generate_execute(op)) {
            ERR_MSG("Failed to generate the %s subkey.", alg);
            break;
        }
        if (rnp_op_generate_get_key(op, &subkey)) {
            ERR_MSG("Failed to get the generated %s subkey.", alg);
            break;
        }
        ok = true;
    } while (0);
    rnp_op_generate_destroy(op);
    return ok;
}

static void
migrate_remove_key(rnp_key_handle_t key)
{
    if (key) {
        rnp_key_remove(key,
                       RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET | RNP_KEY_REMOVE_SUBKEYS);
    }
}

static void
migrate_remove_subkey(rnp_key_handle_t key)
{
    if (key) {
        rnp_key_remove(key, RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET);
    }
}

static bool
migrate_cross_sign(rnp_key_handle_t old_key, size_t old_uid_index, rnp_key_handle_t new_key)
{
    rnp_uid_handle_t       old_uid = NULL;
    rnp_uid_handle_t       new_uid = NULL;
    rnp_signature_handle_t sig = NULL;
    bool                   ok = false;

    if (rnp_key_get_uid_handle_at(new_key, 0, &new_uid) || !new_uid) {
        ERR_MSG("Failed to get the successor key user ID.");
        goto done;
    }
    if (rnp_key_get_uid_handle_at(old_key, old_uid_index, &old_uid) || !old_uid) {
        ERR_MSG("Failed to get the current key user ID.");
        goto done;
    }
    if (rnp_key_certification_create(old_key, new_uid, RNP_CERTIFICATION_GENERIC, &sig)) {
        ERR_MSG("Failed to create the successor key certification.");
        goto done;
    }
    if (rnp_key_signature_sign(sig)) {
        ERR_MSG("Failed to sign the successor key certification.");
        goto done;
    }
    rnp_signature_handle_destroy(sig);
    sig = NULL;
    if (rnp_key_certification_create(new_key, old_uid, RNP_CERTIFICATION_GENERIC, &sig)) {
        ERR_MSG("Failed to create the current key certification.");
        goto done;
    }
    if (rnp_key_signature_sign(sig)) {
        ERR_MSG("Failed to sign the current key certification.");
        goto done;
    }
    ok = true;
done:
    rnp_signature_handle_destroy(sig);
    rnp_uid_handle_destroy(new_uid);
    rnp_uid_handle_destroy(old_uid);
    return ok;
}

static bool
migrate_is_certification_type(const char *type)
{
    return type && (!strcmp(type, "certification (generic)") ||
                    !strcmp(type, "certification (persona)") ||
                    !strcmp(type, "certification (casual)") ||
                    !strcmp(type, "certification (positive)"));
}

static bool
migrate_uid_has_signer(rnp_key_handle_t key, size_t uid_index, const std::string &issuer_fpr)
{
    rnp_uid_handle_t uid = NULL;
    if (rnp_key_get_uid_handle_at(key, uid_index, &uid) || !uid) {
        return false;
    }
    bool   found = false;
    size_t count = 0;
    if (!rnp_uid_get_signature_count(uid, &count)) {
        for (size_t idx = 0; (idx < count) && !found; idx++) {
            rnp_signature_handle_t sig = NULL;
            if (rnp_uid_get_signature_at(uid, idx, &sig) || !sig) {
                continue;
            }
            /* The issuer fingerprint is an unauthenticated subpacket: only a
             * cryptographically valid certification made by the expected key
             * proves that the cross-certification exists. */
            char *type = NULL;
            bool  certification =
              !rnp_signature_get_type(sig, &type) && migrate_is_certification_type(type);
            rnp_buffer_destroy(type);
            if (certification && (rnp_signature_is_valid(sig, 0) == RNP_SUCCESS)) {
                rnp_key_handle_t signer = NULL;
                char *           fpr = NULL;
                if (!rnp_signature_get_signer(sig, &signer) && signer &&
                    !rnp_key_get_fprint(signer, &fpr) && fpr && (issuer_fpr == fpr)) {
                    found = true;
                }
                rnp_buffer_destroy(fpr);
                rnp_key_handle_destroy(signer);
            }
            rnp_signature_handle_destroy(sig);
        }
    }
    rnp_uid_handle_destroy(uid);
    return found;
}

static bool
migrate_find_successor(cli_rnp_t *      rnp,
                       rnp_key_handle_t old_key,
                       size_t           old_uid_index,
                       std::string &    successor_fpr)
{
    std::string old_fpr;
    if (!migrate_key_fprint(old_key, old_fpr)) {
        return false;
    }
    std::vector<rnp_key_handle_t> keys;
    if (!rnp->keys_matching(keys, "", 0)) {
        return false;
    }
    bool found = false;
    for (auto cand : keys) {
        uint32_t    version = 0;
        std::string cand_fpr;
        if (rnp_key_get_version(cand, &version) || (version != 6) ||
            !migrate_key_fprint(cand, cand_fpr) || (cand_fpr == old_fpr)) {
            continue;
        }
        if (migrate_uid_has_signer(old_key, old_uid_index, cand_fpr) &&
            migrate_uid_has_signer(cand, 0, old_fpr)) {
            successor_fpr = cand_fpr;
            found = true;
            break;
        }
    }
    clear_key_handles(keys);
    return found;
}

static bool
migrate_v6_key(cli_rnp_t *rnp, rnp_key_handle_t key, bool dry_run, bool batch)
{
    std::string sign_fpr;
    std::string enc_fpr;
    bool        sign_is_primary = false;
    bool        have_sign =
      migrate_find_subkey(key, RNP_ALGNAME_DILITHIUM3_ED25519, "sign", sign_fpr);
    if (!have_sign && migrate_primary_is_pqc_signer(key)) {
        sign_is_primary = migrate_key_fprint(key, sign_fpr);
        have_sign = sign_is_primary;
    }
    bool have_enc = migrate_find_subkey(key, RNP_ALGNAME_KYBER768_X25519, "encrypt", enc_fpr);

    if (have_sign && have_enc) {
        fprintf(stdout,
                "  skipped: already has ML-DSA-65+ED25519 signing %s %s and "
                "ML-KEM-768+X25519 encryption subkey %s\n",
                sign_is_primary ? "key" : "subkey",
                sign_fpr.c_str(),
                enc_fpr.c_str());
        return true;
    }
    if (dry_run) {
        if (!have_sign) {
            fprintf(stdout, "  would add ML-DSA-65+ED25519 signing subkey\n");
        } else {
            fprintf(stdout,
                    "  already has ML-DSA-65+ED25519 signing %s %s\n",
                    sign_is_primary ? "key" : "subkey",
                    sign_fpr.c_str());
        }
        if (!have_enc) {
            fprintf(stdout, "  would add ML-KEM-768+X25519 encryption subkey\n");
        } else {
            fprintf(stdout,
                    "  already has ML-KEM-768+X25519 encryption subkey %s\n",
                    enc_fpr.c_str());
        }
        return true;
    }

    bool protected_key = false;
    if (rnp_key_is_protected(key, &protected_key)) {
        ERR_MSG("Failed to get key protection status.");
        return false;
    }
    if (protected_key && batch && !migrate_has_password_source(rnp)) {
        fprintf(stdout,
                "  skipped: protected key requires --password or --pass-fd in batch mode\n");
        return true;
    }
    if (!batch &&
        !migrate_confirm(rnp, "Migrate " + migrate_key_label(key) + " to post-quantum?")) {
        fprintf(stdout, "  skipped: migration declined\n");
        return true;
    }
    std::string password;
    if (protected_key) {
        if (!migrate_request_password(rnp, key, password)) {
            return false;
        }
        if (rnp_key_unlock(key, password.c_str())) {
            ERR_MSG("Failed to unlock the secret key; is the password correct?");
            return false;
        }
    }
    uint32_t expiration = 0;
    if (rnp_key_get_expiration(key, &expiration)) {
        expiration = 0;
    }
    std::vector<rnp_key_handle_t> created;
    bool                          ok = true;
    if (!have_sign) {
        rnp_key_handle_t sub = NULL;
        if (!migrate_generate_subkey(rnp,
                                     key,
                                     RNP_ALGNAME_DILITHIUM3_ED25519,
                                     "sign",
                                     expiration,
                                     protected_key,
                                     password,
                                     sub)) {
            ok = false;
        } else {
            std::string fpr;
            migrate_key_fprint(sub, fpr);
            fprintf(stdout, "  added ML-DSA-65+ED25519 signing subkey %s\n", fpr.c_str());
            created.push_back(sub);
        }
    } else {
        fprintf(stdout,
                "  already has ML-DSA-65+ED25519 signing %s %s\n",
                sign_is_primary ? "key" : "subkey",
                sign_fpr.c_str());
    }
    if (ok && !have_enc) {
        rnp_key_handle_t sub = NULL;
        if (!migrate_generate_subkey(rnp,
                                     key,
                                     RNP_ALGNAME_KYBER768_X25519,
                                     "encrypt",
                                     expiration,
                                     protected_key,
                                     password,
                                     sub)) {
            ok = false;
        } else {
            std::string fpr;
            migrate_key_fprint(sub, fpr);
            fprintf(stdout, "  added ML-KEM-768+X25519 encryption subkey %s\n", fpr.c_str());
            created.push_back(sub);
        }
    } else if (ok) {
        fprintf(
          stdout, "  already has ML-KEM-768+X25519 encryption subkey %s\n", enc_fpr.c_str());
    }
    if (ok && !cli_rnp_save_keyrings(rnp)) {
        ERR_MSG("Failed to save keyrings after migration.");
        ok = false;
    }
    if (protected_key) {
        rnp_key_lock(key);
    }
    if (!ok) {
        for (auto handle : created) {
            migrate_remove_subkey(handle);
        }
    }
    for (auto handle : created) {
        rnp_key_handle_destroy(handle);
    }
    return ok;
}

static bool
migrate_v4_key(cli_rnp_t *rnp, rnp_key_handle_t key, bool dry_run, bool batch)
{
    std::vector<migrate_uid_info> uids;
    if (!migrate_collect_uids(key, uids)) {
        ERR_MSG("Failed to read the key user IDs.");
        return false;
    }
    if (uids.empty()) {
        fprintf(stdout, "  skipped: key has no user ID to transfer\n");
        return true;
    }
    size_t      primary_idx = migrate_primary_uid_index(uids);
    std::string successor_fpr;
    if (migrate_find_successor(rnp, key, uids[primary_idx].raw_index, successor_fpr)) {
        fprintf(stdout,
                "  skipped: already has cross-certified version 6 successor key %s\n",
                successor_fpr.c_str());
        return true;
    }
    uint32_t expiration = 0;
    if (rnp_key_get_expiration(key, &expiration)) {
        expiration = 0;
    }

    if (dry_run) {
        fprintf(stdout,
                "  would create a version 6 successor key (ML-DSA-65+ED25519 primary, "
                "ML-KEM-768+X25519 encryption subkey)\n");
        for (const auto &uid : uids) {
            fprintf(stdout,
                    "  would copy user ID: %s\n",
                    rnp::escape_terminal_text(uid.text).c_str());
        }
        fprintf(stdout, "  would cross-certify the current key and the successor key\n");
        fprintf(stdout, "  would print the commands to publish the new key\n");
        return true;
    }

    bool protected_key = false;
    if (rnp_key_is_protected(key, &protected_key)) {
        ERR_MSG("Failed to get key protection status.");
        return false;
    }
    if (protected_key && batch && !migrate_has_password_source(rnp)) {
        fprintf(stdout,
                "  skipped: protected key requires --password or --pass-fd in batch mode\n");
        return true;
    }
    if (!batch &&
        !migrate_confirm(rnp, "Migrate " + migrate_key_label(key) + " to post-quantum?")) {
        fprintf(stdout, "  skipped: migration declined\n");
        return true;
    }
    std::string password;
    if (protected_key) {
        if (!migrate_request_password(rnp, key, password)) {
            return false;
        }
        if (rnp_key_unlock(key, password.c_str())) {
            ERR_MSG("Failed to unlock the secret key; is the password correct?");
            return false;
        }
    }

    bool              ok = false;
    rnp_op_generate_t op = NULL;
    rnp_key_handle_t  new_key = NULL;
    rnp_key_handle_t  new_sub = NULL;
    std::string       old_fpr;
    std::string       new_fpr;
    migrate_key_fprint(key, old_fpr);

    do {
        if (rnp_op_generate_create(&op, rnp->ffi, RNP_ALGNAME_DILITHIUM3_ED25519)) {
            ERR_MSG("Failed to initialize successor key generation.");
            break;
        }
        if (rnp_op_generate_set_profile(op, "rfc9980")) {
            ERR_MSG("Failed to select the rfc9980 key generation profile.");
            break;
        }
        if (rnp_op_generate_set_userid(op, uids[primary_idx].text.c_str())) {
            ERR_MSG("Failed to set the successor key user ID.");
            break;
        }
        if (rnp_op_generate_set_expiration(op, expiration)) {
            ERR_MSG("Failed to set the successor key expiration.");
            break;
        }
        if (rnp_op_generate_add_usage(op, "certify") ||
            rnp_op_generate_add_usage(op, "sign")) {
            ERR_MSG("Failed to set the successor key usage.");
            break;
        }
        if (rnp_op_generate_execute(op) || rnp_op_generate_get_key(op, &new_key)) {
            ERR_MSG("Successor key generation failed.");
            break;
        }
        bool uids_ok = true;
        for (size_t idx = 0; idx < uids.size(); idx++) {
            if (idx == primary_idx) {
                continue;
            }
            if (rnp_key_add_uid(new_key,
                                uids[idx].text.c_str(),
                                NULL,
                                0,
                                RNP_KEY_USAGE_CERTIFY | RNP_KEY_USAGE_SIGN,
                                false)) {
                ERR_MSG("Failed to add user ID to the successor key.");
                uids_ok = false;
                break;
            }
        }
        if (!uids_ok) {
            break;
        }
        rnp_op_generate_destroy(op);
        op = NULL;
        if (rnp_op_generate_subkey_create(
              &op, rnp->ffi, new_key, RNP_ALGNAME_KYBER768_X25519)) {
            ERR_MSG("Failed to initialize successor subkey generation.");
            break;
        }
        if (rnp_op_generate_set_profile(op, "rfc9980")) {
            ERR_MSG("Failed to select the rfc9980 subkey generation profile.");
            break;
        }
        if (rnp_op_generate_set_expiration(op, expiration) ||
            rnp_op_generate_add_usage(op, "encrypt")) {
            ERR_MSG("Failed to configure the successor subkey.");
            break;
        }
        if (rnp_op_generate_execute(op) || rnp_op_generate_get_key(op, &new_sub)) {
            ERR_MSG("Successor subkey generation failed.");
            break;
        }
        if (protected_key) {
            if (rnp_key_protect(new_key, password.c_str(), NULL, NULL, NULL, 0)) {
                ERR_MSG("Failed to protect the successor key.");
                break;
            }
            if (rnp_key_protect(new_sub, password.c_str(), NULL, NULL, NULL, 0)) {
                ERR_MSG("Failed to protect the successor subkey.");
                break;
            }
            if (rnp_key_unlock(new_key, password.c_str())) {
                ERR_MSG("Failed to unlock the successor key.");
                break;
            }
        }
        if (!migrate_key_fprint(new_key, new_fpr)) {
            ERR_MSG("Failed to get the successor key fingerprint.");
            break;
        }
        if (!migrate_cross_sign(key, uids[primary_idx].raw_index, new_key)) {
            break;
        }
        ok = true;
    } while (0);

    if (op) {
        rnp_op_generate_destroy(op);
    }
    if (ok && !cli_rnp_save_keyrings(rnp)) {
        ERR_MSG("Failed to save keyrings after migration.");
        ok = false;
    }
    if (!ok && new_key) {
        migrate_remove_key(new_key);
    }
    if (protected_key) {
        rnp_key_lock(key);
    }
    if (ok) {
        fprintf(stdout, "  created version 6 successor key %s\n", new_fpr.c_str());
        for (const auto &uid : uids) {
            fprintf(
              stdout, "  copied user ID: %s\n", rnp::escape_terminal_text(uid.text).c_str());
        }
        fprintf(stdout,
                "  cross-certification: %s signed %s and %s signed %s\n",
                old_fpr.c_str(),
                new_fpr.c_str(),
                new_fpr.c_str(),
                old_fpr.c_str());
        fprintf(stdout,
                "  to publish the new key:\n    %s\n",
                migrate_export_command(rnp, new_fpr).c_str());
        fprintf(stdout,
                "  to publish the updated current key:\n    %s\n",
                migrate_export_command(rnp, old_fpr).c_str());
    }
    rnp_key_handle_destroy(new_sub);
    rnp_key_handle_destroy(new_key);
    return ok;
}

static bool
migrate_one_key(cli_rnp_t *rnp, rnp_key_handle_t key, bool dry_run, bool batch)
{
    std::string label = migrate_key_label(key);
    uint32_t    version = 0;
    if (rnp_key_get_version(key, &version)) {
        ERR_MSG("Failed to get key version.");
        return false;
    }
    bool revoked = false;
    if (rnp_key_is_revoked(key, &revoked)) {
        ERR_MSG("Failed to get key revocation status.");
        return false;
    }
    if (revoked) {
        fprintf(stdout, "%s: skipped: key is revoked\n", label.c_str());
        return true;
    }
    bool have_secret = false;
    if (rnp_key_have_secret(key, &have_secret)) {
        ERR_MSG("Failed to check whether the key has a secret part.");
        return false;
    }
    if (!have_secret) {
        fprintf(stdout, "%s: skipped: no secret key\n", label.c_str());
        return true;
    }
    char *ptype = NULL;
    if (!rnp_key_get_protection_type(key, &ptype) && ptype &&
        (!strcmp(ptype, "GPG-None") || !strcmp(ptype, "GPG-Smartcard"))) {
        fprintf(stdout, "%s: skipped: secret key material is not available\n", label.c_str());
        rnp_buffer_destroy(ptype);
        return true;
    }
    rnp_buffer_destroy(ptype);
    if ((version != 4) && (version != 6)) {
        fprintf(stdout,
                "%s: version %u: skipped: unsupported key version\n",
                label.c_str(),
                (unsigned) version);
        return true;
    }
    fprintf(stdout,
            "%s: version %u%s\n",
            label.c_str(),
            (unsigned) version,
            dry_run ? " (dry run)" : "");
    if (version == 6) {
        return migrate_v6_key(rnp, key, dry_run, batch);
    }
    return migrate_v4_key(rnp, key, dry_run, batch);
}

static bool
migrate_pqc(cli_rnp_t *rnp, const char *filter)
{
    if (rnp->cfg().get_bool(CFG_KEYSTORE_DISABLED)) {
        ERR_MSG("Cannot migrate keys when the keystore is disabled (--keyfile).");
        return false;
    }
    bool                          dry_run = rnp->cfg().get_bool(CFG_MIGRATE_DRY_RUN);
    bool                          batch = rnp->cfg().get_bool(CFG_MIGRATE_BATCH);
    std::vector<rnp_key_handle_t> keys;
    if (!rnp->keys_matching(keys, filter ? filter : "", 0)) {
        fprintf(stdout, "Key(s) not found.\n");
        return false;
    }
    bool ok = true;
    for (auto key : keys) {
        if (!migrate_one_key(rnp, key, dry_run, batch)) {
            ok = false;
            break;
        }
    }
    clear_key_handles(keys);
    return ok;
}

#else

static bool
migrate_pqc(cli_rnp_t *rnp, const char *filter)
{
    (void) rnp;
    (void) filter;
    ERR_MSG("Post-quantum migration is not supported by this build.");
    return false;
}

#endif

/* do a command once for a specified file 'f' */
bool
rnp_cmd(cli_rnp_t *rnp, optdefs_t cmd, const char *f)
{
    std::string fs;

    switch (cmd) {
    case CMD_LIST_KEYS:
        if (!f && rnp->cfg().get_count(CFG_USERID)) {
            fs = rnp->cfg().get_str(CFG_USERID, 0);
            f = fs.c_str();
        }
        return print_keys_info(rnp, stdout, f);
    case CMD_EXPORT_KEY: {
        if (!f && rnp->cfg().get_count(CFG_USERID)) {
            fs = rnp->cfg().get_str(CFG_USERID, 0);
            f = fs.c_str();
        }
        return cli_rnp_export_keys(rnp, f);
    }
    case CMD_EXPORT_AUTOCRYPT_KEY: {
        if (!f && rnp->cfg().get_count(CFG_USERID)) {
            fs = rnp->cfg().get_str(CFG_USERID, 0);
            f = fs.c_str();
        }
        return cli_rnp_export_autocrypt_key(rnp, f);
    }
    case CMD_IMPORT:
    case CMD_IMPORT_KEYS:
    case CMD_IMPORT_SIGS:
        return import(rnp, f ? f : "", cmd);
    case CMD_GENERATE_KEY: {
        if (!f) {
            size_t count = rnp->cfg().get_count(CFG_USERID);
            if (count == 1) {
                fs = rnp->cfg().get_str(CFG_USERID, 0);
                f = fs.c_str();
            } else if (count > 1) {
                ERR_MSG("Only single userid is supported for generated keys");
                return false;
            }
        }
        return cli_rnp_generate_key(rnp, f);
    }
    case CMD_EXPORT_REV: {
        if (!f) {
            ERR_MSG("You need to specify key to generate revocation for.");
            return false;
        }
        return cli_rnp_export_revocation(rnp, f);
    }
    case CMD_REVOKE_KEY: {
        if (!f) {
            ERR_MSG("You need to specify key or subkey to revoke.");
            return false;
        }
        return cli_rnp_revoke_key(rnp, f);
    }
    case CMD_REMOVE_KEY: {
        if (!f) {
            ERR_MSG("You need to specify key or subkey to remove.");
            return false;
        }
        return cli_rnp_remove_key(rnp, f);
    }
    case CMD_EDIT_KEY: {
        if (!f) {
            ERR_MSG("You need to specify a key or subkey to edit.");
            return false;
        }
        return rnp->edit_key(f);
    }
    case CMD_MIGRATE_PQC: {
        if (!f && rnp->cfg().get_count(CFG_USERID)) {
            fs = rnp->cfg().get_str(CFG_USERID, 0);
            f = fs.c_str();
        }
        return migrate_pqc(rnp, f);
    }
    case CMD_SHOW_PHOTO: {
        if (!f) {
            ERR_MSG("You need to specify a key to extract the photo from.");
            return false;
        }
        return rnp->show_photo(f);
    }
    case CMD_AUDIT: {
        std::vector<std::string> filters;
        if (f) {
            filters.push_back(f);
        }
        return rnpkeys_audit(rnp, filters, rnp->cfg().get_bool(CFG_JSON), stdout) == 0;
    }
    case CMD_SPLIT_PASSPHRASE:
        return cli_rnp_split_passphrase(rnp, f);
    case CMD_REBUILD_KEYRING_CACHE:
        return true;
    case CMD_VERSION:
        cli_rnp_print_praise();
        return true;
    case CMD_HELP:
    default:
        cli_rnp_print_praise();
        fputs(cli::render_help(cli::App::Rnpkeys).c_str(), stdout);
        return true;
    }
}

bool
rnpkeys_init(cli_rnp_t &rnp, const rnp_cfg &cfg)
{
    rnp_cfg rnpcfg;
    rnpcfg.load_defaults();
    rnpcfg.set_int(CFG_NUMBITS, DEFAULT_RSA_NUMBITS);
#if defined(ENABLE_PERSISTENT_SYMMETRIC_KEYS)
    if ((cfg.get_str(CFG_KG_PRIMARY_ALG) == RNP_ALGNAME_PERSISTENT_SYMMETRIC) &&
        !cfg.has(CFG_NUMBITS)) {
        rnpcfg.set_int(CFG_NUMBITS, 256);
    }
#endif
    rnpcfg.set_str(CFG_IO_RESS, "<stdout>");
    rnpcfg.copy(cfg);

    if (!cli_cfg_set_keystore_info(rnpcfg)) {
        ERR_MSG("fatal: cannot set keystore info");
        return false;
    }
    if (!rnp.init(rnpcfg)) {
        ERR_MSG("fatal: failed to initialize rnpkeys");
        return false;
    }
    if (!cli_rnp_check_weak_hash(&rnp)) {
        ERR_MSG("Weak hash algorithm detected. Pass --allow-weak-hash option if you really "
                "want to use it.");
        return false;
    }

    if (!cli_rnp_check_old_ciphers(&rnp)) {
        ERR_MSG("Old cipher detected. Pass --allow-old-ciphers option if you really "
                "want to use it.");
        return false;
    }

    bool disable_ks = rnp.cfg().get_bool(CFG_KEYSTORE_DISABLED);
    if (!disable_ks && !rnp.load_keyrings(true)) {
        ERR_MSG("fatal: failed to load keys");
        return false;
    }

    /* load the keyfile if any */
    if (disable_ks && !rnp.cfg().get_str(CFG_KEYFILE).empty() && !cli_rnp_add_key(&rnp)) {
        ERR_MSG("fatal: failed to load key(s) from the file");
        return false;
    }

    return true;
}
