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
#include "cli/cli_options.h"
#include "rnpkeys.h"
#include "defaults.h"
#include "str-utils.h"
#include <set>

/* list keys */
static bool
print_keys_info(cli_rnp_t *rnp, FILE *fp, const char *filter)
{
    bool psecret = rnp->cfg().get_bool(CFG_SECRET);
    bool psigs = rnp->cfg().get_bool(CFG_WITH_SIGS);
    int  flags = CLI_SEARCH_SUBKEYS_AFTER | (psecret ? CLI_SEARCH_SECRET : 0);
    std::vector<rnp_key_handle_t> keys;

    if (!rnp->keys_matching(keys, filter ? filter : "", flags)) {
        fprintf(fp, "Key(s) not found.\n");
        return false;
    }
    const char *plural = keys.size() == 1 ? "" : "s";
    fprintf(fp, "%d key%s found\n", (int) keys.size(), plural);
    for (auto key : keys) {
        cli_rnp_print_key_info(fp, rnp->ffi, key, psecret, psigs);
    }

    fprintf(fp, "\n");
    /* clean up */
    clear_key_handles(keys);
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
