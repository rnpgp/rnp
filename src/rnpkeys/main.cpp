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
#include <stdio.h>
#include <string.h>
#include <vector>
#include "cli/cli_options.h"
#include "cli/typed_options.h"
#include "rnpkeys.h"
#include "str-utils.h"

static void
print_usage()
{
    cli_rnp_print_praise();
    fputs(cli::render_help(cli::App::Rnpkeys).c_str(), stdout);
}

static int
set_keys_command(cli::RnpkeysOptions &opts, cli::RnpkeysCommand cmd)
{
    if ((opts.command != cli::RnpkeysCommand::None) && (opts.command != cmd)) {
        opts.command_conflict = true;
    }
    opts.command = cmd;
    return 0;
}

static int
handle_keys_option(cli::RnpkeysOptions &opts, const cli::ParsedOption &parsed)
{
    /*
     * Map each shared rnpkeys option identifier onto RnpkeysOptions.  Command
     * selectors use set_keys_command to record conflicts, while option cases
     * only copy values already validated by the shared parser.  Conditional
     * cases mirror feature-gated rows in the shared option table.
     */
    const cli::OptionSpec &spec = *parsed.spec;
    switch (spec.id) {
    case cli::RNPKEYS_CMD_HELP:
        opts.help_requested = true;
        return 0;
    case cli::RNPKEYS_CMD_VERSION:
        return set_keys_command(opts, cli::RnpkeysCommand::Version);
    case cli::RNPKEYS_CMD_LIST_KEYS:
        if (parsed.has_value) {
            opts.list_format = parsed.value;
        }
        return set_keys_command(opts, cli::RnpkeysCommand::ListKeys);
    case cli::RNPKEYS_CMD_EXPORT_KEY:
        return set_keys_command(opts, cli::RnpkeysCommand::ExportKey);
    case cli::RNPKEYS_CMD_EXPORT_AUTOCRYPT_KEY:
        return set_keys_command(opts, cli::RnpkeysCommand::ExportAutocryptKey);
    case cli::RNPKEYS_CMD_IMPORT:
        return set_keys_command(opts, cli::RnpkeysCommand::Import);
    case cli::RNPKEYS_CMD_IMPORT_KEYS:
        return set_keys_command(opts, cli::RnpkeysCommand::ImportKeys);
    case cli::RNPKEYS_CMD_IMPORT_SIGS:
        return set_keys_command(opts, cli::RnpkeysCommand::ImportSigs);
    case cli::RNPKEYS_CMD_GENERATE_KEY:
        return set_keys_command(opts, cli::RnpkeysCommand::GenerateKey);
    case cli::RNPKEYS_CMD_EXPORT_REV:
        return set_keys_command(opts, cli::RnpkeysCommand::ExportRev);
    case cli::RNPKEYS_CMD_REVOKE_KEY:
        return set_keys_command(opts, cli::RnpkeysCommand::RevokeKey);
    case cli::RNPKEYS_CMD_REMOVE_KEY:
        return set_keys_command(opts, cli::RnpkeysCommand::RemoveKey);
    case cli::RNPKEYS_CMD_EDIT_KEY:
        return set_keys_command(opts, cli::RnpkeysCommand::EditKey);
    case cli::RNPKEYS_CMD_MIGRATE_PQC:
        return set_keys_command(opts, cli::RnpkeysCommand::MigratePqc);
    case cli::RNPKEYS_CMD_SHOW_PHOTO:
        return set_keys_command(opts, cli::RnpkeysCommand::ShowPhoto);
    case cli::RNPKEYS_CMD_AUDIT:
        return set_keys_command(opts, cli::RnpkeysCommand::Audit);
    case cli::RNPKEYS_CMD_SPLIT_PASSPHRASE:
        return set_keys_command(opts, cli::RnpkeysCommand::SplitPassphrase);
    case cli::RNPKEYS_CMD_REBUILD_KEYRING_CACHE:
        return set_keys_command(opts, cli::RnpkeysCommand::RebuildKeyringCache);

    case cli::RNPKEYS_OPT_COREDUMPS:
#ifdef _WIN32
        ERR_MSG("warning: --coredumps doesn't make sense on windows systems.");
#endif
        opts.coredumps = true;
        return 0;
    case cli::RNPKEYS_OPT_KEYSTORE_FORMAT:
        opts.keystore.format = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_USERID:
        opts.userids.add(parsed.value);
        return 0;
    case cli::RNPKEYS_OPT_HOMEDIR:
        opts.keystore.homedir = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_NUMBITS:
        opts.numbits = parsed.int_value;
        return 0;
    case cli::RNPKEYS_OPT_SUB_NUMBITS:
        opts.sub_numbits = parsed.int_value;
        return 0;
    case cli::RNPKEYS_OPT_ALG:
        opts.alg = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_SUB_ALG:
        opts.sub_alg = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_ALLOW_WEAK_HASH:
        opts.allow_weak_hash = true;
        return 0;
    case cli::RNPKEYS_OPT_ALLOW_SHA1_KEY_SIGS:
        opts.allow_sha1_key_sigs = true;
        return 0;
    case cli::RNPKEYS_OPT_HASH: {
        std::string normalized;
        if (!cli_rnp_normalize_hash(parsed.value, normalized)) {
            ERR_MSG("Unsupported hash algorithm: %s", parsed.value.c_str());
            return 1;
        }
        opts.hash = normalized;
        return 0;
    }
    case cli::RNPKEYS_OPT_S2K_ITER:
        opts.s2k_iter = parsed.int_value;
        return 0;
    case cli::RNPKEYS_OPT_S2K_MSEC:
        opts.s2k_msec = parsed.int_value;
        return 0;
    case cli::RNPKEYS_OPT_EXPIRATION:
        opts.expiration = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_PASS_FD:
        opts.password.fd = parsed.int_value;
        return 0;
    case cli::RNPKEYS_OPT_PASSWORD:
        opts.password.literal = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_SHARES:
        opts.shares.push_back(parsed.value);
        return 0;
    case cli::RNPKEYS_OPT_THRESHOLD:
        opts.threshold = parsed.int_value;
        return 0;
    case cli::RNPKEYS_OPT_SHARE_PASSPHRASE:
        opts.share_passphrases.push_back(parsed.value);
        return 0;
    case cli::RNPKEYS_OPT_RESULTS:
        opts.results = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_CIPHER: {
        std::string normalized;
        if (!cli_rnp_normalize_cipher(parsed.value, normalized)) {
            ERR_MSG("Unsupported encryption algorithm: %s", parsed.value.c_str());
            return 1;
        }
        opts.cipher = normalized;
        return 0;
    }
    case cli::RNPKEYS_OPT_EXPERT:
        opts.expert = true;
        return 0;
    case cli::RNPKEYS_OPT_OUTPUT:
        opts.output = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_OVERWRITE:
        opts.overwrite = true;
        return 0;
    case cli::RNPKEYS_OPT_FORCE:
        opts.force = true;
        return 0;
    case cli::RNPKEYS_OPT_SECRET:
        opts.secret = true;
        return 0;
    case cli::RNPKEYS_OPT_WITH_SIGS:
        opts.with_sigs = true;
        return 0;
    case cli::RNPKEYS_OPT_REV_TYPE: {
        std::string revtype = parsed.value;
        if (revtype == "0") {
            revtype = "no";
        } else if (revtype == "1") {
            revtype = "superseded";
        } else if (revtype == "2") {
            revtype = "compromised";
        } else if (revtype == "3") {
            revtype = "retired";
        }
        opts.rev_type = revtype;
        return 0;
    }
    case cli::RNPKEYS_OPT_REV_REASON:
        opts.rev_reason = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_PERMISSIVE:
        opts.permissive = true;
        return 0;
    case cli::RNPKEYS_OPT_NOTTY:
        opts.notty = true;
        return 0;
    case cli::RNPKEYS_OPT_FIX_CV25519_BITS:
        opts.fix_cv25519_bits = true;
        return 0;
    case cli::RNPKEYS_OPT_CHK_CV25519_BITS:
        opts.chk_cv25519_bits = true;
        return 0;
    case cli::RNPKEYS_OPT_CURRENT_TIME:
        opts.current_time = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_ALLOW_OLD_CIPHERS:
        opts.allow_old_ciphers = true;
        return 0;
    case cli::RNPKEYS_OPT_ADD_SUBKEY:
        opts.add_subkey = true;
        return 0;
    case cli::RNPKEYS_OPT_ADD_PHOTO:
        opts.add_photo = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_SET_EXPIRE:
        opts.set_expire = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_SET_REVOKER:
        opts.set_revoker = parsed.value;
        return 0;
    case cli::RNPKEYS_OPT_CLEAR_REVOKER:
        opts.clear_revoker = true;
        return 0;
    case cli::RNPKEYS_OPT_DRY_RUN:
        opts.dry_run = true;
        return 0;
    case cli::RNPKEYS_OPT_BATCH:
        opts.batch = true;
        return 0;
    case cli::RNPKEYS_OPT_KEYFILE:
        opts.keystore.keyfile = parsed.value;
        opts.keystore.disabled = true;
        return 0;
    case cli::RNPKEYS_OPT_VERBOSE:
        opts.verbose = true;
        return 0;
    case cli::RNPKEYS_OPT_JSON:
        opts.json = true;
        return 0;
    case cli::RNPKEYS_OPT_DEBUG:
        ERR_MSG("Option --debug is deprecated, ignoring.");
        return 0;
    default:
        return 1;
    }
}

/* Temporary adapter from the typed CLI options to the existing rnp_cfg
 * consumer used by cli_rnp_t/rnpkeys_init. */
static void
rnpkeys_options_to_cfg(const cli::RnpkeysOptions &opts, rnp_cfg &cfg)
{
    /*
     * Adapter from the typed RnpkeysOptions view to the existing rnp_cfg
     * string map; optional fields are only written when present so defaults
     * loaded above remain in effect.
     */
    cfg.load_defaults();

    if (opts.command == cli::RnpkeysCommand::GenerateKey) {
        cfg.set_bool(CFG_NEEDSSECKEY, true);
        cfg.set_bool(CFG_KR_NO_EMPTY_NOTICE, true);
    }
    if (opts.command == cli::RnpkeysCommand::RebuildKeyringCache) {
        cfg.set_bool(CFG_REBUILD_CACHE, true);
    }
    if (opts.keystore.disabled) {
        cfg.set_bool(CFG_KEYSTORE_DISABLED, true);
    }
    if (opts.keystore.homedir.present()) {
        cfg.set_str(CFG_HOMEDIR, opts.keystore.homedir.value());
    }
    if (opts.keystore.format.present()) {
        cfg.set_str(CFG_KEYSTOREFMT, opts.keystore.format.value());
    }
    if (opts.keystore.keyfile.present()) {
        cfg.set_str(CFG_KEYFILE, opts.keystore.keyfile.value());
    }
    if (opts.password.literal.present()) {
        cfg.set_str(CFG_PASSWD, opts.password.literal.value());
    }
    if (opts.password.fd.present()) {
        cfg.set_int(CFG_PASSFD, opts.password.fd.value());
    }
    if (opts.command == cli::RnpkeysCommand::SplitPassphrase) {
        int count = 0;
        if (!opts.shares.empty() && rnp::str_to_int(opts.shares[0], count)) {
            cfg.set_int(CFG_SPLIT_SHARES, count);
        }
        if (opts.threshold.present()) {
            cfg.set_int(CFG_SPLIT_THRESHOLD, opts.threshold.value());
        }
    } else {
        for (const auto &share : opts.shares) {
            cfg.add_str(CFG_SHARES, share);
        }
    }
    for (const auto &passphrase : opts.share_passphrases) {
        cfg.add_str(CFG_SHARE_PASSWORDS, passphrase);
    }
    for (const auto &uid : opts.userids.items) {
        cfg.add_str(CFG_USERID, uid);
    }
    if (opts.expert) {
        cfg.set_bool(CFG_EXPERT, true);
    }
    if (opts.with_sigs) {
        cfg.set_bool(CFG_WITH_SIGS, true);
    }
    if (opts.overwrite) {
        cfg.set_bool(CFG_OVERWRITE, true);
    }
    if (opts.force) {
        cfg.set_bool(CFG_FORCE, true);
    }
    if (opts.secret) {
        cfg.set_bool(CFG_SECRET, true);
    }
    if (opts.permissive) {
        cfg.set_bool(CFG_PERMISSIVE, true);
    }
    if (opts.notty) {
        cfg.set_bool(CFG_NOTTY, true);
    }
    if (opts.fix_cv25519_bits) {
        cfg.set_bool(CFG_FIX_25519_BITS, true);
    }
    if (opts.chk_cv25519_bits) {
        cfg.set_bool(CFG_CHK_25519_BITS, true);
    }
    if (opts.add_subkey) {
        cfg.set_bool(CFG_ADD_SUBKEY, true);
    }
    if (opts.allow_old_ciphers) {
        cfg.set_bool(CFG_ALLOW_OLD_CIPHERS, true);
    }
    if (opts.allow_weak_hash) {
        cfg.set_bool(CFG_WEAK_HASH, true);
    }
    if (opts.allow_sha1_key_sigs) {
        cfg.set_bool(CFG_ALLOW_SHA1, true);
    }
    if (opts.verbose) {
        cfg.set_bool(CFG_VERBOSE, true);
    }
    if (opts.json) {
        cfg.set_bool(CFG_JSON, true);
    }
    if (opts.list_format.present()) {
        cfg.set_str(CFG_LIST_FORMAT, opts.list_format.value());
    } else if (opts.json) {
        cfg.set_str(CFG_LIST_FORMAT, "json");
    } else {
        cfg.set_str(CFG_LIST_FORMAT, "pretty");
    }
    if (opts.coredumps) {
        cfg.set_bool(CFG_COREDUMPS, true);
    }
    if (opts.dry_run) {
        cfg.set_bool(CFG_MIGRATE_DRY_RUN, true);
    }
    if (opts.batch) {
        cfg.set_bool(CFG_MIGRATE_BATCH, true);
    }
    if (opts.numbits.present()) {
        cfg.set_int(CFG_NUMBITS, opts.numbits.value());
    }
    if (opts.sub_numbits.present()) {
        cfg.set_int(CFG_KG_SUBKEY_BITS, opts.sub_numbits.value());
    }
    if (opts.alg.present()) {
        cfg.set_str(CFG_KG_PRIMARY_ALG, opts.alg.value());
    }
    if (opts.sub_alg.present()) {
        cfg.set_str(CFG_KG_SUBKEY_ALG, opts.sub_alg.value());
    }
    if (opts.hash.present()) {
        cfg.set_str(CFG_HASH, opts.hash.value());
    }
    if (opts.cipher.present()) {
        cfg.set_str(CFG_CIPHER, opts.cipher.value());
    }
    if (opts.s2k_iter.present()) {
        cfg.set_int(CFG_S2K_ITER, opts.s2k_iter.value());
    }
    if (opts.s2k_msec.present()) {
        cfg.set_int(CFG_S2K_MSEC, opts.s2k_msec.value());
    }
    if (opts.expiration.present()) {
        cfg.set_str(CFG_KG_PRIMARY_EXPIRATION, opts.expiration.value());
        cfg.set_str(CFG_KG_SUBKEY_EXPIRATION, opts.expiration.value());
#if defined(ENABLE_PQC)
        cfg.set_str(CFG_KG_SUBKEY_2_EXPIRATION, opts.expiration.value());
#endif
    }
    if (opts.results.present()) {
        cfg.set_str(CFG_IO_RESS, opts.results.value());
    }
    if (opts.output.present()) {
        cfg.set_str(CFG_OUTFILE, opts.output.value());
    }
    if (opts.rev_type.present()) {
        cfg.set_str(CFG_REV_TYPE, opts.rev_type.value());
    }
    if (opts.rev_reason.present()) {
        cfg.set_str(CFG_REV_REASON, opts.rev_reason.value());
    }
    if (opts.add_photo.present()) {
        cfg.set_str(CFG_ADD_PHOTO, opts.add_photo.value());
    }
    if (opts.set_expire.present()) {
        cfg.set_str(CFG_SET_KEY_EXPIRE, opts.set_expire.value());
    }
    if (opts.set_revoker.present()) {
        cfg.set_str(CFG_SET_REVOKER, opts.set_revoker.value());
    }
    if (opts.clear_revoker) {
        cfg.set_bool(CFG_CLEAR_REVOKER, true);
    }
    if (opts.current_time.present()) {
        cfg.set_str(CFG_CURTIME, opts.current_time.value());
    }
}

static optdefs_t
keys_command_to_optdefs(cli::RnpkeysCommand cmd)
{
    switch (cmd) {
    case cli::RnpkeysCommand::ListKeys:
        return CMD_LIST_KEYS;
    case cli::RnpkeysCommand::ExportKey:
        return CMD_EXPORT_KEY;
    case cli::RnpkeysCommand::ExportAutocryptKey:
        return CMD_EXPORT_AUTOCRYPT_KEY;
    case cli::RnpkeysCommand::Import:
        return CMD_IMPORT;
    case cli::RnpkeysCommand::ImportKeys:
        return CMD_IMPORT_KEYS;
    case cli::RnpkeysCommand::ImportSigs:
        return CMD_IMPORT_SIGS;
    case cli::RnpkeysCommand::GenerateKey:
        return CMD_GENERATE_KEY;
    case cli::RnpkeysCommand::ExportRev:
        return CMD_EXPORT_REV;
    case cli::RnpkeysCommand::RevokeKey:
        return CMD_REVOKE_KEY;
    case cli::RnpkeysCommand::RemoveKey:
        return CMD_REMOVE_KEY;
    case cli::RnpkeysCommand::EditKey:
        return CMD_EDIT_KEY;
    case cli::RnpkeysCommand::MigratePqc:
        return CMD_MIGRATE_PQC;
    case cli::RnpkeysCommand::ShowPhoto:
        return CMD_SHOW_PHOTO;
    case cli::RnpkeysCommand::Audit:
        return CMD_AUDIT;
    case cli::RnpkeysCommand::SplitPassphrase:
        return CMD_SPLIT_PASSPHRASE;
    case cli::RnpkeysCommand::RebuildKeyringCache:
        return CMD_REBUILD_KEYRING_CACHE;
    case cli::RnpkeysCommand::Version:
        return CMD_VERSION;
    case cli::RnpkeysCommand::Help:
        return CMD_HELP;
    default:
        return CMD_NONE;
    }
}

int rnpkeys_main(int argc, char **argv);

#ifndef RNP_RUN_TESTS
#ifdef _WIN32
/* Issue #2288: enter through wmain so the process receives UTF-16
 * arguments from the OS, then convert them to UTF-8 for the rest of
 * the CLI. MinGW builds also link with -municode (see CMakeLists). */
int
wmain(int argc, wchar_t *wargv[])
{
    /* Issue #1370: the console decodes what we write with the console output
     * code page, so make it UTF-8 for the lifetime of the CLI. */
    win_console_utf8 console;
    try {
        std::vector<std::string> storage;
        storage.reserve(static_cast<size_t>(argc));
        for (int idx = 0; idx < argc; idx++) {
            storage.push_back(wstr_to_utf8(wargv[idx]));
        }
        std::vector<char *> argv_vec;
        argv_vec.reserve(static_cast<size_t>(argc) + 1);
        for (auto &s : storage) {
            argv_vec.push_back(&s[0]);
        }
        argv_vec.push_back(nullptr);
        int    ac = argc;
        char **av = argv_vec.data();
        return rnpkeys_main(ac, av);
    } catch (std::exception &ex) {
        RNP_LOG("Error converting arguments ('%s')", ex.what());
        return EXIT_FAILURE;
    }
}
#else
int
main(int argc, char **argv)
{
    return rnpkeys_main(argc, argv);
}
#endif
#endif

int
rnpkeys_main(int argc, char **argv)
{
#if !defined(RNP_RUN_TESTS) && defined(_WIN32)
    if (!cli_rnp_verify_module_signatures()) {
        return EXIT_FAILURE;
    }
#endif

    if (argc <= 1) {
        print_usage();
        return cli::map_exit_code(cli::App::Rnpkeys, cli::CliStatus::NoArguments);
    }

    cli::RnpkeysOptions options;
    cli::ParseOptions   parse_opts;
    parse_opts.allow_abbreviations = true;
    parse_opts.allow_short_options = true;
    parse_opts.allow_dashdash = true;
    parse_opts.first_index = 1;

    cli::ParseResult parsed = cli::parse_args(
      cli::App::Rnpkeys, argc, argv, parse_opts, [&](const cli::ParsedOption &opt) {
          return handle_keys_option(options, opt);
      });
    if (!parsed.ok()) {
        if (parsed.error == cli::ParseErrorKind::HandlerError ||
            parsed.error == cli::ParseErrorKind::InvalidValue) {
            if (parsed.error == cli::ParseErrorKind::InvalidValue) {
                ERR_MSG("%s", parsed.message.c_str());
            }
            if (parsed.spec && !(parsed.spec->flags & cli::OPTION_COMMAND)) {
                ERR_MSG("Failed to process argument --%s", parsed.spec->long_name.c_str());
            }
        } else {
            if (parsed.error == cli::ParseErrorKind::MissingArgument) {
                fprintf(stderr, "rnpkeys: %s\n", parsed.message.c_str());
            } else {
                ERR_MSG("%s", parsed.message.c_str());
            }
            print_usage();
        }
        return cli::map_parse_error(cli::App::Rnpkeys, parsed);
    }

    if (options.help_requested) {
        print_usage();
        return EXIT_SUCCESS;
    }
    if (options.command_conflict) {
        ERR_MSG("Conflicting commands!");
        return cli::map_exit_code(cli::App::Rnpkeys, cli::CliStatus::InvalidArgument);
    }
    if (options.command == cli::RnpkeysCommand::Version) {
        cli_rnp_print_praise();
        return EXIT_SUCCESS;
    }
    if (options.command == cli::RnpkeysCommand::Help) {
        print_usage();
        return EXIT_SUCCESS;
    }

    if (options.command == cli::RnpkeysCommand::SplitPassphrase) {
        if (options.shares.size() != 1) {
            ERR_MSG("--split-passphrase requires --shares <count>.");
            return EXIT_FAILURE;
        }
        int count = 0;
        if (!rnp::str_to_int(options.shares[0], count) || (count < 2) || (count > 255)) {
            ERR_MSG("Invalid number of shares: %s", options.shares[0].c_str());
            return EXIT_FAILURE;
        }
        if (!options.threshold.present()) {
            ERR_MSG("--split-passphrase requires --threshold <num>.");
            return EXIT_FAILURE;
        }
        int threshold = options.threshold.value();
        if ((threshold < 2) || (threshold > count)) {
            ERR_MSG("Invalid threshold %d: must be between 2 and the number of shares (%d).",
                    threshold,
                    count);
            return EXIT_FAILURE;
        }
        if (!options.share_passphrases.empty() && (options.share_passphrases.size() != 1) &&
            (options.share_passphrases.size() != static_cast<size_t>(count))) {
            ERR_MSG("--share-passphrase must be given once per share (%d), or once for all "
                    "shares.",
                    count);
            return EXIT_FAILURE;
        }
    } else {
        if (options.threshold.present()) {
            ERR_MSG("--threshold can only be used with --split-passphrase.");
            return EXIT_FAILURE;
        }
        if (!options.shares.empty()) {
            std::vector<std::string> remaining;
            for (const auto &positional : parsed.positionals) {
                if (cli_rnp_is_share_file(positional)) {
                    options.shares.push_back(positional);
                } else {
                    remaining.push_back(positional);
                }
            }
            parsed.positionals = std::move(remaining);
        }
    }

    if (options.command == cli::RnpkeysCommand::ListKeys) {
        std::string list_format = options.list_format.present() ?
                                    options.list_format.value() :
                                    (options.json ? "json" : "pretty");
        if ((list_format == "json") && (parsed.positionals.size() > 1)) {
            ERR_MSG("--list-keys=json accepts only a single key filter.");
            return EXIT_FAILURE;
        }
    }

    cli_rnp_t rnp = {};
    rnp_cfg   cfg;
    rnpkeys_options_to_cfg(options, cfg);

    if (!rnpkeys_init(rnp, cfg)) {
        return options.command == cli::RnpkeysCommand::Audit ? 2 : EXIT_FAILURE;
    }

    if (!cli_rnp_setup(&rnp)) {
        return options.command == cli::RnpkeysCommand::Audit ? 2 : EXIT_FAILURE;
    }

    optdefs_t cmd = keys_command_to_optdefs(options.command);

    if (cmd == CMD_AUDIT) {
        std::vector<std::string> filters = parsed.positionals;
        for (const auto &uid : options.userids.items) {
            filters.push_back(uid);
        }
        return rnpkeys_audit(&rnp, filters, options.json, stdout);
    }

    /* now do the required action for each of the command line args */
    if (parsed.positionals.empty()) {
        return cli_rnp_t::ret_code(rnp_cmd(&rnp, cmd, NULL));
    }
    bool success = true;
    for (const auto &positional : parsed.positionals) {
        success = success && rnp_cmd(&rnp, cmd, positional.c_str());
    }
    return cli_rnp_t::ret_code(success);
}
