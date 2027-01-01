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
#include <sys/types.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#include <string>
#ifdef _MSC_VER
#include "uniwin.h"
#endif
#include <fcntl.h>
#include <stdbool.h>
#include <assert.h>
#include <time.h>
#include <errno.h>

#include "cli/cli_options.h"
#include "cli/typed_options.h"
#include "fficli.h"
#include "str-utils.h"
#include "logging.h"
#include "crypto/alg_registry.h"

/* Internal command identifiers stored in rnp_cfg while the FFI-facing CLI
 * implementation still consumes rnp_cfg. */
enum rnp_cfg_command {
    CMD_PROTECT = 1,
    CMD_PROCESS,
    CMD_LIST_PACKETS,
    CMD_DEARMOR,
    CMD_ENARMOR,
    CMD_VERSION,
    CMD_HELP,
    CMD_CAPABILITIES,
    CMD_EXPLAIN_POLICY,
};

#define EXIT_ERROR 2

/* print a usage message */
static void
print_usage()
{
    cli_rnp_print_praise();
    std::string help = cli::render_help(cli::App::Rnp);
    fputs(help.c_str(), stdout);
}

static bool
rnp_has_detached_sig_extension(const std::string &path)
{
    auto ends_with = [&](const char *ext) {
        size_t len = strlen(ext);
        return (path.size() >= len) && rnp::str_case_eq(path.c_str() + path.size() - len, ext);
    };
    return ends_with(".sig") || ends_with(".asc");
}

/* do a command once for a specified config */
static bool
rnp_cmd(cli_rnp_t *rnp)
{
    bool ret = false;

    switch (rnp->cfg().get_int(CFG_COMMAND)) {
    case CMD_PROTECT:
        ret = cli_rnp_protect_file(rnp);
        break;
    case CMD_PROCESS:
        ret = cli_rnp_process_file(rnp);
        break;
    case CMD_LIST_PACKETS:
        ret = cli_rnp_dump_file(rnp);
        break;
    case CMD_DEARMOR:
        ret = cli_rnp_dearmor_file(rnp);
        break;
    case CMD_ENARMOR:
        ret = cli_rnp_armor_file(rnp);
        break;
    case CMD_VERSION:
        cli_rnp_print_praise();
        ret = true;
        break;
    case CMD_EXPLAIN_POLICY:
        ret = cli_rnp_explain_policy(rnp);
        break;
    default:
        print_usage();
        ret = true;
    }

    return ret;
}

static int
set_rnp_command(cli::RnpOptions &opts, cli::RnpUserCommand cmd, const std::string &arg)
{
    cli::RnpCommand newcmd = cli::RnpCommand::None;

    switch (cmd) {
    case cli::RnpUserCommand::Encrypt:
        opts.encrypt_pk = true;
        if (opts.encrypt_sk) {
            opts.keystore.disabled = false;
        }
        newcmd = cli::RnpCommand::Protect;
        break;
    case cli::RnpUserCommand::Symmetric:
        opts.encrypt_sk = true;
        if (!opts.encrypt_pk && !opts.sign_needed) {
            opts.keystore.disabled = true;
        }
        newcmd = cli::RnpCommand::Protect;
        break;
    case cli::RnpUserCommand::Clearsign:
        opts.cleartext = true;
        FALLTHROUGH_STATEMENT;
    case cli::RnpUserCommand::Sign:
        opts.needs_sec_key = true;
        opts.sign_needed = true;
        if (opts.encrypt_sk) {
            opts.keystore.disabled = false;
        }
        newcmd = cli::RnpCommand::Protect;
        break;
    case cli::RnpUserCommand::Decrypt:
        /* --decrypt together with --list-packets dumps the decrypted contents */
        if (opts.command == cli::RnpCommand::ListPackets) {
            opts.dump_decrypt = true;
            /* secret keys and passwords may be needed to obtain the session key */
            opts.needs_sec_key = true;
            opts.keystore.disabled = false;
            opts.user_command = cmd;
            return 0;
        }
        /* for decryption, we probably need a seckey */
        opts.needs_sec_key = true;
        newcmd = cli::RnpCommand::Process;
        break;
    case cli::RnpUserCommand::Verify:
        /* single verify will discard output, decrypt will not */
        opts.no_output = true;
        FALLTHROUGH_STATEMENT;
    case cli::RnpUserCommand::VerifyCat:
        newcmd = cli::RnpCommand::Process;
        break;
    case cli::RnpUserCommand::ListPackets:
        /* --decrypt given before --list-packets: dump with decryption */
        if ((opts.command == cli::RnpCommand::Process) && opts.needs_sec_key) {
            opts.dump_decrypt = true;
            opts.command = cli::RnpCommand::ListPackets;
            opts.user_command = cmd;
            return 0;
        }
        if (!opts.dump_decrypt) {
            opts.keystore.disabled = true;
        }
        newcmd = cli::RnpCommand::ListPackets;
        break;
    case cli::RnpUserCommand::Dearmor:
        opts.keystore.disabled = true;
        newcmd = cli::RnpCommand::Dearmor;
        break;
    case cli::RnpUserCommand::Enarmor: {
        std::string msgt = arg;
        if (msgt.empty() || (msgt == "msg")) {
            msgt = "message";
        } else if (msgt == "pubkey") {
            msgt = "public key";
        } else if (msgt == "seckey") {
            msgt = "secret key";
        } else if (msgt == "sign") {
            msgt = "signature";
        } else {
            ERR_MSG("Wrong enarmor argument: %s", arg.c_str());
            return 1;
        }
        opts.armor_data_type = msgt;
        opts.keystore.disabled = true;
        newcmd = cli::RnpCommand::Enarmor;
        break;
    }
    case cli::RnpUserCommand::Help:
        opts.help_requested = true;
        opts.user_command = cmd;
        return 0;
    case cli::RnpUserCommand::Version:
        newcmd = cli::RnpCommand::Version;
        break;
    case cli::RnpUserCommand::Capabilities:
        opts.keystore.disabled = true;
        newcmd = cli::RnpCommand::Capabilities;
        break;
    case cli::RnpUserCommand::ExplainPolicy:
        opts.keystore.disabled = true;
        newcmd = cli::RnpCommand::ExplainPolicy;
        break;
    default:
        newcmd = cli::RnpCommand::Help;
        break;
    }

    if ((opts.command != cli::RnpCommand::None) && (opts.command != newcmd)) {
        opts.command_conflict = true;
    }
    opts.command = newcmd;
    opts.user_command = cmd;
    return 0;
}

static int
handle_rnp_option(cli::RnpOptions &opts, const cli::ParsedOption &parsed)
{
    /*
     * Map each shared option identifier onto the typed RnpOptions structure.
     * Command selectors go through set_rnp_command so conflicting or repeated
     * commands are detected; value-carrying options have already been parsed
     * and range-checked by the shared parser.  Cases for compile-time-gated
     * features are only present when the corresponding backend supports them,
     * matching the conditional rows in the shared option table.
     */
    const cli::OptionSpec &spec = *parsed.spec;
    switch (spec.id) {
    case cli::RNP_CMD_HELP:
        return set_rnp_command(opts, cli::RnpUserCommand::Help, parsed.value);
    case cli::RNP_CMD_VERSION:
        return set_rnp_command(opts, cli::RnpUserCommand::Version, parsed.value);
    case cli::RNP_CMD_CAPABILITIES:
        return set_rnp_command(opts, cli::RnpUserCommand::Capabilities, parsed.value);
    case cli::RNP_CMD_EXPLAIN_POLICY:
        return set_rnp_command(opts, cli::RnpUserCommand::ExplainPolicy, parsed.value);
    case cli::RNP_CMD_ENCRYPT:
        return set_rnp_command(opts, cli::RnpUserCommand::Encrypt, parsed.value);
    case cli::RNP_CMD_DECRYPT:
        return set_rnp_command(opts, cli::RnpUserCommand::Decrypt, parsed.value);
    case cli::RNP_CMD_SIGN:
        return set_rnp_command(opts, cli::RnpUserCommand::Sign, parsed.value);
    case cli::RNP_CMD_CLEARSIGN:
        return set_rnp_command(opts, cli::RnpUserCommand::Clearsign, parsed.value);
    case cli::RNP_CMD_VERIFY:
        return set_rnp_command(opts, cli::RnpUserCommand::Verify, parsed.value);
    case cli::RNP_CMD_VERIFY_CAT:
        return set_rnp_command(opts, cli::RnpUserCommand::VerifyCat, parsed.value);
    case cli::RNP_CMD_SYMMETRIC:
        return set_rnp_command(opts, cli::RnpUserCommand::Symmetric, parsed.value);
    case cli::RNP_CMD_DEARMOR:
        return set_rnp_command(opts, cli::RnpUserCommand::Dearmor, parsed.value);
    case cli::RNP_CMD_ENARMOR:
        return set_rnp_command(
          opts, cli::RnpUserCommand::Enarmor, parsed.has_value ? parsed.value : std::string());
    case cli::RNP_CMD_LIST_PACKETS:
        return set_rnp_command(opts, cli::RnpUserCommand::ListPackets, parsed.value);

    case cli::RNP_OPT_COREDUMPS:
#ifdef _WIN32
        ERR_MSG("warning: --coredumps doesn't make sense on windows systems.");
#endif
        opts.coredumps = true;
        return 0;
    case cli::RNP_OPT_KEYSTORE_FORMAT:
        opts.keystore.format = parsed.value;
        return 0;
    case cli::RNP_OPT_USERID:
        opts.signers.add(parsed.value);
        return 0;
    case cli::RNP_OPT_RECIPIENT:
        opts.recipients.add(parsed.value);
        return 0;
#if defined(ENABLE_CRYPTO_REFRESH)
    case cli::RNP_OPT_V3_PKESK_ONLY:
        opts.v3_pkesk_only = true;
        return 0;
    case cli::RNP_OPT_ENABLE_V6_SKESK:
        opts.enable_v6_skesk = true;
        return 0;
#endif
#if defined(ENABLE_PQC)
    case cli::RNP_OPT_NO_PQC_SIGN_SUBKEY:
        opts.no_pqc_sign_subkey = true;
        return 0;
#endif
    case cli::RNP_OPT_HOMEDIR:
        opts.keystore.homedir = parsed.value;
        return 0;
    case cli::RNP_OPT_KEYFILE:
        opts.keystore.keyfile = parsed.value;
        opts.keystore.disabled = true;
        return 0;
    case cli::RNP_OPT_ARMOR:
        opts.armor = true;
        return 0;
    case cli::RNP_OPT_DETACH:
        opts.detach = true;
        return 0;
    case cli::RNP_OPT_TEXT:
        opts.text = true;
        return 0;
    case cli::RNP_OPT_TIMESTAMP:
        opts.timestamp = true;
        return 0;
    case cli::RNP_OPT_HASH: {
        std::string normalized;
        if (!cli_rnp_normalize_hash(parsed.value, normalized)) {
            ERR_MSG("Unsupported hash algorithm: %s", parsed.value.c_str());
            return 1;
        }
        opts.hash = normalized;
        return 0;
    }
    case cli::RNP_OPT_ALLOW_WEAK_HASH:
        opts.allow_weak_hash = true;
        return 0;
    case cli::RNP_OPT_ALLOW_SHA1_KEY_SIGS:
        opts.allow_sha1_key_sigs = true;
        return 0;
    case cli::RNP_OPT_PERMISSIVE:
        opts.permissive = true;
        return 0;
    case cli::RNP_OPT_PASS_FD:
        opts.password.fd = parsed.int_value;
        return 0;
    case cli::RNP_OPT_PASSWORD:
        opts.password.literal = parsed.value;
        return 0;
    case cli::RNP_OPT_SHARES:
        opts.shares.push_back(parsed.value);
        return 0;
    case cli::RNP_OPT_SHARE_PASSPHRASE:
        opts.share_passphrases.push_back(parsed.value);
        return 0;
    case cli::RNP_OPT_PASSWORDS:
        opts.password.count = parsed.int_value;
        opts.encrypt_sk = true;
        return 0;
    case cli::RNP_OPT_OUTPUT:
        opts.output = parsed.value;
        return 0;
    case cli::RNP_OPT_RESULTS:
        opts.results = parsed.value;
        return 0;
    case cli::RNP_OPT_RECEIPT:
        opts.receipt = parsed.value;
        return 0;
    case cli::RNP_OPT_RECEIPT_KEY:
        opts.receipt_key = parsed.value;
        return 0;
    case cli::RNP_OPT_EXPIRATION:
        opts.expiration = parsed.value;
        return 0;
    case cli::RNP_OPT_CREATION:
        opts.creation = parsed.value;
        return 0;
    case cli::RNP_OPT_CIPHER: {
        std::string normalized;
        if (!cli_rnp_normalize_cipher(parsed.value, normalized)) {
            ERR_MSG("Unsupported encryption algorithm: %s", parsed.value.c_str());
            return 1;
        }
        opts.cipher = normalized;
        return 0;
    }
    case cli::RNP_OPT_NUMTRIES:
        opts.password.has_max_tries = true;
        if ((parsed.int_value == INFINITE_ATTEMPTS) || (parsed.value == "unlimited")) {
            opts.password.unlimited_tries = true;
        } else {
            opts.password.unlimited_tries = false;
            opts.password.max_tries = parsed.int_value;
        }
        return 0;
    case cli::RNP_OPT_ZALG_ZIP:
        opts.zalg = std::string("ZIP");
        return 0;
    case cli::RNP_OPT_ZALG_ZLIB:
        opts.zalg = std::string("ZLib");
        return 0;
    case cli::RNP_OPT_ZALG_BZIP:
        opts.zalg = std::string("BZip2");
        return 0;
    case cli::RNP_OPT_ZLEVEL:
        opts.zlevel = parsed.int_value;
        return 0;
    case cli::RNP_OPT_AEAD: {
        std::string argstr = parsed.has_value ? parsed.value : std::string();
        if ((argstr == "1") || rnp::str_case_eq(argstr, "eax")) {
            argstr = "EAX";
        } else if ((argstr == "2") || rnp::str_case_eq(argstr, "ocb")) {
            argstr = "OCB";
        } else if ((argstr == "3") || rnp::str_case_eq(argstr, "gcm")) {
            argstr = "GCM";
        } else if (!argstr.empty()) {
            ERR_MSG("Wrong AEAD algorithm: %s", argstr.c_str());
            return 1;
        }
        opts.aead = argstr;
        return 0;
    }
    case cli::RNP_OPT_AEAD_CHUNK_BITS:
        opts.aead_chunk_bits = parsed.int_value;
        return 0;
    case cli::RNP_OPT_OVERWRITE:
        opts.overwrite = true;
        return 0;
    case cli::RNP_OPT_JSON:
        opts.json = true;
        return 0;
    case cli::RNP_OPT_GRIPS:
        opts.grips = true;
        return 0;
    case cli::RNP_OPT_MPIS:
        opts.mpis = true;
        return 0;
    case cli::RNP_OPT_RAW:
        opts.raw = true;
        return 0;
    case cli::RNP_OPT_STRIP_CONFIDENTIAL:
        opts.strip_confidential = true;
        return 0;
    case cli::RNP_OPT_NOTTY:
        opts.notty = true;
        return 0;
    case cli::RNP_OPT_SOURCE:
        opts.source = parsed.value;
        return 0;
    case cli::RNP_OPT_NO_WRAP:
        opts.nowrap = true;
        opts.zlevel = 0;
        return 0;
    case cli::RNP_OPT_CURRENT_TIME:
        opts.current_time = parsed.value;
        return 0;
    case cli::RNP_OPT_ALLOW_OLD_CIPHERS:
        opts.allow_old_ciphers = true;
        return 0;
    case cli::RNP_OPT_ALLOW_LEGACY_ENCRYPTION:
        opts.allow_legacy_encryption = true;
        return 0;
    case cli::RNP_OPT_SET_FILENAME:
        opts.set_filename = parsed.value;
        return 0;
    case cli::RNP_OPT_FOR_YOUR_EYES_ONLY:
        opts.for_your_eyes_only = true;
        return 0;
    case cli::RNP_OPT_FORCE:
        opts.force = true;
        return 0;
    case cli::RNP_OPT_ALLOW_HIDDEN:
        opts.allow_hidden = true;
        return 0;
    case cli::RNP_OPT_ALLOW_UNPROTECTED:
        opts.allow_unprotected = true;
        return 0;
    case cli::RNP_OPT_AUTHENTICATED_OUTPUT:
        opts.authenticated_output = true;
        return 0;
    case cli::RNP_OPT_UNWRAP:
        opts.unwrap = true;
        return 0;
    case cli::RNP_OPT_SECURITY_PROFILE:
        opts.security_profile = parsed.value;
        return 0;
    case cli::RNP_OPT_POLICY_FILE:
        opts.policy_file = parsed.value;
        return 0;
    case cli::RNP_OPT_SYSTEM_CRYPTO_POLICY_FILE:
        opts.system_crypto_policy_file = parsed.value;
        return 0;
    case cli::RNP_OPT_OPERATION:
        opts.operation = parsed.value;
        return 0;
    case cli::RNP_OPT_ALGORITHM:
        opts.algorithm = parsed.value;
        return 0;
    case cli::RNP_OPT_KEY_BITS:
        opts.key_bits = parsed.int_value;
        return 0;
    case cli::RNP_OPT_CURVE:
        opts.curve = parsed.value;
        return 0;
    case cli::RNP_OPT_KEY_VERSION:
        opts.key_version = parsed.int_value;
        return 0;
    case cli::RNP_OPT_STRENGTH:
        opts.strength = parsed.int_value;
        return 0;
    case cli::RNP_OPT_PQC_CATEGORY:
        opts.pqc_category = parsed.int_value;
        return 0;
    case cli::RNP_OPT_USAGE:
        opts.usage = parsed.value;
        return 0;
    case cli::RNP_OPT_KEY_USAGE:
        opts.key_usage = parsed.value;
        return 0;
    case cli::RNP_OPT_INTEGRITY:
        opts.integrity = parsed.value;
        return 0;
    case cli::RNP_OPT_SEIPD_VERSION:
        opts.seipd_version = parsed.int_value;
        return 0;
    case cli::RNP_OPT_S2K_TYPE:
        opts.s2k_type = parsed.value;
        return 0;
    case cli::RNP_OPT_SUBJECT_S2K_ITERATIONS:
        opts.subject_s2k_iterations = parsed.int_value;
        return 0;
    case cli::RNP_OPT_SUBJECT_CREATED:
        opts.subject_created = parsed.int_value;
        return 0;
    case cli::RNP_OPT_S2K_ITER:
        opts.s2k_iter = parsed.int_value;
        return 0;
    case cli::RNP_OPT_S2K_MSEC:
        opts.s2k_msec = parsed.int_value;
        return 0;
    case cli::RNP_OPT_DEBUG:
        ERR_MSG("Option --debug is deprecated, ignoring.");
        return 0;
    default:
        return 1;
    }
}

/*
 * Temporary adapter: the CLI parses into the typed RnpOptions structure above,
 * while cli_rnp_t/fficli.cpp still consume the string-keyed rnp_cfg.  Keep all
 * translations in this one function until those consumers are migrated.
 */
static void
rnp_options_to_cfg(const cli::RnpOptions &opts, rnp_cfg &cfg)
{
    /*
     * Adapter from the typed RnpOptions view to the existing rnp_cfg string
     * map.  Command selection and scalar flags map one-to-one, lists are
     * appended in order, and optional fields are only written when present so
     * load_defaults() values remain intact.  Keeping the translation in this
     * one boundary lets the parser and consumers evolve independently without
     * changing the observable CLI behavior.
     */
    cfg.load_defaults();

    switch (opts.command) {
    case cli::RnpCommand::Help:
        cfg.set_int(CFG_COMMAND, CMD_HELP);
        break;
    case cli::RnpCommand::Version:
        cfg.set_int(CFG_COMMAND, CMD_VERSION);
        break;
    case cli::RnpCommand::Capabilities:
        cfg.set_int(CFG_COMMAND, CMD_CAPABILITIES);
        break;
    case cli::RnpCommand::ExplainPolicy:
        cfg.set_int(CFG_COMMAND, CMD_EXPLAIN_POLICY);
        break;
    case cli::RnpCommand::Protect:
        cfg.set_int(CFG_COMMAND, CMD_PROTECT);
        break;
    case cli::RnpCommand::Process:
        cfg.set_int(CFG_COMMAND, CMD_PROCESS);
        break;
    case cli::RnpCommand::ListPackets:
        cfg.set_int(CFG_COMMAND, CMD_LIST_PACKETS);
        break;
    case cli::RnpCommand::Dearmor:
        cfg.set_int(CFG_COMMAND, CMD_DEARMOR);
        break;
    case cli::RnpCommand::Enarmor:
        cfg.set_int(CFG_COMMAND, CMD_ENARMOR);
        break;
    default:
        break;
    }

    if (opts.encrypt_pk) {
        cfg.set_bool(CFG_ENCRYPT_PK, true);
    }
    if (opts.encrypt_sk) {
        cfg.set_bool(CFG_ENCRYPT_SK, true);
    }
    if (opts.sign_needed) {
        cfg.set_bool(CFG_SIGN_NEEDED, true);
    }
    if (opts.cleartext) {
        cfg.set_bool(CFG_CLEARTEXT, true);
    }
    if (opts.needs_sec_key) {
        cfg.set_bool(CFG_NEEDSSECKEY, true);
    }
    if (opts.no_output) {
        cfg.set_bool(CFG_NO_OUTPUT, true);
    }
    if (opts.dump_decrypt) {
        cfg.set_bool(CFG_DUMP_DECRYPT, true);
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
    for (const auto &share : opts.shares) {
        cfg.add_str(CFG_SHARES, share);
    }
    for (const auto &passphrase : opts.share_passphrases) {
        cfg.add_str(CFG_SHARE_PASSWORDS, passphrase);
    }
    if (opts.password.count.present()) {
        cfg.set_int(CFG_PASSWORDC, opts.password.count.value());
    }
    if (opts.password.has_max_tries) {
        if (opts.password.unlimited_tries) {
            cfg.set_str(CFG_NUMTRIES, "unlimited");
        } else {
            cfg.set_str(CFG_NUMTRIES, std::to_string(opts.password.max_tries));
        }
    }
    for (const auto &recipient : opts.recipients.items) {
        cfg.add_str(CFG_RECIPIENTS, recipient);
    }
    for (const auto &signer : opts.signers.items) {
        cfg.add_str(CFG_SIGNERS, signer);
    }
    if (opts.armor) {
        cfg.set_bool(CFG_ARMOR, true);
    }
    if (opts.detach) {
        cfg.set_bool(CFG_DETACHED, true);
    }
    if (opts.text) {
        cfg.set_bool(CFG_TEXT, true);
    }
    if (opts.timestamp) {
        cfg.set_bool(CFG_TIMESTAMP, true);
    }
    if (opts.allow_weak_hash) {
        cfg.set_bool(CFG_WEAK_HASH, true);
    }
    if (opts.allow_sha1_key_sigs) {
        cfg.set_bool(CFG_ALLOW_SHA1, true);
    }
    if (opts.permissive) {
        cfg.set_bool(CFG_PERMISSIVE, true);
    }
    if (opts.overwrite) {
        cfg.set_bool(CFG_OVERWRITE, true);
    }
    if (opts.json) {
        cfg.set_bool(CFG_JSON, true);
    }
    if (opts.grips) {
        cfg.set_bool(CFG_GRIPS, true);
    }
    if (opts.mpis) {
        cfg.set_bool(CFG_MPIS, true);
    }
    if (opts.raw) {
        cfg.set_bool(CFG_RAW, true);
    }
    if (opts.strip_confidential) {
        cfg.set_bool(CFG_STRIP_CONFIDENTIAL, true);
    }
    if (opts.notty) {
        cfg.set_bool(CFG_NOTTY, true);
    }
    if (opts.nowrap) {
        cfg.set_bool(CFG_NOWRAP, true);
    }
    if (opts.allow_old_ciphers) {
        cfg.set_bool(CFG_ALLOW_OLD_CIPHERS, true);
    }
    if (opts.allow_legacy_encryption) {
        cfg.set_bool(CFG_ALLOW_LEGACY_ENCRYPTION, true);
    }
    if (opts.allow_hidden) {
        cfg.set_bool(CFG_ALLOW_HIDDEN, true);
    }
    if (opts.allow_unprotected) {
        cfg.set_bool(CFG_ALLOW_UNPROTECTED, true);
    }
    if (opts.authenticated_output) {
        cfg.set_bool(CFG_AUTHENTICATED_OUTPUT, true);
    }
    if (opts.unwrap) {
        cfg.set_bool(CFG_UNWRAP, true);
    }
    if (opts.security_profile.present()) {
        cfg.set_str(CFG_SECURITY_PROFILE, opts.security_profile.value());
    }
    if (opts.policy_file.present()) {
        cfg.set_str(CFG_POLICY_FILE, opts.policy_file.value());
    }
    if (opts.system_crypto_policy_file.present()) {
        cfg.set_str(CFG_SYSTEM_CRYPTO_POLICY_FILE, opts.system_crypto_policy_file.value());
    }
    if (opts.operation.present()) {
        cfg.set_str(CFG_OPERATION, opts.operation.value());
    }
    if (opts.algorithm.present()) {
        cfg.set_str(CFG_ALGORITHM, opts.algorithm.value());
    }
    if (opts.key_bits.present()) {
        cfg.set_int(CFG_KEY_BITS, opts.key_bits.value());
    }
    if (opts.curve.present()) {
        cfg.set_str(CFG_CURVE, opts.curve.value());
    }
    if (opts.key_version.present()) {
        cfg.set_int(CFG_KEY_VERSION, opts.key_version.value());
    }
    if (opts.strength.present()) {
        cfg.set_int(CFG_STRENGTH, opts.strength.value());
    }
    if (opts.pqc_category.present()) {
        cfg.set_int(CFG_PQC_CATEGORY, opts.pqc_category.value());
    }
    if (opts.usage.present()) {
        cfg.set_str(CFG_USAGE, opts.usage.value());
    }
    if (opts.key_usage.present()) {
        cfg.set_str(CFG_KEY_USAGE, opts.key_usage.value());
    }
    if (opts.integrity.present()) {
        cfg.set_str(CFG_INTEGRITY, opts.integrity.value());
    }
    if (opts.seipd_version.present()) {
        cfg.set_int(CFG_SEIPD_VERSION, opts.seipd_version.value());
    }
    if (opts.s2k_type.present()) {
        cfg.set_str(CFG_S2K_TYPE, opts.s2k_type.value());
    }
    if (opts.subject_s2k_iterations.present()) {
        cfg.set_int(CFG_SUBJECT_S2K_ITERATIONS, opts.subject_s2k_iterations.value());
    }
    if (opts.subject_created.present()) {
        cfg.set_int(CFG_SUBJECT_CREATED, opts.subject_created.value());
    }
    if (opts.coredumps) {
        cfg.set_bool(CFG_COREDUMPS, true);
    }
#if defined(ENABLE_CRYPTO_REFRESH)
    if (opts.v3_pkesk_only) {
        cfg.set_bool(CFG_V3_PKESK_ONLY, true);
    }
    if (opts.enable_v6_skesk) {
        cfg.set_bool(CFG_ENABLE_V6_SKESK, true);
    }
#endif
#if defined(ENABLE_PQC)
    if (opts.no_pqc_sign_subkey) {
        cfg.set_bool(CFG_NO_PQC_SIGN_SUBKEY, true);
    }
#endif
    if (opts.armor_data_type.present()) {
        cfg.set_str(CFG_ARMOR_DATA_TYPE, opts.armor_data_type.value());
    }
    if (opts.hash.present()) {
        cfg.set_str(CFG_HASH, opts.hash.value());
    }
    if (opts.cipher.present()) {
        cfg.set_str(CFG_CIPHER, opts.cipher.value());
    }
    if (opts.output.present()) {
        cfg.set_str(CFG_OUTFILE, opts.output.value());
    }
    if (opts.results.present()) {
        cfg.set_str(CFG_IO_RESS, opts.results.value());
    }
    if (opts.receipt.present()) {
        cfg.set_str(CFG_RECEIPT, opts.receipt.value());
    }
    if (opts.receipt_key.present()) {
        cfg.set_str(CFG_RECEIPT_KEY, opts.receipt_key.value());
        /* signing the receipt requires a secret key */
        cfg.set_bool(CFG_NEEDSSECKEY, true);
    }
    switch (opts.user_command) {
    case cli::RnpUserCommand::Encrypt:
    case cli::RnpUserCommand::Symmetric:
        cfg.set_str(CFG_RECEIPT_OPERATION, "encrypt");
        break;
    case cli::RnpUserCommand::Decrypt:
        cfg.set_str(CFG_RECEIPT_OPERATION, "decrypt");
        break;
    case cli::RnpUserCommand::Sign:
    case cli::RnpUserCommand::Clearsign:
        cfg.set_str(CFG_RECEIPT_OPERATION, "sign");
        break;
    case cli::RnpUserCommand::Verify:
    case cli::RnpUserCommand::VerifyCat:
        cfg.set_str(CFG_RECEIPT_OPERATION, "verify");
        break;
    default:
        break;
    }
    if (opts.creation.present()) {
        cfg.set_str(CFG_CREATION, opts.creation.value());
    }
    if (opts.expiration.present()) {
        cfg.set_str(CFG_EXPIRATION, opts.expiration.value());
    }
    if (opts.source.present()) {
        cfg.set_str(CFG_SOURCE, opts.source.value());
    }
    if (opts.current_time.present()) {
        cfg.set_str(CFG_CURTIME, opts.current_time.value());
    }
    if (opts.set_filename.present()) {
        cfg.set_str(CFG_SETFNAME, opts.set_filename.value());
    }
    if (opts.for_your_eyes_only) {
        cfg.set_str(CFG_SETFNAME, "_CONSOLE");
    }
    if (opts.force) {
        cfg.set_bool(CFG_FORCE, true);
    }
    if (opts.aead.present()) {
        cfg.set_str(CFG_AEAD, opts.aead.value());
    }
    if (opts.aead_chunk_bits.present()) {
        cfg.set_int(CFG_AEAD_CHUNK, opts.aead_chunk_bits.value());
    }
    if (opts.s2k_iter.present()) {
        cfg.set_int(CFG_S2K_ITER, opts.s2k_iter.value());
    }
    if (opts.s2k_msec.present()) {
        cfg.set_int(CFG_S2K_MSEC, opts.s2k_msec.value());
    }
    if (opts.zlevel.present()) {
        cfg.set_int(CFG_ZLEVEL, opts.zlevel.value());
    }
    if (opts.zalg.present()) {
        cfg.set_str(CFG_ZALG, opts.zalg.value());
    }
}

int rnp_main(int argc, char **argv);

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
        return rnp_main(ac, av);
    } catch (std::exception &ex) {
        RNP_LOG("Error converting arguments ('%s')", ex.what());
        return EXIT_ERROR;
    }
}
#else
int
main(int argc, char **argv)
{
    return rnp_main(argc, argv);
}
#endif
#endif

int
rnp_main(int argc, char **argv)
{
#if !defined(RNP_RUN_TESTS) && defined(_WIN32)
    if (!cli_rnp_verify_module_signatures()) {
        return EXIT_ERROR;
    }
#endif

    if (argc <= 1) {
        print_usage();
        return cli::map_exit_code(cli::App::Rnp, cli::CliStatus::NoArguments);
    }

    cli::RnpOptions   options;
    cli::ParseOptions parse_opts;
    parse_opts.allow_abbreviations = true;
    parse_opts.allow_short_options = true;
    parse_opts.allow_dashdash = true;
    parse_opts.first_index = 1;

    cli::ParseResult parsed = cli::parse_args(
      cli::App::Rnp, argc, argv, parse_opts, [&](const cli::ParsedOption &opt) {
          return handle_rnp_option(options, opt);
      });
    if (!parsed.ok()) {
        if (parsed.error == cli::ParseErrorKind::HandlerError) {
            /* The option handler already reported the problem. */
        } else if (parsed.error == cli::ParseErrorKind::InvalidValue) {
            ERR_MSG("%s", parsed.message.c_str());
        } else {
            if (parsed.error == cli::ParseErrorKind::MissingArgument) {
                fprintf(stderr, "rnp: %s\n", parsed.message.c_str());
            } else {
                ERR_MSG("%s", parsed.message.c_str());
            }
            print_usage();
        }
        return cli::map_parse_error(cli::App::Rnp, parsed);
    }

    if (options.help_requested) {
        print_usage();
        return EXIT_SUCCESS;
    }
    if (options.command_conflict) {
        ERR_MSG("Conflicting commands!");
        return cli::map_exit_code(cli::App::Rnp, cli::CliStatus::InvalidArgument);
    }
    if ((options.command == cli::RnpCommand::ExplainPolicy) && !options.operation.present()) {
        ERR_MSG("--explain-policy requires --operation <op>");
        return cli::map_exit_code(cli::App::Rnp, cli::CliStatus::InvalidArgument);
    }
    if (options.for_your_eyes_only && options.set_filename.present()) {
        ERR_MSG("--for-your-eyes-only cannot be combined with --set-filename.");
        return cli::map_exit_code(cli::App::Rnp, cli::CliStatus::InvalidArgument);
    }
    if (options.timestamp) {
        if (options.cleartext) {
            ERR_MSG("--timestamp cannot be combined with --clearsign.");
            return cli::map_exit_code(cli::App::Rnp, cli::CliStatus::InvalidArgument);
        }
        if (options.encrypt_pk || options.encrypt_sk) {
            ERR_MSG("--timestamp cannot be combined with encryption.");
            return cli::map_exit_code(cli::App::Rnp, cli::CliStatus::InvalidArgument);
        }
        if (options.text) {
            ERR_MSG("--timestamp cannot be combined with --text.");
            return cli::map_exit_code(cli::App::Rnp, cli::CliStatus::InvalidArgument);
        }
        if (!options.sign_needed) {
            ERR_MSG("--timestamp requires --sign.");
            return cli::map_exit_code(cli::App::Rnp, cli::CliStatus::InvalidArgument);
        }
    }
    switch (options.command) {
    case cli::RnpCommand::Version:
        cli_rnp_print_praise();
        return EXIT_SUCCESS;
    case cli::RnpCommand::Capabilities:
        printf("%s\n", rnp::registry::dump_json().c_str());
        return EXIT_SUCCESS;
    default:;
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

    cli_rnp_t rnp = {};
    rnp_cfg   cfg;
    if (options.receipt.present() && options.receipt_key.present() &&
        !options.keystore.keyfile.present()) {
        /* the receipt signing key comes from the keyring */
        options.keystore.disabled = false;
    }
    rnp_options_to_cfg(options, cfg);

    if (!cli_cfg_set_keystore_info(cfg)) {
        ERR_MSG("fatal: cannot set keystore info");
        return EXIT_ERROR;
    }

    if (!rnp.init(cfg)) {
        ERR_MSG("fatal: cannot initialise");
        return EXIT_ERROR;
    }

    if (cfg.get_int(CFG_COMMAND) != CMD_EXPLAIN_POLICY) {
        if (!cli_rnp_check_weak_hash(&rnp)) {
            ERR_MSG("Weak hash algorithm detected. Pass --allow-weak-hash option if you "
                    "really want to use it.");
            return EXIT_ERROR;
        }

        if (!cli_rnp_check_old_ciphers(&rnp)) {
            ERR_MSG("Old cipher detected. Pass --allow-old-ciphers option if you really "
                    "want to use it.");
            return EXIT_ERROR;
        }
    }

    bool disable_ks = rnp.cfg().get_bool(CFG_KEYSTORE_DISABLED);
    if (!disable_ks && !rnp.load_keyrings(rnp.cfg().get_bool(CFG_NEEDSSECKEY))) {
        ERR_MSG("fatal: failed to load keys");
        return EXIT_ERROR;
    }

    /* load the keyfile if any */
    if (disable_ks && !rnp.cfg().get_str(CFG_KEYFILE).empty() && !cli_rnp_add_key(&rnp)) {
        ERR_MSG("fatal: failed to load key(s) from the file");
        return EXIT_ERROR;
    }

    if (!cli_rnp_setup(&rnp)) {
        return EXIT_ERROR;
    }

    if (cfg.get_int(CFG_COMMAND) == CMD_EXPLAIN_POLICY) {
        return cli_rnp_t::ret_code(rnp_cmd(&rnp));
    }

    /* now do the required action for each of the command line args */
    if (parsed.positionals.empty()) {
        return cli_rnp_t::ret_code(rnp_cmd(&rnp));
    }
    /* `rnp --verify SIG FILE` accepts the detached signature and its signed
     * source as two positional arguments, matching common OpenPGP CLI usage. */
    if (((options.user_command == cli::RnpUserCommand::Verify) ||
         (options.user_command == cli::RnpUserCommand::VerifyCat)) &&
        (parsed.positionals.size() == 2) && !options.source.present() &&
        rnp_has_detached_sig_extension(parsed.positionals[0])) {
        rnp.cfg().set_str(CFG_INFILE, parsed.positionals[0]);
        rnp.cfg().set_str(CFG_SOURCE, parsed.positionals[1]);
        return cli_rnp_t::ret_code(rnp_cmd(&rnp));
    }
    bool success = true;
    for (const auto &positional : parsed.positionals) {
        rnp.cfg().set_str(CFG_INFILE, positional);
        success = success && rnp_cmd(&rnp);
    }
    return cli_rnp_t::ret_code(success);
}
