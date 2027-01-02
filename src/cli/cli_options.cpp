/*
 * Copyright (c) 2026 Ribose Inc.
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
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "cli/cli_options.h"

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <utility>

#include "config.h"
#include "defaults.h"
#include "str-utils.h"

namespace cli {

namespace {

OptionSpec
make_option(App         app,
            int         id,
            const char *long_name,
            char        short_name,
            Arity       arity,
            ValueKind   kind,
            const char *metavar,
            const char *help_group,
            int         help_indent,
            const char *help,
            uint32_t    flags = 0)
{
    OptionSpec spec;
    spec.app = app;
    spec.id = id;
    spec.long_name = long_name;
    spec.short_name = short_name;
    spec.arity = arity;
    spec.value.kind = kind;
    if (metavar) {
        spec.metavar = metavar;
    }
    if (help_group) {
        spec.help_group = help_group;
    }
    spec.help_indent = help_indent;
    if (help) {
        spec.help = help;
        spec.man_text = help;
    }
    spec.flags = flags;
    return spec;
}

OptionSpec
with_alias(OptionSpec spec, const char *alias)
{
    spec.aliases.push_back(alias);
    return spec;
}

OptionSpec
with_aliases(OptionSpec spec, std::initializer_list<const char *> aliases)
{
    for (const char *alias : aliases) {
        spec.aliases.push_back(alias);
    }
    return spec;
}

OptionSpec
with_range(OptionSpec spec, int min_value, int max_value)
{
    spec.value.has_range = true;
    spec.value.min_value = min_value;
    spec.value.max_value = max_value;
    return spec;
}

OptionSpec
with_choices(OptionSpec                          spec,
             std::initializer_list<const char *> choices,
             bool                                case_insensitive = false)
{
    spec.value.kind = ValueKind::Choice;
    for (const char *choice : choices) {
        spec.value.choices.push_back(choice);
    }
    spec.value.case_insensitive = case_insensitive;
    return spec;
}

OptionSpec
with_error(OptionSpec spec, const char *error_format, int invalid_error_code = 0)
{
    spec.value.error_format = error_format;
    spec.value.invalid_error_code = invalid_error_code;
    return spec;
}

OptionSpec
with_default(OptionSpec spec, const char *value)
{
    spec.default_value = value;
    return spec;
}

OptionSpec
with_nonempty(OptionSpec spec)
{
    spec.value.must_be_nonempty = true;
    return spec;
}

/* The man page fragments are rendered by both asciidoctor and asciidoc-py
 * (see ci/check-man-pages.sh). asciidoc-py converts paired single quotes to
 * typographic quotes, so wording that must stay verbatim in the man page is
 * written with AsciiDoc markup that both toolchains render identically. */
OptionSpec
with_man_text(OptionSpec spec, const char *man_text)
{
    spec.man_text = man_text;
    return spec;
}

uint64_t
sop_bits(std::initializer_list<SopCommandBit> commands)
{
    uint64_t bits = 0;
    for (SopCommandBit bit : commands) {
        bits |= static_cast<uint64_t>(bit);
    }
    return bits;
}

std::vector<OptionSpec>
build_rnp_options()
{
    std::vector<OptionSpec> t;
    const char *            commands = "Commands";
    const char *            options = "Other options";

    /*
     * rnp option rows.
     *
     * Rows are emitted in help-group order: commands first, then the options
     * accepted by each command.  The table is also the single definition used
     * to build typed RnpOptions, render --help, and generate the man page
     * option fragment, so names, aliases, arity, value rules, defaults, and
     * help text must live here only.
     *
     * OPTION_COMMAND marks command selectors; OPTION_REPEATABLE allows a
     * literal option to be supplied more than once while preserving order.
     * OPTION_HIDDEN keeps compatibility aliases out of visible help while the
     * parser still accepts them.  Conditional flags reflect compile-time
     * features so help never advertises unsupported switches.  The same rows
     * also drive the per-command synopsis and the checked-in option fragment
     * used by the generated man pages, so a new option must be added here
     * rather than in a tool-specific parser.
     *
     * Preserve the declaration order: option conflicts are detected in parse
     * order, repeatable lists keep command-line ordering, and help groups are
     * emitted exactly in the order they first appear in this table.
     */
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_HELP,
                            "help",
                            'h',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "This help message.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_VERSION,
                            "version",
                            'V',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Print RNP version information.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_CAPABILITIES,
                            "capabilities",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Print the algorithm capability report as JSON.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_EXPLAIN_POLICY,
                            "explain-policy",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Explain the security policy rules in effect for an operation.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_ENCRYPT,
                            "encrypt",
                            'e',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Encrypt data using the public key(s).",
                            OPTION_COMMAND));
    t.push_back(with_nonempty(make_option(App::Rnp,
                                          RNP_OPT_RECIPIENT,
                                          "recipient",
                                          'r',
                                          Arity::Required,
                                          ValueKind::String,
                                          "key",
                                          commands,
                                          4,
                                          "Specify recipient's key via uid/keyid/fingerprint.",
                                          OPTION_REPEATABLE)));
    t.back().value.error_format = "Recipient should not be empty";
    t.push_back(
      make_option(App::Rnp,
                  RNP_OPT_V3_PKESK_ONLY,
                  "v3-pkesk-only",
                  '\0',
                  Arity::Optional,
                  ValueKind::Flag,
                  nullptr,
                  commands,
                  4,
                  "Only create v3 PKESK (otherwise v6 will be created if appropriate).",
                  OPTION_REQUIRES_CRYPTO_REFRESH));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ENABLE_V6_SKESK,
                            "enable-v6-skesk",
                            '\0',
                            Arity::Optional,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Enable creation of v6 SKESK if AEAD is used.",
                            OPTION_REQUIRES_CRYPTO_REFRESH));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_CIPHER,
                            "cipher",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "name",
                            commands,
                            4,
                            "Specify symmetric cipher, used for encryption."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_AEAD,
                            "aead",
                            '\0',
                            Arity::Optional,
                            ValueKind::String,
                            "[=EAX, OCB, GCM]",
                            commands,
                            4,
                            "Use AEAD for encryption."));
    t.back().value.allow_empty = true;
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_NO_PQC_SIGN_SUBKEY,
                            "no-pqc-sign-subkey",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Do not prefer the signer's PQC signing subkey for "
                            "encrypt-and-sign.",
                            OPTION_REQUIRES_PQC));
    t.push_back(with_error(make_option(App::Rnp,
                                       RNP_OPT_ZLEVEL,
                                       "",
                                       'z',
                                       Arity::Required,
                                       ValueKind::CompressionLevel,
                                       "0..9",
                                       commands,
                                       4,
                                       "Set the compression level."),
                           "Bad compression level: %s. Should be 0..9"));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ZALG_ZIP,
                            "zip",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Use the ZIP compression algorithm."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ZALG_ZLIB,
                            "zlib",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Use the ZLib compression algorithm."));
    t.push_back(with_alias(make_option(App::Rnp,
                                       RNP_OPT_ZALG_BZIP,
                                       "bzip",
                                       '\0',
                                       Arity::None,
                                       ValueKind::Flag,
                                       nullptr,
                                       commands,
                                       4,
                                       "Use the BZip2 compression algorithm."),
                           "bzip2"));
    t.push_back(
      with_aliases(make_option(App::Rnp,
                               RNP_OPT_ARMOR,
                               "armor",
                               '\0',
                               Arity::None,
                               ValueKind::Flag,
                               nullptr,
                               commands,
                               4,
                               "Apply ASCII armor to the encryption/signing output."),
                   {"ascii", "armour"}));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_NO_WRAP,
                            "no-wrap",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Do not wrap the output in a literal data packet."));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_SYMMETRIC,
                            "symmetric",
                            'c',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Encrypt data using the password(s).",
                            OPTION_COMMAND));
    t.push_back(with_error(make_option(App::Rnp,
                                       RNP_OPT_PASSWORDS,
                                       "passwords",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::PositiveInteger,
                                       "num",
                                       commands,
                                       4,
                                       "Encrypt to the specified number of passwords."),
                           "Incorrect value for --passwords option: %s"));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_SIGN,
                            "sign",
                            's',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Sign data. May be combined with encryption.",
                            OPTION_COMMAND));
    t.push_back(with_alias(make_option(App::Rnp,
                                       RNP_OPT_DETACH,
                                       "detach",
                                       '\0',
                                       Arity::None,
                                       ValueKind::Flag,
                                       nullptr,
                                       commands,
                                       4,
                                       "Produce detached signature."),
                           "detached"));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_TEXT,
                            "text",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Use canonical text document signature (signature type 0x01)."));
    t.push_back(
      make_option(App::Rnp,
                  RNP_OPT_TIMESTAMP,
                  "timestamp",
                  '\0',
                  Arity::None,
                  ValueKind::Flag,
                  nullptr,
                  commands,
                  4,
                  "Create a timestamp signature (type 0x40) over the input signature."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_USERID,
                            "userid",
                            'u',
                            Arity::Required,
                            ValueKind::String,
                            "uid",
                            commands,
                            4,
                            "Specify signing key(s) via uid/keyid/fingerprint.",
                            OPTION_REPEATABLE));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_HASH,
                            "hash",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "alg",
                            commands,
                            4,
                            "Specify hash algorithm, used during signing."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ALLOW_WEAK_HASH,
                            "allow-weak-hash",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Allow usage of a weak hash algorithm."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ALLOW_SHA1_KEY_SIGS,
                            "allow-sha1-key-sigs",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Allow usage of a SHA-1 key signatures."));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_CLEARSIGN,
                            "clearsign",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Cleartext-sign data.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_DECRYPT,
                            "decrypt",
                            'd',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Decrypt and output data, verifying signatures.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ALLOW_UNPROTECTED,
                            "allow-unprotected",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Allow decryption of data without integrity protection."));
    t.push_back(make_option(
      App::Rnp,
      RNP_OPT_AUTHENTICATED_OUTPUT,
      "authenticated-output",
      '\0',
      Arity::None,
      ValueKind::Flag,
      nullptr,
      commands,
      4,
      "Hold decrypted output in memory until its integrity is verified (4 MiB limit)."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_UNWRAP,
                            "unwrap",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Process only the outermost OpenPGP stream layer."));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_VERIFY,
                            "verify",
                            'v',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Verify signatures, without outputting data.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_VERIFY_CAT,
                            "verify-cat",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Verify signatures, and output the data (like --decrypt, "
                            "but for signed-only or detached-signature messages).",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_SOURCE,
                            "source",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "file",
                            commands,
                            4,
                            "Specify source for the detached signature."));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_DEARMOR,
                            "dearmor",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Strip ASCII armor from the data, outputting binary.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_ENARMOR,
                            "enarmor",
                            '\0',
                            Arity::Optional,
                            ValueKind::String,
                            "[=msg|pubkey|seckey|sign]",
                            commands,
                            2,
                            "Add ASCII armor to the data.",
                            OPTION_COMMAND));
    t.back().value.allow_empty = true;
    t.push_back(make_option(App::Rnp,
                            RNP_CMD_LIST_PACKETS,
                            "list-packets",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "List OpenPGP packets from the input.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_JSON,
                            "json",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Use JSON output instead of human-readable."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_GRIPS,
                            "grips",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Dump key fingerprints and grips."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_MPIS,
                            "mpi",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Dump MPI values from packets (key material is not masked)."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_RAW,
                            "raw",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Dump raw packet contents as well (cannot be combined with "
                            "--strip-confidential)."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_STRIP_CONFIDENTIAL,
                            "strip-confidential",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Mask confidential values: user IDs, key IDs, fingerprints and "
                            "grips are replaced with placeholders; masked JSON values are "
                            "placeholder strings, not hex."));

    t.push_back(with_alias(make_option(App::Rnp,
                                       RNP_OPT_HOMEDIR,
                                       "homedir",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::String,
                                       "path",
                                       options,
                                       2,
                                       "Override home directory (default is ~/.rnp/)."),
                           "home"));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_KEYFILE,
                            "keyfile",
                            'f',
                            Arity::Required,
                            ValueKind::String,
                            "file",
                            options,
                            2,
                            "Load key(s) only from the file specified."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_OUTPUT,
                            "output",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "[file, -]",
                            options,
                            2,
                            "Write data to the specified file or stdout."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_OVERWRITE,
                            "overwrite",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Overwrite output file without a prompt."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_PASSWORD,
                            "password",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "password",
                            options,
                            2,
                            "Password used during operation."));
    t.back().value.allow_empty = true;
    t.push_back(with_error(make_option(App::Rnp,
                                       RNP_OPT_PASS_FD,
                                       "pass-fd",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::FileDescriptor,
                                       "num",
                                       options,
                                       2,
                                       "Read password(s) from the file descriptor."),
                           "Invalid file descriptor: %s"));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_SHARES,
                            "shares",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "file",
                            options,
                            2,
                            "Passphrase share file(s) to unlock protected keys.",
                            OPTION_REPEATABLE));
    t.push_back(with_alias(make_option(App::Rnp,
                                       RNP_OPT_SHARE_PASSPHRASE,
                                       "share-passphrase",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::String,
                                       "passphrase",
                                       options,
                                       2,
                                       "Passphrase protecting a passphrase share.",
                                       OPTION_REPEATABLE),
                           "share-password"));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_RESULTS,
                            "results",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "file",
                            options,
                            2,
                            "Write operation results to the specified file."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_RECEIPT,
                            "receipt",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "file",
                            options,
                            2,
                            "Write a signed operation receipt (JSON plus .sig) to file."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_RECEIPT_KEY,
                            "receipt-key",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "key",
                            options,
                            2,
                            "Sign the operation receipt with the specified key."));
    t.push_back(
      with_default(with_error(with_man_text(make_option(App::Rnp,
                                                        RNP_OPT_NUMTRIES,
                                                        "numtries",
                                                        '\0',
                                                        Arity::Required,
                                                        ValueKind::PasswordAttempts,
                                                        "num|unlimited",
                                                        options,
                                                        2,
                                                        "Number of password attempts, or "
                                                        "'unlimited'."),
                                            "Number of password attempts, or `unlimited`."),
                              "Incorrect value for --numtries option: %s"),
                   "3"));
    t.push_back(with_error(make_option(App::Rnp,
                                       RNP_OPT_S2K_ITER,
                                       "s2k-iterations",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::PositiveInteger,
                                       "num",
                                       options,
                                       2,
                                       "Set the number of iterations for the S2K process."),
                           "Wrong iterations value: %s"));
    t.push_back(with_error(make_option(App::Rnp,
                                       RNP_OPT_S2K_MSEC,
                                       "s2k-msec",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::PositiveInteger,
                                       "msec",
                                       options,
                                       2,
                                       "Calculate S2K iterations based on a provided time in "
                                       "milliseconds."),
                           "Invalid s2k msec value: %s"));
    t.push_back(with_error(with_range(make_option(App::Rnp,
                                                  RNP_OPT_AEAD_CHUNK_BITS,
                                                  "aead-chunk-bits",
                                                  '\0',
                                                  Arity::Required,
                                                  ValueKind::Integer,
                                                  "bits",
                                                  options,
                                                  2,
                                                  "Set AEAD chunk size bits, from 0 to 16."),
                                      0,
                                      16),
                           "Wrong argument value %s for aead-chunk-bits, must be 0..16."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_CREATION,
                            "creation",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "time",
                            options,
                            2,
                            "Override signature creation time."));
    t.push_back(with_alias(make_option(App::Rnp,
                                       RNP_OPT_EXPIRATION,
                                       "expiration",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::String,
                                       "time",
                                       options,
                                       2,
                                       "Set signature expiration time."),
                           "expiry"));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_KEYSTORE_FORMAT,
                            "keystore-format",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "format",
                            options,
                            2,
                            "Set keystore format (GPG, KBX, G10 or GPG21)."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_NOTTY,
                            "notty",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Do not output anything to the TTY."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_CURRENT_TIME,
                            "current-time",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "time",
                            options,
                            2,
                            "Override system's time."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_SET_FILENAME,
                            "set-filename",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "name",
                            options,
                            2,
                            "Override file name, stored inside of OpenPGP message."));
    t.push_back(
      make_option(App::Rnp,
                  RNP_OPT_FOR_YOUR_EYES_ONLY,
                  "for-your-eyes-only",
                  '\0',
                  Arity::None,
                  ValueKind::Flag,
                  nullptr,
                  options,
                  2,
                  "Mark message as for your eyes only (store _CONSOLE as filename)."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_FORCE,
                            "force",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Force operation (for example, writing a for-your-eyes-only "
                            "message to a file)."));
    t.push_back(
      make_option(App::Rnp,
                  RNP_OPT_PERMISSIVE,
                  "permissive",
                  '\0',
                  Arity::None,
                  ValueKind::Flag,
                  nullptr,
                  options,
                  2,
                  "Skip keys/signatures which fail to parse during keyring loading."));
    t.push_back(with_nonempty(with_man_text(
      make_option(App::Rnp,
                  RNP_OPT_SECURITY_PROFILE,
                  "security-profile",
                  '\0',
                  Arity::Required,
                  ValueKind::String,
                  "preset",
                  options,
                  2,
                  "Apply a named security policy preset: classical, "
                  "hybrid, pq-only, no-pq, fips, de-vs, or a '+' composition "
                  "such as default+no-pq."),
      "Apply a named security policy preset: classical, hybrid, pq-only, no-pq, fips, "
      "de-vs, or a `+` composition such as default+no-pq.")));
    t.push_back(with_nonempty(make_option(App::Rnp,
                                          RNP_OPT_POLICY_FILE,
                                          "policy-file",
                                          '\0',
                                          Arity::Required,
                                          ValueKind::String,
                                          "file",
                                          options,
                                          2,
                                          "Load additional security rules from a JSON policy "
                                          "file.")));
    t.push_back(with_nonempty(with_man_text(
      make_option(App::Rnp,
                  RNP_OPT_SYSTEM_CRYPTO_POLICY_FILE,
                  "system-crypto-policy-file",
                  '\0',
                  Arity::Required,
                  ValueKind::String,
                  "file",
                  options,
                  2,
                  "Load a system crypto-policy configuration file (locked rules)."),
      "Load a system crypto-policy configuration file using the key = value format documented "
      "in the security chapter of the RNP documentation. Rules are tagged with the _system_ "
      "origin and are locked by default.")));
    t.push_back(with_choices(make_option(App::Rnp,
                                         RNP_OPT_OPERATION,
                                         "operation",
                                         '\0',
                                         Arity::Required,
                                         ValueKind::Choice,
                                         "op",
                                         options,
                                         2,
                                         "Operation to explain with --explain-policy: sign, "
                                         "verify, encrypt, decrypt or generate-key."),
                             {"sign",
                              "sign-data",
                              "sign-key",
                              "verify",
                              "verify-data",
                              "verify-key",
                              "encrypt",
                              "decrypt",
                              "generate-key",
                              "key-generation",
                              "keygen",
                              "generate"}));
    t.back().value.error_format =
      "unknown operation '%s'; expected sign, verify, encrypt, decrypt or generate-key";
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ALGORITHM,
                            "algorithm",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "alg",
                            options,
                            2,
                            "Algorithm to explain with --explain-policy."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_KEY_BITS,
                            "key-bits",
                            '\0',
                            Arity::Required,
                            ValueKind::PositiveInteger,
                            "bits",
                            options,
                            2,
                            "Subject key or digest size in bits for --explain-policy."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_CURVE,
                            "curve",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "name",
                            options,
                            2,
                            "Subject curve name for --explain-policy."));
    t.push_back(with_error(with_range(make_option(App::Rnp,
                                                  RNP_OPT_KEY_VERSION,
                                                  "key-version",
                                                  '\0',
                                                  Arity::Required,
                                                  ValueKind::Integer,
                                                  "ver",
                                                  options,
                                                  2,
                                                  "Subject key or packet version for "
                                                  "--explain-policy (4 or 6)."),
                                      4,
                                      6),
                           "Wrong argument value %s for key-version, must be 4 or 6."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_STRENGTH,
                            "strength",
                            '\0',
                            Arity::Required,
                            ValueKind::PositiveInteger,
                            "bits",
                            options,
                            2,
                            "Subject security strength in bits for --explain-policy."));
    t.push_back(with_error(with_range(make_option(App::Rnp,
                                                  RNP_OPT_PQC_CATEGORY,
                                                  "pqc-category",
                                                  '\0',
                                                  Arity::Required,
                                                  ValueKind::Integer,
                                                  "n",
                                                  options,
                                                  2,
                                                  "Subject post-quantum NIST category for "
                                                  "--explain-policy (0-5)."),
                                      0,
                                      5),
                           "Wrong argument value %s for pqc-category, must be 0..5."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_USAGE,
                            "usage",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "purpose",
                            options,
                            2,
                            "Subject hash use/purpose for --explain-policy."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_KEY_USAGE,
                            "key-usage",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "usage",
                            options,
                            2,
                            "Subject key usage for --explain-policy."));
    t.push_back(
      make_option(App::Rnp,
                  RNP_OPT_INTEGRITY,
                  "integrity",
                  '\0',
                  Arity::Required,
                  ValueKind::String,
                  "mode",
                  options,
                  2,
                  "Subject integrity mode for --explain-policy: mdc, aead or none."));
    t.push_back(with_error(with_range(make_option(App::Rnp,
                                                  RNP_OPT_SEIPD_VERSION,
                                                  "seipd-version",
                                                  '\0',
                                                  Arity::Required,
                                                  ValueKind::Integer,
                                                  "ver",
                                                  options,
                                                  2,
                                                  "Subject SEIPD version for --explain-policy "
                                                  "(1 or 2)."),
                                      1,
                                      2),
                           "Wrong argument value %s for seipd-version, must be 1 or 2."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_S2K_TYPE,
                            "s2k-type",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "type",
                            options,
                            2,
                            "Subject S2K type for --explain-policy."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_SUBJECT_S2K_ITERATIONS,
                            "subject-s2k-iterations",
                            '\0',
                            Arity::Required,
                            ValueKind::PositiveInteger,
                            "num",
                            options,
                            2,
                            "Subject S2K iteration count for --explain-policy."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_SUBJECT_CREATED,
                            "subject-created",
                            '\0',
                            Arity::Required,
                            ValueKind::Integer,
                            "time",
                            options,
                            2,
                            "Subject creation timestamp for --explain-policy."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ALLOW_OLD_CIPHERS,
                            "allow-old-ciphers",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Allow to use 64-bit ciphers (CAST5, 3DES, IDEA, BLOWFISH)."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ALLOW_LEGACY_ENCRYPTION,
                            "allow-legacy-encryption",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Allow deprecated PKCS#1 v1.5 public-key encryption."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_ALLOW_HIDDEN,
                            "allow-hidden",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Allow hidden recipient support."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_COREDUMPS,
                            "coredumps",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Allow core dumps instead of disabling them."));
    t.push_back(make_option(App::Rnp,
                            RNP_OPT_DEBUG,
                            "debug",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "arg",
                            nullptr,
                            0,
                            "Deprecated; accepted and ignored.",
                            OPTION_HIDDEN));

    return t;
}

std::vector<OptionSpec>
build_rnpkeys_options()
{
    std::vector<OptionSpec> t;
    const char *            commands = "Commands";
    const char *            options = "Other options";

    /*
     * rnpkeys option rows.
     *
     * Follows the same row conventions as the rnp table above: command
     * selectors and options are declared once with their short/long names,
     * aliases, arity, value validation, defaults, and help text.  The
     * generator uses this table for both rnpkeys --help and the rnpkeys man
     * page fragment, while handle_keys_option maps each identifier to the
     * typed RnpkeysOptions structure.
     *
     * Keep rows in help-group order and keep command selectors before regular
     * options.  Where an option is an older spelling of another switch, use
     * with_alias or with_aliases so both forms share one parser entry.  Rows
     * that exist only for command-line compatibility are flagged OPTION_HIDDEN
     * instead of being removed, preserving existing scripts and scripted
     * error messages.
     */
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_HELP,
                            "help",
                            'h',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "This help message.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_VERSION,
                            "version",
                            'V',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Print RNP version information.",
                            OPTION_COMMAND));
    t.push_back(with_aliases(make_option(App::Rnpkeys,
                                         RNPKEYS_CMD_GENERATE_KEY,
                                         "generate-key",
                                         'g',
                                         Arity::Optional,
                                         ValueKind::Flag,
                                         nullptr,
                                         commands,
                                         2,
                                         "Generate a new keypair (default is RSA).",
                                         OPTION_COMMAND),
                             {"gen", "gen-key", "generate"}));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_USERID,
                            "userid",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "userid",
                            commands,
                            4,
                            "Specify key's userid.",
                            OPTION_REPEATABLE));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_ALG,
                            "alg",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "algorithm",
                            commands,
                            4,
                            "Set primary key algorithm (default is RSA)."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_SUB_ALG,
                            "sub-alg",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "algorithm",
                            commands,
                            4,
                            "Add a subkey with the specified algorithm."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_EXPERT,
                            "expert",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Select key type, size, and additional parameters."));
    {
        std::string numbits_help = std::string("Override default key size (") +
                                   std::to_string(DEFAULT_RSA_NUMBITS) + ").";
        OptionSpec numbits = make_option(App::Rnpkeys,
                                         RNPKEYS_OPT_NUMBITS,
                                         "numbits",
                                         '\0',
                                         Arity::Required,
                                         ValueKind::KeyBits,
                                         "bits",
                                         commands,
                                         4,
                                         numbits_help.c_str());
        t.push_back(with_error(std::move(numbits), "wrong bits value: %s"));
    }
    {
        std::string sub_numbits_help = std::string("Override default subkey size (") +
                                       std::to_string(DEFAULT_RSA_NUMBITS) + ").";
        OptionSpec sub_numbits = make_option(App::Rnpkeys,
                                             RNPKEYS_OPT_SUB_NUMBITS,
                                             "sub-numbits",
                                             '\0',
                                             Arity::Required,
                                             ValueKind::KeyBits,
                                             "bits",
                                             commands,
                                             4,
                                             sub_numbits_help.c_str());
        t.push_back(with_error(std::move(sub_numbits), "wrong bits value: %s"));
    }
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_EXPIRATION,
                            "expiration",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "time",
                            commands,
                            4,
                            "Set key and subkey expiration time."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_CIPHER,
                            "cipher",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "cipher",
                            commands,
                            4,
                            "Set cipher used to encrypt a secret key."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_HASH,
                            "hash",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "hash",
                            commands,
                            4,
                            "Set hash which is used for key derivation."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_ALLOW_WEAK_HASH,
                            "allow-weak-hash",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Allow usage of a weak hash algorithm."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_ALLOW_SHA1_KEY_SIGS,
                            "allow-sha1-key-sigs",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Allow usage of a SHA-1 key signatures."));
    t.push_back(with_choices(
      with_error(make_option(App::Rnpkeys,
                             RNPKEYS_CMD_LIST_KEYS,
                             "list-keys",
                             'l',
                             Arity::Optional,
                             ValueKind::Choice,
                             "format",
                             commands,
                             2,
                             "List keys in the keyrings (format: pretty, gpg or json; "
                             "default pretty).",
                             OPTION_COMMAND),
                 "invalid --list-keys format '%s' (expected pretty, gpg or json)"),
      {"pretty", "gpg", "json"}));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_SECRET,
                            "secret",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "List or export secret keys instead of public ones."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_WITH_SIGS,
                            "with-sigs",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "List signatures as well."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_IMPORT,
                            "import",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Import keys or signatures.",
                            OPTION_COMMAND));
    t.push_back(with_alias(make_option(App::Rnpkeys,
                                       RNPKEYS_CMD_IMPORT_KEYS,
                                       "import-keys",
                                       '\0',
                                       Arity::None,
                                       ValueKind::Flag,
                                       nullptr,
                                       commands,
                                       2,
                                       "Import keys.",
                                       OPTION_COMMAND),
                           "import-key"));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_IMPORT_SIGS,
                            "import-sigs",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Import signatures.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_PERMISSIVE,
                            "permissive",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Skip erroring keys/sigs instead of failing."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_EXPORT_KEY,
                            "export-key",
                            '\0',
                            Arity::Optional,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Export a key.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_EXPORT_KEY,
                            "export",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            nullptr,
                            0,
                            "Alias for --export-key.",
                            OPTION_HIDDEN));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_EXPORT_AUTOCRYPT_KEY,
                            "export-autocrypt-key",
                            '\0',
                            Arity::Optional,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Export a key in Autocrypt format.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_EXPORT_REV,
                            "export-rev",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Export a key's revocation.",
                            OPTION_COMMAND));
    t.back().aliases.push_back("export-revocation");
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_REV_TYPE,
                            "rev-type",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "type",
                            commands,
                            4,
                            "Set revocation type."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_REV_REASON,
                            "rev-reason",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "reason",
                            commands,
                            4,
                            "Human-readable reason for revocation."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_REVOKE_KEY,
                            "revoke-key",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Revoke a key specified.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_REMOVE_KEY,
                            "remove-key",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Remove a key specified.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_EDIT_KEY,
                            "edit-key",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Edit key properties.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_ADD_SUBKEY,
                            "add-subkey",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Add new subkey."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_ADD_PHOTO,
                            "add-photo",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "FILE",
                            commands,
                            4,
                            "Add photo ID to the key."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_CHK_CV25519_BITS,
                            "check-cv25519-bits",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Check whether Cv25519 subkey bits are correct."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_FIX_CV25519_BITS,
                            "fix-cv25519-bits",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Fix Cv25519 subkey bits."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_SET_EXPIRE,
                            "set-expire",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "time",
                            commands,
                            4,
                            "Set key expiration time."));
    t.push_back(
      make_option(App::Rnpkeys,
                  RNPKEYS_OPT_SET_REVOKER,
                  "set-revoker",
                  '\0',
                  Arity::Required,
                  ValueKind::String,
                  "KEY",
                  commands,
                  4,
                  "Set designated revoker key for the key. Requires the primary secret key."));
    t.push_back(make_option(
      App::Rnpkeys,
      RNPKEYS_OPT_CLEAR_REVOKER,
      "clear-revoker",
      '\0',
      Arity::None,
      ValueKind::Flag,
      nullptr,
      commands,
      4,
      "Remove designated revoker signatures from the key. Requires the primary secret key."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_SHOW_PHOTO,
                            "showphoto",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Extract the photo ID of the key.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_AUDIT,
                            "audit",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Audit keys against the security profile.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_SPLIT_PASSPHRASE,
                            "split-passphrase",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Split a key's unlock secret into M-of-N passphrase shares.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_CMD_MIGRATE_PQC,
                            "migrate-pqc",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            2,
                            "Migrate keys to post-quantum (version 6) keys.",
                            OPTION_COMMAND));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_DRY_RUN,
                            "dry-run",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Report what --migrate-pqc would do without changing the "
                            "keyrings."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_BATCH,
                            "batch",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            commands,
                            4,
                            "Run without prompts."));
    t.push_back(with_aliases(make_option(App::Rnpkeys,
                                         RNPKEYS_CMD_REBUILD_KEYRING_CACHE,
                                         "rebuild-keyring-cache",
                                         '\0',
                                         Arity::None,
                                         ValueKind::Flag,
                                         nullptr,
                                         commands,
                                         2,
                                         "Rebuild the parsed keyring cache.",
                                         OPTION_COMMAND),
                             {"rebuild-cache"}));

    t.push_back(with_alias(make_option(App::Rnpkeys,
                                       RNPKEYS_OPT_HOMEDIR,
                                       "homedir",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::String,
                                       "dir",
                                       options,
                                       2,
                                       "Override home directory (default is ~/.rnp/)."),
                           "home"));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_PASSWORD,
                            "password",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "password",
                            options,
                            2,
                            "Password, which should be used during operation."));
    t.back().value.allow_empty = true;
    t.push_back(with_error(make_option(App::Rnpkeys,
                                       RNPKEYS_OPT_PASS_FD,
                                       "pass-fd",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::FileDescriptor,
                                       "num",
                                       options,
                                       2,
                                       "Read password(s) from the file descriptor."),
                           "Invalid file descriptor: %s"));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_SHARES,
                            "shares",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "file|num",
                            options,
                            2,
                            "Share file(s) to unlock with, or share count with "
                            "--split-passphrase.",
                            OPTION_REPEATABLE));
    t.push_back(with_error(with_range(make_option(App::Rnpkeys,
                                                  RNPKEYS_OPT_THRESHOLD,
                                                  "threshold",
                                                  '\0',
                                                  Arity::Required,
                                                  ValueKind::Integer,
                                                  "num",
                                                  options,
                                                  2,
                                                  "Number of shares required to reconstruct "
                                                  "(with --split-passphrase)."),
                                      2,
                                      255),
                           "Invalid threshold value: %s"));
    t.push_back(with_alias(make_option(App::Rnpkeys,
                                       RNPKEYS_OPT_SHARE_PASSPHRASE,
                                       "share-passphrase",
                                       '\0',
                                       Arity::Required,
                                       ValueKind::String,
                                       "passphrase",
                                       options,
                                       2,
                                       "Passphrase protecting a passphrase share.",
                                       OPTION_REPEATABLE),
                           "share-password"));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_FORCE,
                            "force",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Force operation (like secret key removal)."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_KEYFILE,
                            "keyfile",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "file",
                            options,
                            2,
                            "Load key(s) only from the file specified."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_OUTPUT,
                            "output",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "[file, -]",
                            options,
                            2,
                            "Write data to the specified file or stdout."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_OVERWRITE,
                            "overwrite",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Overwrite output file without a prompt."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_RESULTS,
                            "results",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "file",
                            options,
                            2,
                            "Write operation results to the specified file."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_NOTTY,
                            "notty",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Do not write anything to the TTY."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_VERBOSE,
                            "verbose",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Print additional information about the ongoing operation."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_JSON,
                            "json",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Print machine-readable JSON output (with --audit or "
                            "--list-keys)."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_CURRENT_TIME,
                            "current-time",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "time",
                            options,
                            2,
                            "Override system's time."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_ALLOW_OLD_CIPHERS,
                            "allow-old-ciphers",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Allow to use 64-bit ciphers (CAST5, 3DES, IDEA, BLOWFISH)."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_KEYSTORE_FORMAT,
                            "keystore-format",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "format",
                            options,
                            2,
                            "Set keystore format (GPG, KBX, G10 or GPG21)."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_S2K_ITER,
                            "s2k-iterations",
                            '\0',
                            Arity::Required,
                            ValueKind::PositiveInteger,
                            "num",
                            options,
                            2,
                            "Set the number of iterations for the S2K process."));
    t.back().value.error_format = "Wrong iterations value: %s";
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_S2K_MSEC,
                            "s2k-msec",
                            '\0',
                            Arity::Required,
                            ValueKind::PositiveInteger,
                            "msec",
                            options,
                            2,
                            "Calculate S2K iterations based on a provided time in "
                            "milliseconds."));
    t.back().value.error_format = "Invalid s2k msec value: %s";
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_COREDUMPS,
                            "coredumps",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            options,
                            2,
                            "Allow core dumps instead of disabling them."));
    t.push_back(make_option(App::Rnpkeys,
                            RNPKEYS_OPT_DEBUG,
                            "debug",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "arg",
                            nullptr,
                            0,
                            "Deprecated; accepted and ignored.",
                            OPTION_HIDDEN));

    return t;
}

std::vector<OptionSpec>
build_rnpsop_options()
{
    std::vector<OptionSpec> t;
    const char *            sop = "Options";
    const uint64_t          all_sop = SOP_CMD_ALL;

    /*
     * rnpsop option rows.
     *
     * Every row carries the stateless OpenPGP subcommand mask it belongs to;
     * render_help uses that mask to emit the per-subcommand synopsis while the
     * shared parser rejects rows used with the wrong subcommand.  all_sop is
     * the all-subcommands mask used by general options, and the OPTION_*
     * flags are applied after rows are created where a row needs to refine
     * its availability.
     *
     * The rows deliberately stay in the order shared by the SOPv man page
     * fragments.  Options implemented by the SOPv C API use the same names and
     * value rules as the shared parser, while compatibility-only options are
     * committed to the same table so validation never diverges between the
     * native CLIs and the SOP front end.
     */
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_EXTENDED,
                            "extended",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Report extended version information.",
                            OPTION_HIDDEN));
    t.back().subcommands = sop_bits({SOP_CMD_VERSION});
    t.back().flags = 0;
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_BACKEND,
                            "backend",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Report backend information.",
                            OPTION_HIDDEN));
    t.back().subcommands = sop_bits({SOP_CMD_VERSION});
    t.back().flags = 0;
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_SOP_SPEC,
                            "sop-spec",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Report the targeted SOP specification.",
                            OPTION_HIDDEN));
    t.back().subcommands = sop_bits({SOP_CMD_VERSION});
    t.back().flags = 0;
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_SOPV,
                            "sopv",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Report the supported sopv interface version.",
                            OPTION_HIDDEN));
    t.back().subcommands = sop_bits({SOP_CMD_VERSION});
    t.back().flags = 0;
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_DEBUG,
                            "debug",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            nullptr,
                            0,
                            "Enable debug diagnostics.",
                            OPTION_HIDDEN));
    t.back().subcommands = all_sop;
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_NOT_BEFORE,
                            "not-before",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "DATE",
                            sop,
                            2,
                            "Ignore signatures created before DATE."));
    t.back().subcommands = sop_bits({SOP_CMD_VERIFY, SOP_CMD_INLINE_VERIFY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_NOT_AFTER,
                            "not-after",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "DATE",
                            sop,
                            2,
                            "Ignore signatures created after DATE."));
    t.back().subcommands = sop_bits({SOP_CMD_VERIFY, SOP_CMD_INLINE_VERIFY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_VERIFICATIONS_OUT,
                            "verifications-out",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "VERIFICATIONS",
                            sop,
                            2,
                            "Write verification results to VERIFICATIONS."));
    t.back().subcommands = sop_bits({SOP_CMD_INLINE_VERIFY, SOP_CMD_DECRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_VERIFY_OUT,
                            "verify-out",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "VERIFICATIONS",
                            sop,
                            2,
                            "Deprecated alias for --verifications-out.",
                            OPTION_HIDDEN));
    t.back().subcommands = sop_bits({SOP_CMD_DECRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_VERIFY_WITH,
                            "verify-with",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "CERTS",
                            sop,
                            2,
                            "Verify signatures using CERTS.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_DECRYPT});
    t.push_back(make_option(
      App::Rnpsop,
      SOP_OPT_AUTHENTICATED_OUTPUT,
      "authenticated-output",
      '\0',
      Arity::None,
      ValueKind::Flag,
      nullptr,
      sop,
      2,
      "Hold decrypted output in memory until its integrity is verified (4 MiB limit)."));
    t.back().subcommands = sop_bits({SOP_CMD_DECRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_VERIFY_NOT_BEFORE,
                            "verify-not-before",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "DATE",
                            sop,
                            2,
                            "Ignore signatures created before DATE."));
    t.back().subcommands = sop_bits({SOP_CMD_DECRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_VERIFY_NOT_AFTER,
                            "verify-not-after",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "DATE",
                            sop,
                            2,
                            "Ignore signatures created after DATE."));
    t.back().subcommands = sop_bits({SOP_CMD_DECRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_RESOURCE_LIMIT,
                            "resource-limit",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "NAME=VALUE",
                            sop,
                            2,
                            "Set a verification resource limit (repeatable).",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_VERIFY, SOP_CMD_INLINE_VERIFY, SOP_CMD_DECRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_ADDR_SPEC_ONLY,
                            "addr-spec-only",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Compare only the addr-spec part of the user ID."));
    t.back().subcommands = sop_bits({SOP_CMD_VALIDATE_USERID});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_VALIDATE_AT,
                            "validate-at",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "DATE",
                            sop,
                            2,
                            "Validate at DATE."));
    t.back().subcommands = sop_bits({SOP_CMD_VALIDATE_USERID});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_NO_ARMOR,
                            "no-armor",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Do not ASCII-armor the output."));
    t.back().subcommands = sop_bits({SOP_CMD_EXTRACT_CERT,
                                     SOP_CMD_INLINE_DETACH,
                                     SOP_CMD_SIGN,
                                     SOP_CMD_INLINE_SIGN,
                                     SOP_CMD_ENCRYPT,
                                     SOP_CMD_GENERATE_KEY,
                                     SOP_CMD_REVOKE_KEY,
                                     SOP_CMD_CERTIFY_USERID,
                                     SOP_CMD_MERGE_CERTS,
                                     SOP_CMD_CHANGE_KEY_PASSWORD,
                                     SOP_CMD_UPDATE_KEY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_SIGNATURES_OUT,
                            "signatures-out",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "SIGNATURES",
                            sop,
                            2,
                            "Write detached signature(s) to SIGNATURES."));
    t.back().subcommands = sop_bits({SOP_CMD_INLINE_DETACH});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_MICALG_OUT,
                            "micalg-out",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "MICALG",
                            sop,
                            2,
                            "Write the message integrity algorithm to MICALG."));
    t.back().subcommands = sop_bits({SOP_CMD_SIGN});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_WITH_KEY_PASSWORD,
                            "with-key-password",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "PASSWORD",
                            sop,
                            2,
                            "Read a key password from PASSWORD.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_VERIFY,
                                     SOP_CMD_INLINE_VERIFY,
                                     SOP_CMD_SIGN,
                                     SOP_CMD_INLINE_SIGN,
                                     SOP_CMD_ENCRYPT,
                                     SOP_CMD_DECRYPT,
                                     SOP_CMD_REVOKE_KEY,
                                     SOP_CMD_CERTIFY_USERID,
                                     SOP_CMD_UPDATE_KEY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_WITH_KEY_PASSWORD,
                            "with-key-password",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "PASSWORD",
                            sop,
                            2,
                            "Read the key password from PASSWORD."));
    t.back().subcommands = sop_bits({SOP_CMD_GENERATE_KEY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_CONFIRM_KEY_PASSWORD,
                            "confirm-key-password",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "PASSWORD",
                            sop,
                            2,
                            "Confirm that the password unlocks the secret key material.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_EXTRACT_CERT});
    {
        OptionSpec as_simple =
          with_choices(make_option(App::Rnpsop,
                                   SOP_OPT_AS,
                                   "as",
                                   '\0',
                                   Arity::Required,
                                   ValueKind::Choice,
                                   "{binary|text}",
                                   sop,
                                   2,
                                   "Treat the payload as binary or text."),
                       {"binary", "text"});
        as_simple.value.error_format = "invalid --as value '%s'";
        as_simple.value.invalid_error_code = 41;
        as_simple.subcommands = sop_bits({SOP_CMD_SIGN, SOP_CMD_ENCRYPT});
        t.push_back(as_simple);
        OptionSpec as_inline = with_choices(make_option(App::Rnpsop,
                                                        SOP_OPT_AS,
                                                        "as",
                                                        '\0',
                                                        Arity::Required,
                                                        ValueKind::Choice,
                                                        "{binary|text|clearsigned}",
                                                        sop,
                                                        2,
                                                        "Treat the payload as binary, text or "
                                                        "clearsigned."),
                                            {"binary", "text", "clearsigned"});
        as_inline.value.error_format = "invalid --as value '%s'";
        as_inline.value.invalid_error_code = 41;
        as_inline.subcommands = sop_bits({SOP_CMD_INLINE_SIGN});
        t.push_back(as_inline);
    }
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_WITH_PASSWORD,
                            "with-password",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "PASSWORD",
                            sop,
                            2,
                            "Read a password from PASSWORD.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_ENCRYPT, SOP_CMD_DECRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_WITH_KEY,
                            "with-key",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "KEYS",
                            sop,
                            2,
                            "Encrypt with the secret keys in KEYS.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_ENCRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_SIGN_WITH,
                            "sign-with",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "KEYS",
                            sop,
                            2,
                            "Sign with the secret keys in KEYS.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_ENCRYPT});
    t.push_back(with_choices(make_option(App::Rnpsop,
                                         SOP_OPT_PROFILE,
                                         "profile",
                                         '\0',
                                         Arity::Required,
                                         ValueKind::Choice,
                                         "PROFILE",
                                         sop,
                                         2,
                                         "Use the named profile."),
                             {"default",
                              "compatibility",
                              "performance",
                              "security",
                              "rfc4880",
                              "rfc9580",
                              "rfc9980",
                              "librepgp",
                              "librepgp-compatibility",
                              "v5",
                              "draft-dkg-openpgp-compat-2026-02"}));
    t.back().value.error_format = "unsupported profile '%s'";
    t.back().value.invalid_error_code = 89;
    t.back().subcommands =
      sop_bits({SOP_CMD_ENCRYPT, SOP_CMD_GENERATE_KEY, SOP_CMD_UPDATE_KEY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_SESSION_KEY_OUT,
                            "session-key-out",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "SESSIONKEY",
                            sop,
                            2,
                            "Write the session key to SESSIONKEY."));
    t.back().subcommands = sop_bits({SOP_CMD_ENCRYPT, SOP_CMD_DECRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_WITH_SESSION_KEY,
                            "with-session-key",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "SESSIONKEY",
                            sop,
                            2,
                            "Decrypt using the session key in SESSIONKEY.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_DECRYPT});
    t.push_back(with_choices(make_option(App::Rnpsop,
                                         SOP_OPT_FOR,
                                         "for",
                                         '\0',
                                         Arity::Required,
                                         ValueKind::Choice,
                                         "{storage|communications|any}",
                                         sop,
                                         2,
                                         "Select the intended use of the ciphertext."),
                             {"storage", "communications", "any"}));
    t.back().value.error_format = "invalid --for value '%s'";
    t.back().value.invalid_error_code = 41;
    t.back().subcommands = sop_bits({SOP_CMD_ENCRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_SIGNING_ONLY,
                            "signing-only",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Generate or update a signing-only key."));
    t.back().subcommands = sop_bits({SOP_CMD_GENERATE_KEY, SOP_CMD_UPDATE_KEY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_USERID,
                            "userid",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "USERID",
                            sop,
                            2,
                            "Certify USERID.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_CERTIFY_USERID});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_NO_REQUIRE_SELF_SIG,
                            "no-require-self-sig",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Allow certifying a user ID without a valid self-signature."));
    t.back().subcommands = sop_bits({SOP_CMD_CERTIFY_USERID});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_NEW_KEY_PASSWORD,
                            "new-key-password",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "PASSWORD",
                            sop,
                            2,
                            "Read the new key password from PASSWORD."));
    t.back().subcommands = sop_bits({SOP_CMD_CHANGE_KEY_PASSWORD});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_OLD_KEY_PASSWORD,
                            "old-key-password",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "PASSWORD",
                            sop,
                            2,
                            "Read an old key password from PASSWORD.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_CHANGE_KEY_PASSWORD});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_REVOKE_DEPRECATED_KEYS,
                            "revoke-deprecated-keys",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Revoke deprecated keys."));
    t.back().subcommands = sop_bits({SOP_CMD_UPDATE_KEY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_NO_ADDED_CAPABILITIES,
                            "no-added-capabilities",
                            '\0',
                            Arity::None,
                            ValueKind::Flag,
                            nullptr,
                            sop,
                            2,
                            "Do not add newly available capabilities."));
    t.back().subcommands = sop_bits({SOP_CMD_UPDATE_KEY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_MERGE_CERTS,
                            "merge-certs",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "CERTS",
                            sop,
                            2,
                            "Merge certificates from CERTS.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_UPDATE_KEY});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_RECEIPT,
                            "receipt",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "FILE",
                            sop,
                            2,
                            "Write an operation receipt to FILE."));
    t.back().subcommands = sop_bits({SOP_CMD_VERIFY,
                                     SOP_CMD_INLINE_VERIFY,
                                     SOP_CMD_SIGN,
                                     SOP_CMD_INLINE_SIGN,
                                     SOP_CMD_ENCRYPT,
                                     SOP_CMD_DECRYPT});
    t.push_back(make_option(App::Rnpsop,
                            SOP_OPT_RECEIPT_KEY,
                            "receipt-key",
                            '\0',
                            Arity::Required,
                            ValueKind::String,
                            "KEYS",
                            sop,
                            2,
                            "Sign the receipt with the secret keys in KEYS.",
                            OPTION_REPEATABLE));
    t.back().subcommands = sop_bits({SOP_CMD_VERIFY,
                                     SOP_CMD_INLINE_VERIFY,
                                     SOP_CMD_SIGN,
                                     SOP_CMD_INLINE_SIGN,
                                     SOP_CMD_ENCRYPT,
                                     SOP_CMD_DECRYPT});

    return t;
}

std::vector<OptionSpec>
build_options()
{
    std::vector<OptionSpec> t = build_rnp_options();
    std::vector<OptionSpec> keys = build_rnpkeys_options();
    std::vector<OptionSpec> sop = build_rnpsop_options();
    t.insert(t.end(), keys.begin(), keys.end());
    t.insert(t.end(), sop.begin(), sop.end());
    return t;
}

std::vector<CommandSpec>
build_sop_commands()
{
    return {
      {App::Rnpsop, SOP_CMD_VERSION, "version", "Report version information.", nullptr},
      {App::Rnpsop,
       SOP_CMD_LIST_PROFILES,
       "list-profiles",
       "List the profiles supported by SUBCOMMAND.",
       "SUBCOMMAND"},
      {App::Rnpsop,
       SOP_CMD_VERIFY,
       "verify",
       "Verify detached signatures over the DATA read from standard input.",
       "SIGNATURES CERTS [CERTS...]"},
      {App::Rnpsop,
       SOP_CMD_INLINE_VERIFY,
       "inline-verify",
       "Verify an inline-signed message read from standard input and emit the "
       "message body on standard output.",
       "CERTS [CERTS...]"},
      {App::Rnpsop,
       SOP_CMD_VALIDATE_USERID,
       "validate-userid",
       "Validate that each standard input certificate has USERID bound by a valid "
       "signature from one of the authority CERTS.",
       "USERID CERTS [CERTS...]"},
      {App::Rnpsop,
       SOP_CMD_EXTRACT_CERT,
       "extract-cert",
       "Split Transferable Secret Keys into OpenPGP certificates.",
       "[KEYS...]"},
      {App::Rnpsop,
       SOP_CMD_ARMOR,
       "armor",
       "ASCII-armor an OpenPGP packet stream read from standard input.",
       nullptr},
      {App::Rnpsop,
       SOP_CMD_DEARMOR,
       "dearmor",
       "Remove ASCII armor from an OpenPGP stream read from standard input.",
       nullptr},
      {App::Rnpsop,
       SOP_CMD_INLINE_DETACH,
       "inline-detach",
       "Split an inline-signed message into its payload (on standard output) and "
       "detached signature(s).",
       nullptr},
      {App::Rnpsop,
       SOP_CMD_SIGN,
       "sign",
       "Create detached signatures over the DATA read from standard input.",
       "KEYS [KEYS...]"},
      {App::Rnpsop,
       SOP_CMD_INLINE_SIGN,
       "inline-sign",
       "Create an inline-signed message from the DATA read from standard input.",
       "KEYS [KEYS...]"},
      {App::Rnpsop,
       SOP_CMD_ENCRYPT,
       "encrypt",
       "Encrypt DATA read from standard input to certificates and/or passwords.",
       "[CERTS...]"},
      {App::Rnpsop,
       SOP_CMD_DECRYPT,
       "decrypt",
       "Decrypt CIPHERTEXT read from standard input.",
       "[KEYS...]"},
      {App::Rnpsop,
       SOP_CMD_GENERATE_KEY,
       "generate-key",
       "Generate a new OpenPGP key.",
       "[USERID...]"},
      {App::Rnpsop,
       SOP_CMD_REVOKE_KEY,
       "revoke-key",
       "Create revocation certificates for the standard input secret keys.",
       nullptr},
      {App::Rnpsop,
       SOP_CMD_CERTIFY_USERID,
       "certify-userid",
       "Certify the requested User IDs of the standard input certificates.",
       "KEYS [KEYS...]"},
      {App::Rnpsop,
       SOP_CMD_MERGE_CERTS,
       "merge-certs",
       "Merge certificates with the named certificates on standard input.",
       "CERTS [CERTS...]"},
      {App::Rnpsop,
       SOP_CMD_CHANGE_KEY_PASSWORD,
       "change-key-password",
       "Change or remove the password of standard input secret keys.",
       nullptr},
      {App::Rnpsop,
       SOP_CMD_UPDATE_KEY,
       "update-key",
       "Refresh expiration dates and upgrade weak self-signature hashes of "
       "standard input secret keys.",
       nullptr},
    };
}

bool
row_matches_app(const OptionSpec &spec, App app, uint64_t subcommands)
{
    if (spec.app != app) {
        return false;
    }
    if (!option_available(spec)) {
        return false;
    }
    if (app == App::Rnpsop && (spec.subcommands & subcommands) == 0) {
        return false;
    }
    return true;
}

std::string
replace_value(const char *format, const std::string &value)
{
    if (!format) {
        return "invalid value '" + value + "'";
    }
    std::string fmt(format);
    size_t      pos = fmt.find("%s");
    if (pos == std::string::npos) {
        return fmt;
    }
    fmt.replace(pos, 2, value);
    return fmt;
}

std::string
format_help_syntax(const OptionSpec &spec, bool include_aliases)
{
    std::string syntax;
    bool        have_name = false;
    if (spec.short_name) {
        syntax += "-";
        syntax += spec.short_name;
        have_name = true;
    }
    if (!spec.long_name.empty()) {
        if (have_name) {
            syntax += ", ";
        }
        syntax += "--";
        syntax += spec.long_name;
        have_name = true;
    }
    if (include_aliases) {
        for (const auto &alias : spec.aliases) {
            if (have_name) {
                syntax += ", ";
            }
            syntax += "--";
            syntax += alias;
            have_name = true;
        }
    }
    if ((spec.arity != Arity::None) && !spec.metavar.empty()) {
        if (spec.arity == Arity::Required) {
            syntax += " ";
            syntax += spec.metavar;
        } else if (!spec.metavar.empty() && (spec.metavar[0] == '[')) {
            syntax += spec.metavar;
        } else {
            syntax += " [";
            syntax += spec.metavar;
            syntax += "]";
        }
    }
    return syntax;
}

std::string
format_synopsis_option(const OptionSpec &spec)
{
    std::string item = "--" + spec.long_name;
    if (spec.arity == Arity::Required) {
        item += "=";
        item += spec.metavar;
    } else if (spec.arity == Arity::Optional && !spec.metavar.empty()) {
        if (spec.metavar[0] == '[') {
            item += spec.metavar;
        } else {
            item += "[" + spec.metavar + "]";
        }
    }
    if (spec.flags & OPTION_REPEATABLE) {
        item += "...";
    }
    return "[" + item + "]";
}

std::string
split_summary_lines(const std::string &summary, const std::string &prefix)
{
    std::string out;
    size_t      start = 0;
    while (start <= summary.size()) {
        size_t      end = summary.find('\n', start);
        std::string line =
          summary.substr(start, end == std::string::npos ? std::string::npos : end - start);
        out += prefix + line + "\n";
        if (end == std::string::npos) {
            break;
        }
        start = end + 1;
    }
    return out;
}

std::string
format_man_term(const OptionSpec &spec)
{
    std::vector<std::string> names;
    if (spec.short_name) {
        std::string s = "-";
        s += spec.short_name;
        names.push_back(s);
    }
    if (!spec.long_name.empty()) {
        names.push_back("--" + spec.long_name);
    }
    for (const auto &alias : spec.aliases) {
        names.push_back("--" + alias);
    }
    std::string term;
    for (const auto &name : names) {
        if (!term.empty()) {
            term += ", ";
        }
        term += "*" + name + "*";
    }
    if ((spec.arity != Arity::None) && !spec.metavar.empty()) {
        if (spec.arity == Arity::Required) {
            term += " " + spec.metavar;
        } else if (spec.metavar[0] == '[') {
            term += " " + spec.metavar;
        } else {
            term += " [" + spec.metavar + "]";
        }
    }
    return term;
}

} // namespace

bool
option_name_matches(const std::string &token, const std::string &candidate, bool *exact)
{
    if (token == candidate) {
        *exact = true;
        return true;
    }
    *exact = false;
    return (token.size() <= candidate.size()) &&
           (candidate.compare(0, token.size(), token) == 0);
}

LongOptionMatch
find_long_option(const std::vector<OptionSpec> &table,
                 App                            app,
                 uint64_t                       subcommands,
                 const std::string &            name,
                 bool                           allow_abbreviations)
{
    LongOptionMatch                 result;
    std::vector<const OptionSpec *> prefix_matches;
    for (const auto &spec : table) {
        if (!row_matches_app(spec, app, subcommands)) {
            continue;
        }
        std::vector<std::string> names;
        names.push_back(spec.long_name);
        names.insert(names.end(), spec.aliases.begin(), spec.aliases.end());
        for (const auto &candidate : names) {
            bool exact = false;
            if (!option_name_matches(name, candidate, &exact)) {
                continue;
            }
            if (exact) {
                result.spec = &spec;
                result.ambiguous = false;
                return result;
            }
            if (allow_abbreviations) {
                if (std::find(prefix_matches.begin(), prefix_matches.end(), &spec) ==
                    prefix_matches.end()) {
                    prefix_matches.push_back(&spec);
                }
            }
        }
    }
    if (prefix_matches.size() == 1) {
        result.spec = prefix_matches[0];
    } else if (prefix_matches.size() > 1) {
        result.ambiguous = true;
    }
    return result;
}

const OptionSpec *
find_short_option(const std::vector<OptionSpec> &table,
                  App                            app,
                  uint64_t                       subcommands,
                  char                           name)
{
    for (const auto &spec : table) {
        if (spec.short_name == name && row_matches_app(spec, app, subcommands)) {
            return &spec;
        }
    }
    return nullptr;
}

const std::vector<OptionSpec> &
options()
{
    static const std::vector<OptionSpec> table = build_options();
    return table;
}

const std::vector<CommandSpec> &
sop_commands()
{
    static const std::vector<CommandSpec> table = build_sop_commands();
    return table;
}

const CommandSpec *
find_sop_command(const std::string &name)
{
    for (const auto &cmd : sop_commands()) {
        if (name == cmd.name) {
            return &cmd;
        }
    }
    return nullptr;
}

bool
option_available(const OptionSpec &spec)
{
    if (spec.flags & OPTION_REQUIRES_CRYPTO_REFRESH) {
#if !defined(ENABLE_CRYPTO_REFRESH)
        return false;
#endif
    }
    if (spec.flags & OPTION_REQUIRES_PQC) {
#if !defined(ENABLE_PQC)
        return false;
#endif
    }
    return true;
}

static bool
int_value_allowed(const ValueRule &rule, int parsed)
{
    switch (rule.kind) {
    case ValueKind::PositiveInteger:
        return parsed > 0;
    case ValueKind::FileDescriptor:
        return parsed >= 0;
    case ValueKind::KeyBits:
        return ((parsed >= 1024) && (parsed <= 16384)) || (parsed == 128) || (parsed == 192) ||
               (parsed == 256);
    case ValueKind::Integer:
        return !rule.has_range || ((parsed >= rule.min_value) && (parsed <= rule.max_value));
    default:
        return true;
    }
}

ValueValidation
validate_option_value(const OptionSpec &spec, const std::string &value, bool has_value)
{
    ValueValidation  res;
    const ValueRule &rule = spec.value;
    if (!has_value || rule.kind == ValueKind::Flag) {
        return res;
    }
    if (value.empty() && rule.must_be_nonempty) {
        res.ok = false;
        res.message = replace_value(rule.error_format, value);
        return res;
    }

    /*
     * Each row's ValueKind selects the parser and validator, while
     * error_format supplies the user-visible message template.  Numeric kinds
     * share one parse path and differ only in the range accepted by
     * int_value_allowed.
     */
    switch (rule.kind) {
    case ValueKind::Flag:
    case ValueKind::String:
        return res;
    case ValueKind::Integer:
    case ValueKind::PositiveInteger:
    case ValueKind::KeyBits:
    case ValueKind::FileDescriptor: {
        int parsed = 0;
        if (value.empty() || !rnp::str_to_int(value, parsed) ||
            !int_value_allowed(rule, parsed)) {
            res.ok = false;
            res.message = replace_value(rule.error_format, value);
            return res;
        }
        res.has_int = true;
        res.int_value = parsed;
        return res;
    }
    case ValueKind::CompressionLevel: {
        if ((value.size() != 1) || (value[0] < '0') || (value[0] > '9')) {
            res.ok = false;
            res.message = replace_value(rule.error_format, value);
            return res;
        }
        res.has_int = true;
        res.int_value = value[0] - '0';
        return res;
    }
    case ValueKind::PasswordAttempts: {
        if (value == "unlimited") {
            res.has_int = true;
            res.int_value = INFINITE_ATTEMPTS;
            return res;
        }
        int parsed = 0;
        if (value.empty() || !rnp::str_to_int(value, parsed) || (parsed <= 0)) {
            res.ok = false;
            res.message = replace_value(rule.error_format, value);
            return res;
        }
        res.has_int = true;
        res.int_value = parsed;
        return res;
    }
    case ValueKind::Choice: {
        if (rule.choices.empty()) {
            return res;
        }
        bool found = false;
        for (const auto &choice : rule.choices) {
            if (rule.case_insensitive ? rnp::str_case_eq(choice, value) : choice == value) {
                found = true;
                break;
            }
        }
        if (!found && !(value.empty() && rule.allow_empty)) {
            res.ok = false;
            res.message = replace_value(rule.error_format, value);
        }
        return res;
    }
    }
    return res;
}

ParseResult
parse_args(
  App app, int argc, char **argv, const ParseOptions &config, const OptionHandler &handler)
{
    ParseResult result;
    const auto &table = options();
    int         i = config.first_index;
    bool        options_done = false;

    auto fail = [&](ParseErrorKind kind, const std::string &token, const std::string &msg) {
        result.error = kind;
        result.bad_token = token;
        result.message = msg;
        return result;
    };
    auto fail_unknown = [&](const std::string &token) {
        return fail(
          ParseErrorKind::UnknownOption, token, "unsupported option '" + token + "'");
    };
    auto perform = [&](const OptionSpec * spec,
                       bool               has_value,
                       const std::string &value,
                       const std::string &token) -> bool {
        result.spec = spec;
        ValueValidation vres = validate_option_value(*spec, value, has_value);
        if (!vres.ok) {
            result.error = ParseErrorKind::InvalidValue;
            result.bad_token = token;
            result.message = vres.message;
            return false;
        }
        ParsedOption parsed;
        parsed.spec = spec;
        parsed.has_value = has_value;
        parsed.value = value;
        parsed.has_int = vres.has_int;
        parsed.int_value = vres.int_value;
        int rc = handler(parsed);
        if (rc != 0) {
            result.error = ParseErrorKind::HandlerError;
            result.bad_token = token;
            result.handler_code = rc;
            return false;
        }
        result.spec = nullptr;
        return true;
    };

    while (i < argc) {
        std::string arg = argv[i];
        if (!options_done) {
            if (arg == "--") {
                if (!config.allow_dashdash) {
                    return fail_unknown(arg);
                }
                options_done = true;
                i++;
                continue;
            }
            if ((arg.size() > 2) && (arg[0] == '-') && (arg[1] == '-')) {
                std::string body = arg.substr(2);
                size_t      eq = body.find('=');
                bool        attached = eq != std::string::npos;
                std::string name = attached ? body.substr(0, eq) : body;
                std::string value = attached ? body.substr(eq + 1) : std::string();
                if (name.empty()) {
                    return fail_unknown(arg);
                }

                LongOptionMatch match = find_long_option(
                  table, app, config.subcommands, name, config.allow_abbreviations);
                if (match.ambiguous) {
                    result.error = ParseErrorKind::AmbiguousOption;
                    result.bad_token = arg;
                    result.message = "option '--" + name + "' is ambiguous";
                    return result;
                }
                if (!match.spec) {
                    return fail_unknown(arg);
                }
                const OptionSpec *spec = match.spec;

                if (spec->arity == Arity::None) {
                    if (attached) {
                        result.error = ParseErrorKind::UnexpectedValue;
                        result.spec = spec;
                        result.bad_token = arg;
                        result.message =
                          "option '--" + spec->long_name + "' does not take a value";
                        return result;
                    }
                    if (!perform(spec, false, std::string(), arg)) {
                        return result;
                    }
                    i++;
                    continue;
                }
                if (spec->arity == Arity::Required) {
                    if (!attached) {
                        if ((i + 1) >= argc) {
                            result.error = ParseErrorKind::MissingArgument;
                            result.spec = spec;
                            result.bad_token = arg;
                            if (app == App::Rnpsop) {
                                result.message =
                                  "option --" + spec->long_name + " requires a value";
                            } else {
                                result.message =
                                  "option '--" + spec->long_name + "' requires an argument";
                            }
                            return result;
                        }
                        value = argv[++i];
                    }
                    if (!perform(spec, true, value, arg)) {
                        return result;
                    }
                    i++;
                    continue;
                }
                /* Optional argument: attached form only, matching getopt_long(). */
                if (!perform(spec, attached, value, arg)) {
                    return result;
                }
                i++;
                continue;
            }
            if (config.allow_short_options && (arg.size() > 1) && (arg[0] == '-') &&
                (arg[1] != '-')) {
                size_t pos = 1;
                while (pos < arg.size()) {
                    char              ch = arg[pos++];
                    const OptionSpec *spec =
                      find_short_option(table, app, config.subcommands, ch);
                    if (!spec) {
                        std::string token = "-";
                        token += ch;
                        return fail_unknown(token);
                    }
                    if (spec->arity == Arity::None) {
                        if (!perform(spec, false, std::string(), arg)) {
                            return result;
                        }
                        continue;
                    }
                    if (spec->arity == Arity::Required) {
                        std::string value;
                        if (pos < arg.size()) {
                            value = arg.substr(pos);
                            pos = arg.size();
                        } else {
                            if ((i + 1) >= argc) {
                                result.error = ParseErrorKind::MissingArgument;
                                result.spec = spec;
                                result.bad_token = arg;
                                if (app == App::Rnpsop) {
                                    result.message =
                                      std::string("option -") + ch + " requires a value";
                                } else {
                                    result.message =
                                      std::string("option requires an argument -- '") + ch +
                                      "'";
                                }
                                return result;
                            }
                            value = argv[++i];
                        }
                        if (!perform(spec, true, value, arg)) {
                            return result;
                        }
                        break;
                    }
                    /* Optional short option arguments are not used by the CLIs: the
                     * long-only optional value does not consume the rest of a short
                     * option cluster, matching the previous getopt option strings. */
                    if (!perform(spec, false, std::string(), arg)) {
                        return result;
                    }
                    continue;
                }
                i++;
                continue;
            }
        }
        result.positionals.push_back(arg);
        i++;
        if (config.stop_at_first_positional) {
            options_done = true;
        }
    }
    return result;
}

int
map_exit_code(App app, CliStatus status)
{
    if (status == CliStatus::Success) {
        return 0;
    }
    switch (app) {
    case App::Rnp:
        switch (status) {
        case CliStatus::NoArguments:
        case CliStatus::InvalidArgument:
        case CliStatus::HandlerError:
            return 2;
        default:
            return 1;
        }
    case App::Rnpkeys:
        return 1;
    case App::Rnpsop:
        switch (status) {
        case CliStatus::NoArguments:
        case CliStatus::MissingArgument:
            return 19;
        case CliStatus::UnsupportedCommand:
            return 69;
        case CliStatus::InvalidArgument:
            return 41;
        case CliStatus::UsageError:
            return 37;
        default:
            return 1;
        }
    }
    return 1;
}

int
map_parse_error(App app, const ParseResult &result)
{
    switch (app) {
    case App::Rnp:
        if (result.error == ParseErrorKind::HandlerError ||
            result.error == ParseErrorKind::InvalidValue) {
            return 2;
        }
        return 1;
    case App::Rnpkeys:
        return 1;
    case App::Rnpsop:
        switch (result.error) {
        case ParseErrorKind::UnknownOption:
        case ParseErrorKind::AmbiguousOption:
        case ParseErrorKind::UnexpectedValue:
            return 37;
        case ParseErrorKind::MissingArgument:
            return 19;
        case ParseErrorKind::InvalidValue:
            if (result.spec && result.spec->value.invalid_error_code) {
                return result.spec->value.invalid_error_code;
            }
            return 41;
        case ParseErrorKind::HandlerError:
            return result.handler_code ? result.handler_code : 1;
        default:
            return 1;
        }
    }
    return 1;
}

std::string
render_help(App app)
{
    const auto &table = options();
    std::string out;

    /*
     * The SOP front end has its own per-subcommand synopsis layout, while
     * rnp and rnpkeys share the aligned command/option columns below.
     */
    if (app == App::Rnpsop) {
        out += "Usage: rnpsop <subcommand> [options]\n";
        out += "\n";
        out += "Stateless OpenPGP Command Line interface tool.\n";
        out += "\n";
        out += "Subcommands:\n";
        for (const auto &cmd : sop_commands()) {
            std::string synopsis = "  " + std::string(cmd.name);
            for (const auto &spec : table) {
                if ((spec.app != App::Rnpsop) || (spec.flags & OPTION_HIDDEN) ||
                    !option_available(spec) || ((spec.subcommands & cmd.bit) == 0)) {
                    continue;
                }
                synopsis += " ";
                synopsis += format_synopsis_option(spec);
            }
            if (cmd.positional_syntax && cmd.positional_syntax[0]) {
                synopsis += " ";
                synopsis += cmd.positional_syntax;
            }
            out += synopsis + "\n";
            if (cmd.summary) {
                out += split_summary_lines(cmd.summary, "      ");
            }
        }
        out += "\nDATE is an ISO-8601 timestamp, `now`, or `-` for no limit.\n";
        out += "Indirect inputs may use the @ENV:NAME and @FD:NUMBER designators, and\n";
        out += "indirect outputs may use the @FD:NUMBER designator.\n";
        return out;
    }

    const char *intro = nullptr;
    const char *footer = nullptr;
    if (app == App::Rnp) {
        intro = "Sign, verify, encrypt, decrypt, inspect OpenPGP data.\n"
                "Usage: rnp --command [options] [files]";
        footer = "See man page for a detailed listing and explanation.\n";
    } else {
        intro = "Manipulate OpenPGP keys and keyrings.\n"
                "Usage: rnpkeys --command [options] [files]";
        footer = "See man page for a detailed listing and explanation.\n";
    }
    out += std::string(intro) + "\n";

    /* Measure the widest visible option syntax so descriptions align. */
    size_t width = 0;
    for (const auto &spec : table) {
        if ((spec.app != app) || !spec.visible_in_help() || !option_available(spec)) {
            continue;
        }
        size_t len =
          static_cast<size_t>(spec.help_indent) + format_help_syntax(spec, false).size();
        if (len > width) {
            width = len;
        }
    }
    width += 2;

    /* Emit rows grouped by help group and wrap multi-line descriptions. */
    std::string current_group;
    for (const auto &spec : table) {
        if ((spec.app != app) || !spec.visible_in_help() || !option_available(spec)) {
            continue;
        }
        if (spec.help_group != current_group) {
            if (!current_group.empty()) {
                out += "\n";
            }
            current_group = spec.help_group;
            out += current_group + ":\n";
        }
        std::string prefix(static_cast<size_t>(spec.help_indent), ' ');
        prefix += format_help_syntax(spec, false);
        out += prefix;
        if (prefix.size() < width) {
            out += std::string(width - prefix.size(), ' ');
        } else {
            out += " ";
        }
        std::string desc = spec.help.empty() ? spec.man_text : spec.help;
        size_t      start = 0;
        std::string cont_pad(width, ' ');
        bool        first = true;
        while (start <= desc.size()) {
            size_t      end = desc.find('\n', start);
            std::string line =
              desc.substr(start, end == std::string::npos ? std::string::npos : end - start);
            if (!first) {
                out += "\n" + cont_pad;
            }
            out += line;
            first = false;
            if (end == std::string::npos) {
                break;
            }
            start = end + 1;
        }
        out += "\n";
    }
    out += "\n";
    out += footer;
    out += "\n";
    return out;
}

std::string
render_man_options(App app)
{
    const auto &table = options();
    std::string out = "// This section is generated from the shared CLI option definitions.\n"
                      "// Regenerate with: rnp-cli-docgen <rnp|rnpkeys|rnpsop> > <output>\n\n";

    if (app == App::Rnpsop) {
        for (const auto &cmd : sop_commands()) {
            out += "=== " + std::string(cmd.name) + "\n\n";
            if (cmd.summary) {
                out += cmd.summary;
                out += "\n\n";
            }
            out += "Synopsis: *rnpsop* *" + std::string(cmd.name) + "*";
            if (cmd.positional_syntax && cmd.positional_syntax[0]) {
                out += " `" + std::string(cmd.positional_syntax) + "`";
            }
            out += "\n\n";
            bool have_options = false;
            for (const auto &spec : table) {
                if ((spec.app != App::Rnpsop) || (spec.flags & OPTION_HIDDEN) ||
                    !option_available(spec) || ((spec.subcommands & cmd.bit) == 0)) {
                    continue;
                }
                if (!have_options) {
                    out += "Options:\n\n";
                    have_options = true;
                }
                out += format_man_term(spec);
                out += ":::\n";
                std::string desc = spec.man_text.empty() ? spec.help : spec.man_text;
                if (desc.empty()) {
                    desc = spec.help;
                }
                out += desc;
                if (!desc.empty() && (desc.back() != '\n')) {
                    out += "\n";
                }
                out += "\n";
            }
        }
        while ((out.size() > 1) && (out[out.size() - 1] == '\n') &&
               (out[out.size() - 2] == '\n')) {
            out.pop_back();
        }
        return out;
    }

    std::vector<std::string> emitted;
    for (const auto &spec : table) {
        if ((spec.app != app) || (spec.flags & OPTION_HIDDEN) || !option_available(spec)) {
            continue;
        }
        std::string key = std::to_string(spec.id) + ":" + spec.long_name + ":" + spec.metavar +
                          ":" + std::to_string(static_cast<int>(spec.arity));
        if (std::find(emitted.begin(), emitted.end(), key) != emitted.end()) {
            continue;
        }
        emitted.push_back(key);
        out += format_man_term(spec);
        out += ":::\n";
        std::string desc = spec.man_text.empty() ? spec.help : spec.man_text;
        if (desc.empty()) {
            desc = spec.help;
        }
        out += desc;
        if (!desc.empty() && (desc.back() != '\n')) {
            out += "\n";
        }
        out += "\n";
    }
    while ((out.size() > 1) && (out[out.size() - 1] == '\n') &&
           (out[out.size() - 2] == '\n')) {
        out.pop_back();
    }
    return out;
}

} // namespace cli
