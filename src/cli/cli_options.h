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

#ifndef RNP_CLI_OPTIONS_H_
#define RNP_CLI_OPTIONS_H_

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cli {

/** CLI tools sharing the option parser and definition tables. */
enum class App { Rnp, Rnpkeys, Rnpsop };

/** How many arguments an option takes. Optional arguments are only accepted
 * in the attached --option=value form, matching getopt_long(). */
enum class Arity { None, Required, Optional };

/** Value parsing and validation kind, applied by the shared parser. */
enum class ValueKind {
    Flag,
    String,
    Integer,
    PositiveInteger,
    FileDescriptor,
    PasswordAttempts,
    CompressionLevel,
    KeyBits,
    Choice,
};

struct ValueRule {
    ValueKind                kind = ValueKind::Flag;
    int                      min_value = 0;
    int                      max_value = 0;
    bool                     has_range = false;
    std::vector<std::string> choices;
    bool                     case_insensitive = false;
    bool                     allow_empty = false;
    bool                     must_be_nonempty = false;
    /* printf-style message with one %s for the offending value. */
    const char *error_format = nullptr;
    /* Optional tool-specific error code (used by rnpsop). */
    int invalid_error_code = 0;
};

enum OptionFlags : uint32_t {
    OPTION_HIDDEN = 1u << 0,     /* not shown in help or man output */
    OPTION_REPEATABLE = 1u << 1, /* may be supplied more than once */
    OPTION_COMMAND = 1u << 2,    /* selects a CLI command */
    OPTION_DEPRECATED = 1u << 3, /* accepted, but documented as deprecated */
    OPTION_REQUIRES_CRYPTO_REFRESH = 1u << 4,
    OPTION_REQUIRES_PQC = 1u << 5,
};

struct OptionSpec {
    App                      app = App::Rnp;
    int                      id = 0;
    std::string              long_name;
    char                     short_name = '\0';
    std::vector<std::string> aliases;
    Arity                    arity = Arity::None;
    ValueRule                value;
    std::string              metavar;
    std::string              default_value;
    std::string              help_group;
    int                      help_indent = 2;
    std::string              help;
    std::string              man_text;
    uint64_t                 subcommands = 0; /* rnpsop: allowed subcommands; 0 = all rows */
    uint32_t                 flags = 0;

    bool
    visible_in_help() const
    {
        return !(flags & OPTION_HIDDEN) && !help_group.empty();
    }
};

struct CommandSpec {
    App         app;
    uint64_t    bit;
    const char *name;
    const char *summary;
    const char *positional_syntax;

    CommandSpec(App a, uint64_t b, const char *n, const char *s, const char *p)
        : app(a), bit(b), name(n), summary(s), positional_syntax(p)
    {
    }
};

/* Shared identifiers used by the per-tool option handlers. */
enum OptionId : int {
    /* rnp commands */
    RNP_CMD_HELP,
    RNP_CMD_VERSION,
    RNP_CMD_CAPABILITIES,
    RNP_CMD_EXPLAIN_POLICY,
    RNP_CMD_ENCRYPT,
    RNP_CMD_DECRYPT,
    RNP_CMD_SIGN,
    RNP_CMD_CLEARSIGN,
    RNP_CMD_VERIFY,
    RNP_CMD_VERIFY_CAT,
    RNP_CMD_SYMMETRIC,
    RNP_CMD_DEARMOR,
    RNP_CMD_ENARMOR,
    RNP_CMD_LIST_PACKETS,

    /* rnp options */
    RNP_OPT_DEBUG,
    RNP_OPT_COREDUMPS,
    RNP_OPT_KEYSTORE_FORMAT,
    RNP_OPT_USERID,
    RNP_OPT_RECIPIENT,
    RNP_OPT_V3_PKESK_ONLY,
    RNP_OPT_ENABLE_V6_SKESK,
    RNP_OPT_NO_PQC_SIGN_SUBKEY,
    RNP_OPT_HOMEDIR,
    RNP_OPT_KEYFILE,
    RNP_OPT_ARMOR,
    RNP_OPT_DETACH,
    RNP_OPT_TEXT,
    RNP_OPT_TIMESTAMP,
    RNP_OPT_HASH,
    RNP_OPT_PASS_FD,
    RNP_OPT_PASSWORD,
    RNP_OPT_PASSWORDS,
    RNP_OPT_SHARES,
    RNP_OPT_SHARE_PASSPHRASE,
    RNP_OPT_OUTPUT,
    RNP_OPT_RESULTS,
    RNP_OPT_RECEIPT,
    RNP_OPT_RECEIPT_KEY,
    RNP_OPT_CREATION,
    RNP_OPT_EXPIRATION,
    RNP_OPT_CIPHER,
    RNP_OPT_NUMTRIES,
    RNP_OPT_ZLEVEL,
    RNP_OPT_ZALG_ZIP,
    RNP_OPT_ZALG_ZLIB,
    RNP_OPT_ZALG_BZIP,
    RNP_OPT_OVERWRITE,
    RNP_OPT_AEAD,
    RNP_OPT_AEAD_CHUNK_BITS,
    RNP_OPT_JSON,
    RNP_OPT_GRIPS,
    RNP_OPT_MPIS,
    RNP_OPT_RAW,
    RNP_OPT_STRIP_CONFIDENTIAL,
    RNP_OPT_NOTTY,
    RNP_OPT_SOURCE,
    RNP_OPT_NO_WRAP,
    RNP_OPT_CURRENT_TIME,
    RNP_OPT_ALLOW_OLD_CIPHERS,
    RNP_OPT_ALLOW_LEGACY_ENCRYPTION,
    RNP_OPT_SET_FILENAME,
    RNP_OPT_FOR_YOUR_EYES_ONLY,
    RNP_OPT_FORCE,
    RNP_OPT_ALLOW_HIDDEN,
    RNP_OPT_ALLOW_UNPROTECTED,
    RNP_OPT_AUTHENTICATED_OUTPUT,
    RNP_OPT_UNWRAP,
    RNP_OPT_S2K_ITER,
    RNP_OPT_S2K_MSEC,
    RNP_OPT_ALLOW_WEAK_HASH,
    RNP_OPT_ALLOW_SHA1_KEY_SIGS,
    RNP_OPT_PERMISSIVE,
    RNP_OPT_SECURITY_PROFILE,
    RNP_OPT_POLICY_FILE,
    RNP_OPT_SYSTEM_CRYPTO_POLICY_FILE,
    RNP_OPT_OPERATION,
    RNP_OPT_ALGORITHM,
    RNP_OPT_KEY_BITS,
    RNP_OPT_CURVE,
    RNP_OPT_KEY_VERSION,
    RNP_OPT_STRENGTH,
    RNP_OPT_PQC_CATEGORY,
    RNP_OPT_USAGE,
    RNP_OPT_KEY_USAGE,
    RNP_OPT_INTEGRITY,
    RNP_OPT_SEIPD_VERSION,
    RNP_OPT_S2K_TYPE,
    RNP_OPT_SUBJECT_S2K_ITERATIONS,
    RNP_OPT_SUBJECT_CREATED,

    /* rnpkeys commands */
    RNPKEYS_CMD_LIST_KEYS,
    RNPKEYS_CMD_EXPORT_KEY,
    RNPKEYS_CMD_EXPORT_AUTOCRYPT_KEY,
    RNPKEYS_CMD_IMPORT,
    RNPKEYS_CMD_IMPORT_KEYS,
    RNPKEYS_CMD_IMPORT_SIGS,
    RNPKEYS_CMD_GENERATE_KEY,
    RNPKEYS_CMD_EXPORT_REV,
    RNPKEYS_CMD_REVOKE_KEY,
    RNPKEYS_CMD_REMOVE_KEY,
    RNPKEYS_CMD_EDIT_KEY,
    RNPKEYS_CMD_MIGRATE_PQC,
    RNPKEYS_CMD_SHOW_PHOTO,
    RNPKEYS_CMD_AUDIT,
    RNPKEYS_CMD_SPLIT_PASSPHRASE,
    RNPKEYS_CMD_REBUILD_KEYRING_CACHE,
    RNPKEYS_CMD_HELP,
    RNPKEYS_CMD_VERSION,

    /* rnpkeys options */
    RNPKEYS_OPT_DEBUG,
    RNPKEYS_OPT_COREDUMPS,
    RNPKEYS_OPT_KEYSTORE_FORMAT,
    RNPKEYS_OPT_USERID,
    RNPKEYS_OPT_WITH_SIGS,
    RNPKEYS_OPT_HASH,
    RNPKEYS_OPT_HOMEDIR,
    RNPKEYS_OPT_NUMBITS,
    RNPKEYS_OPT_SUB_NUMBITS,
    RNPKEYS_OPT_ALG,
    RNPKEYS_OPT_SUB_ALG,
    RNPKEYS_OPT_S2K_ITER,
    RNPKEYS_OPT_S2K_MSEC,
    RNPKEYS_OPT_EXPIRATION,
    RNPKEYS_OPT_PASS_FD,
    RNPKEYS_OPT_PASSWORD,
    RNPKEYS_OPT_SHARES,
    RNPKEYS_OPT_THRESHOLD,
    RNPKEYS_OPT_SHARE_PASSPHRASE,
    RNPKEYS_OPT_RESULTS,
    RNPKEYS_OPT_CIPHER,
    RNPKEYS_OPT_EXPERT,
    RNPKEYS_OPT_OUTPUT,
    RNPKEYS_OPT_OVERWRITE,
    RNPKEYS_OPT_FORCE,
    RNPKEYS_OPT_SECRET,
    RNPKEYS_OPT_REV_TYPE,
    RNPKEYS_OPT_REV_REASON,
    RNPKEYS_OPT_PERMISSIVE,
    RNPKEYS_OPT_NOTTY,
    RNPKEYS_OPT_FIX_CV25519_BITS,
    RNPKEYS_OPT_CHK_CV25519_BITS,
    RNPKEYS_OPT_ADD_SUBKEY,
    RNPKEYS_OPT_ADD_PHOTO,
    RNPKEYS_OPT_SET_EXPIRE,
    RNPKEYS_OPT_SET_REVOKER,
    RNPKEYS_OPT_CLEAR_REVOKER,
    RNPKEYS_OPT_DRY_RUN,
    RNPKEYS_OPT_BATCH,
    RNPKEYS_OPT_CURRENT_TIME,
    RNPKEYS_OPT_ALLOW_OLD_CIPHERS,
    RNPKEYS_OPT_ALLOW_WEAK_HASH,
    RNPKEYS_OPT_ALLOW_SHA1_KEY_SIGS,
    RNPKEYS_OPT_KEYFILE,
    RNPKEYS_OPT_VERBOSE,
    RNPKEYS_OPT_JSON,

    /* rnpsop options */
    SOP_OPT_DEBUG,
    SOP_OPT_EXTENDED,
    SOP_OPT_BACKEND,
    SOP_OPT_SOP_SPEC,
    SOP_OPT_SOPV,
    SOP_OPT_NO_ARMOR,
    SOP_OPT_NOT_BEFORE,
    SOP_OPT_NOT_AFTER,
    SOP_OPT_VERIFICATIONS_OUT,
    SOP_OPT_VERIFY_OUT,
    SOP_OPT_VERIFY_WITH,
    SOP_OPT_VERIFY_NOT_BEFORE,
    SOP_OPT_VERIFY_NOT_AFTER,
    SOP_OPT_VALIDATE_AT,
    SOP_OPT_ADDR_SPEC_ONLY,
    SOP_OPT_SIGNATURES_OUT,
    SOP_OPT_MICALG_OUT,
    SOP_OPT_WITH_KEY_PASSWORD,
    SOP_OPT_CONFIRM_KEY_PASSWORD,
    SOP_OPT_AS,
    SOP_OPT_WITH_PASSWORD,
    SOP_OPT_WITH_KEY,
    SOP_OPT_SIGN_WITH,
    SOP_OPT_PROFILE,
    SOP_OPT_SESSION_KEY_OUT,
    SOP_OPT_WITH_SESSION_KEY,
    SOP_OPT_FOR,
    SOP_OPT_SIGNING_ONLY,
    SOP_OPT_USERID,
    SOP_OPT_NO_REQUIRE_SELF_SIG,
    SOP_OPT_NEW_KEY_PASSWORD,
    SOP_OPT_OLD_KEY_PASSWORD,
    SOP_OPT_REVOKE_DEPRECATED_KEYS,
    SOP_OPT_NO_ADDED_CAPABILITIES,
    SOP_OPT_MERGE_CERTS,
    SOP_OPT_AUTHENTICATED_OUTPUT,
    SOP_OPT_RESOURCE_LIMIT,
    SOP_OPT_RECEIPT,
    SOP_OPT_RECEIPT_KEY,
};

/* rnpsop subcommand bits, used in OptionSpec::subcommands. */
enum SopCommandBit : uint64_t {
    SOP_CMD_VERSION = 1ull << 0,
    SOP_CMD_LIST_PROFILES = 1ull << 1,
    SOP_CMD_VERIFY = 1ull << 2,
    SOP_CMD_INLINE_VERIFY = 1ull << 3,
    SOP_CMD_VALIDATE_USERID = 1ull << 4,
    SOP_CMD_EXTRACT_CERT = 1ull << 5,
    SOP_CMD_ARMOR = 1ull << 6,
    SOP_CMD_DEARMOR = 1ull << 7,
    SOP_CMD_INLINE_DETACH = 1ull << 8,
    SOP_CMD_SIGN = 1ull << 9,
    SOP_CMD_INLINE_SIGN = 1ull << 10,
    SOP_CMD_ENCRYPT = 1ull << 11,
    SOP_CMD_DECRYPT = 1ull << 12,
    SOP_CMD_GENERATE_KEY = 1ull << 13,
    SOP_CMD_REVOKE_KEY = 1ull << 14,
    SOP_CMD_CERTIFY_USERID = 1ull << 15,
    SOP_CMD_MERGE_CERTS = 1ull << 16,
    SOP_CMD_CHANGE_KEY_PASSWORD = 1ull << 17,
    SOP_CMD_UPDATE_KEY = 1ull << 18,
    SOP_CMD_ALL = (1ull << 19) - 1,
};

/* Definition tables. */
const std::vector<OptionSpec> & options();
const std::vector<CommandSpec> &sop_commands();
const CommandSpec *             find_sop_command(const std::string &name);
bool                            option_available(const OptionSpec &spec);

/* Help and man page rendering generated from the tables above. */
std::string render_help(App app);
std::string render_man_options(App app);

/* Option lookup helpers shared by the parser and the option-table tests. */
struct LongOptionMatch {
    const OptionSpec *spec = nullptr;
    bool              ambiguous = false;
};

bool option_name_matches(const std::string &token, const std::string &candidate, bool *exact);
LongOptionMatch   find_long_option(const std::vector<OptionSpec> &table,
                                   App                            app,
                                   uint64_t                       subcommands,
                                   const std::string &            name,
                                   bool                           allow_abbreviations);
const OptionSpec *find_short_option(const std::vector<OptionSpec> &table,
                                    App                            app,
                                    uint64_t                       subcommands,
                                    char                           name);

/* An option occurrence as produced by the shared parser. */
struct ParsedOption {
    const OptionSpec *spec = nullptr;
    bool              has_value = false;
    std::string       value;
    bool              has_int = false;
    int               int_value = 0;
};

struct ValueValidation {
    bool        ok = true;
    bool        has_int = false;
    int         int_value = 0;
    std::string message;
};

ValueValidation validate_option_value(const OptionSpec & spec,
                                      const std::string &value,
                                      bool               has_value);

enum class ParseErrorKind {
    None,
    UnknownOption,
    AmbiguousOption,
    MissingArgument,
    UnexpectedValue,
    InvalidValue,
    HandlerError,
};

struct ParseResult {
    ParseErrorKind           error = ParseErrorKind::None;
    const OptionSpec *       spec = nullptr;
    std::string              bad_token;
    std::string              message;
    int                      handler_code = 0;
    std::vector<std::string> positionals;

    bool
    ok() const
    {
        return error == ParseErrorKind::None;
    }
};

struct ParseOptions {
    bool     allow_abbreviations = false;
    bool     allow_short_options = false;
    bool     allow_dashdash = true;
    bool     stop_at_first_positional = false;
    int      first_index = 1;
    uint64_t subcommands = 0;
};

using OptionHandler = std::function<int(const ParsedOption &)>;

ParseResult parse_args(
  App app, int argc, char **argv, const ParseOptions &config, const OptionHandler &handler);

/* Exit-code mapping, shared by all three tools. */
enum class CliStatus {
    Success = 0,
    NoArguments,
    UsageError,
    InvalidArgument,
    MissingArgument,
    UnsupportedCommand,
    HandlerError,
};

int map_exit_code(App app, CliStatus status);
int map_parse_error(App app, const ParseResult &result);

} // namespace cli

#endif
