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
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "rnp_tests.h"
#include "cli/cli_options.h"
#include "cli/typed_options.h"
#include "defaults.h"
#include "rnp/rnpcfg.h"

#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

struct ParsedEvent {
    int         id = 0;
    bool        has_value = false;
    std::string value;
    bool        has_int = false;
    int         int_value = 0;
};

struct ParseHarness {
    std::vector<ParsedEvent> events;
    std::vector<std::string> positionals;
    cli::ParseResult         result;
};

ParseHarness
parse(cli::App app, std::vector<std::string> args, const cli::ParseOptions &config)
{
    ParseHarness harness;
    args.insert(args.begin(), "tool");
    std::vector<char *> argv;
    argv.reserve(args.size());
    for (auto &arg : args) {
        argv.push_back(const_cast<char *>(arg.c_str()));
    }
    harness.result = cli::parse_args(app,
                                     static_cast<int>(argv.size()),
                                     argv.data(),
                                     config,
                                     [&](const cli::ParsedOption &opt) {
                                         ParsedEvent ev;
                                         ev.id = opt.spec->id;
                                         ev.has_value = opt.has_value;
                                         ev.value = opt.value;
                                         ev.has_int = opt.has_int;
                                         ev.int_value = opt.int_value;
                                         harness.events.push_back(ev);
                                         return 0;
                                     });
    harness.positionals = harness.result.positionals;
    return harness;
}

cli::ParseOptions
rnp_parse_options()
{
    cli::ParseOptions config;
    config.first_index = 1;
    config.allow_abbreviations = true;
    config.allow_short_options = true;
    return config;
}

cli::ParseOptions
sop_parse_options(uint64_t subcommands)
{
    cli::ParseOptions config;
    config.first_index = 1;
    config.subcommands = subcommands;
    return config;
}

std::string
read_text_file(const std::string &path)
{
    std::ifstream in(path.c_str(), std::ios::binary);
    if (!in.good()) {
        ADD_FAILURE() << "cannot open " << path;
        return std::string();
    }
    std::string contents((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
    /* Checkout line endings can be CRLF on Windows; compare canonical LF. */
    std::string normalized;
    normalized.reserve(contents.size());
    for (size_t i = 0; i < contents.size(); i++) {
        if ((contents[i] == '\r') && ((i + 1) < contents.size()) &&
            (contents[i + 1] == '\n')) {
            continue;
        }
        normalized.push_back(contents[i]);
    }
    return normalized;
}

} // namespace

TEST_F(rnp_tests, test_cli_option_definition_table)
{
    for (auto app : {cli::App::Rnp, cli::App::Rnpkeys, cli::App::Rnpsop}) {
        const auto &table = cli::options();
        std::string help = cli::render_help(app);
        std::string man = cli::render_man_options(app);
        for (const auto &spec : table) {
            if (spec.app != app) {
                continue;
            }
            if ((spec.flags & cli::OPTION_HIDDEN) == 0) {
                bool available = cli::option_available(spec);
                if (!spec.long_name.empty()) {
                    if (available) {
                        EXPECT_NE(help.find("--" + spec.long_name), std::string::npos)
                          << "missing from help: --" << spec.long_name;
                        EXPECT_NE(man.find("--" + spec.long_name), std::string::npos)
                          << "missing from man fragment: --" << spec.long_name;
                    } else {
                        EXPECT_EQ(man.find("--" + spec.long_name), std::string::npos)
                          << "unavailable option in man fragment: --" << spec.long_name;
                    }
                } else if (spec.short_name) {
                    std::string shortopt = "-";
                    shortopt += spec.short_name;
                    if (available) {
                        EXPECT_NE(help.find(shortopt), std::string::npos)
                          << "missing from help: " << shortopt;
                        EXPECT_NE(man.find("*" + shortopt + "*"), std::string::npos)
                          << "missing from man fragment: " << shortopt;
                    } else {
                        EXPECT_EQ(man.find("*" + shortopt + "*"), std::string::npos)
                          << "unavailable option in man fragment: " << shortopt;
                    }
                }
                EXPECT_FALSE(spec.help.empty());
            }
            if (!spec.long_name.empty()) {
                for (const auto &other : table) {
                    if (&other == &spec || other.app != app) {
                        continue;
                    }
                    if (other.long_name != spec.long_name) {
                        continue;
                    }
                    if (app == cli::App::Rnpsop) {
                        /* The same spelling may be shared when the subcommand sets
                         * are disjoint (for example separate --as value sets). */
                        EXPECT_EQ(spec.subcommands & other.subcommands, 0u)
                          << "duplicate option --" << spec.long_name;
                    } else {
                        ADD_FAILURE() << "duplicate option --" << spec.long_name;
                    }
                }
            }
        }
    }

    /* The checked-in man fragments represent the full-feature build; compare
     * them exactly only when every feature-gated option is available. */
    const std::string source_dir = RNP_SOURCE_DIR;
    bool              all_available = true;
    for (const auto &spec : cli::options()) {
        if ((spec.flags & cli::OPTION_HIDDEN) == 0 && !cli::option_available(spec)) {
            all_available = false;
            break;
        }
    }
    if (all_available) {
        EXPECT_EQ(read_text_file(source_dir + "/src/rnp/rnp-options.adoc"),
                  cli::render_man_options(cli::App::Rnp));
        EXPECT_EQ(read_text_file(source_dir + "/src/rnpkeys/rnpkeys-options.adoc"),
                  cli::render_man_options(cli::App::Rnpkeys));
        EXPECT_EQ(read_text_file(source_dir + "/src/rnpsop/rnpsop-options.adoc"),
                  cli::render_man_options(cli::App::Rnpsop));
    }

    /* The man page sources are rendered with both asciidoctor and asciidoc-py
     * (ci/check-man-pages.sh). asciidoc-py turns paired single quotes into
     * typographic quotes while asciidoctor keeps them literal, so the man
     * fragments must not contain paired single quotes. */
    for (auto app : {cli::App::Rnp, cli::App::Rnpkeys, cli::App::Rnpsop}) {
        std::string man = cli::render_man_options(app);
        size_t      pos = 0;
        while (pos < man.size()) {
            size_t      end = man.find('\n', pos);
            std::string line =
              man.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
            size_t first = line.find('\'');
            if (first != std::string::npos) {
                EXPECT_EQ(line.find('\'', first + 1), std::string::npos)
                  << "paired single quotes in man fragment: " << line;
            }
            if (end == std::string::npos) {
                break;
            }
            pos = end + 1;
        }
    }

    std::string rnp_man = read_text_file(source_dir + "/src/rnp/rnp.1.adoc");
    std::string rnpkeys_man = read_text_file(source_dir + "/src/rnpkeys/rnpkeys.1.adoc");
    EXPECT_NE(rnp_man.find("include::rnp-options.adoc[]"), std::string::npos);
    EXPECT_NE(rnpkeys_man.find("include::rnpkeys-options.adoc[]"), std::string::npos);
    std::string rnpsop_man = read_text_file(source_dir + "/src/rnpsop/rnpsop.1.adoc");
    EXPECT_NE(rnpsop_man.find("include::rnpsop-options.adoc[]"), std::string::npos);

    /* The rnpsop man fragment is grouped by subcommand. */
    std::string sop_man = cli::render_man_options(cli::App::Rnpsop);
    for (const auto &cmd : cli::sop_commands()) {
        std::string heading = "=== " + std::string(cmd.name) + "\n";
        size_t      start = sop_man.find(heading);
        EXPECT_NE(start, std::string::npos) << "missing man subcommand: " << cmd.name;
        if ((start == std::string::npos) || !cmd.summary) {
            continue;
        }
        size_t      end = sop_man.find("\n=== ", start + 1);
        std::string section =
          sop_man.substr(start, end == std::string::npos ? end : end - start);
        EXPECT_NE(section.find(cmd.summary), std::string::npos)
          << "missing man summary for: " << cmd.name;
        if (cmd.positional_syntax && cmd.positional_syntax[0]) {
            EXPECT_NE(section.find(cmd.positional_syntax), std::string::npos)
              << "missing man positional syntax for: " << cmd.name;
        }
        for (const auto &spec : cli::options()) {
            if ((spec.app != cli::App::Rnpsop) || (spec.flags & cli::OPTION_HIDDEN) ||
                !cli::option_available(spec) || ((spec.subcommands & cmd.bit) == 0) ||
                spec.long_name.empty()) {
                continue;
            }
            EXPECT_NE(section.find("--" + spec.long_name), std::string::npos)
              << "missing option --" << spec.long_name << " under " << cmd.name;
        }
    }

    /* Defaults documented in help must agree with the shared constants. */
    std::string rnpkeys_help = cli::render_help(cli::App::Rnpkeys);
    EXPECT_NE(rnpkeys_help.find(std::to_string(DEFAULT_RSA_NUMBITS)), std::string::npos);
    EXPECT_EQ(rnpkeys_help.find("(2048)"), std::string::npos);

    /* The SOP command table drives the generated subcommand list. */
    std::string sop_help = cli::render_help(cli::App::Rnpsop);
    for (const auto &cmd : cli::sop_commands()) {
        EXPECT_NE(sop_help.find(std::string("  ") + cmd.name), std::string::npos)
          << "missing subcommand: " << cmd.name;
        EXPECT_NE(sop_help.find(cmd.summary), std::string::npos)
          << "missing summary for: " << cmd.name;
    }
}

TEST_F(rnp_tests, test_cli_option_parser_syntax)
{
    /* Long --name=value, long --name value, permutation, short options,
     * short clusters, attached and separate values, aliases and --. */
    auto parsed = parse(cli::App::Rnp,
                        {"file1",
                         "--homedir=/tmp/home",
                         "-u",
                         "uid1",
                         "-rrcpt",
                         "--userid=uid2",
                         "-z5",
                         "-es",
                         "--detached",
                         "--home",
                         "/tmp/home2",
                         "--bzip2",
                         "--",
                         "--not-an-option"},
                        rnp_parse_options());
    ASSERT_TRUE(parsed.result.ok());
    ASSERT_EQ(parsed.positionals.size(), 2);
    EXPECT_EQ(parsed.positionals[0], "file1");
    EXPECT_EQ(parsed.positionals[1], "--not-an-option");
    ASSERT_EQ(parsed.events.size(), 10);
    EXPECT_EQ(parsed.events[0].id, cli::RNP_OPT_HOMEDIR);
    EXPECT_EQ(parsed.events[0].value, "/tmp/home");
    EXPECT_EQ(parsed.events[1].id, cli::RNP_OPT_USERID);
    EXPECT_EQ(parsed.events[1].value, "uid1");
    EXPECT_EQ(parsed.events[2].id, cli::RNP_OPT_RECIPIENT);
    EXPECT_EQ(parsed.events[2].value, "rcpt");
    EXPECT_EQ(parsed.events[3].id, cli::RNP_OPT_USERID);
    EXPECT_EQ(parsed.events[4].id, cli::RNP_OPT_ZLEVEL);
    EXPECT_EQ(parsed.events[4].int_value, 5);
    EXPECT_EQ(parsed.events[5].id, cli::RNP_CMD_ENCRYPT);
    EXPECT_EQ(parsed.events[6].id, cli::RNP_CMD_SIGN);
    EXPECT_EQ(parsed.events[7].id, cli::RNP_OPT_DETACH);
    EXPECT_EQ(parsed.events[8].id, cli::RNP_OPT_HOMEDIR);
    EXPECT_EQ(parsed.events[8].value, "/tmp/home2");
    EXPECT_EQ(parsed.events[9].id, cli::RNP_OPT_ZALG_BZIP);

    /* Optional arguments only consume an attached =value. */
    parsed =
      parse(cli::App::Rnp, {"--enarmor=pubkey", "--enarmor", "file"}, rnp_parse_options());
    ASSERT_TRUE(parsed.result.ok());
    ASSERT_EQ(parsed.events.size(), 2);
    EXPECT_TRUE(parsed.events[0].has_value);
    EXPECT_EQ(parsed.events[0].value, "pubkey");
    EXPECT_FALSE(parsed.events[1].has_value);
    ASSERT_EQ(parsed.positionals.size(), 1);
    EXPECT_EQ(parsed.positionals[0], "file");

    parsed = parse(cli::App::Rnp, {"--aead=ocb", "--aead", "--no-wrap"}, rnp_parse_options());
    ASSERT_TRUE(parsed.result.ok());
    ASSERT_EQ(parsed.events.size(), 3);
    EXPECT_TRUE(parsed.events[0].has_value);
    EXPECT_FALSE(parsed.events[1].has_value);
    EXPECT_EQ(parsed.events[2].id, cli::RNP_OPT_NO_WRAP);

    /* Unique long-option prefixes remain accepted (used by existing scripts). */
    auto keys_parse =
      parse(cli::App::Rnpkeys, {"--revoke", "key", "--list"}, rnp_parse_options());
    ASSERT_TRUE(keys_parse.result.ok());
    ASSERT_EQ(keys_parse.events.size(), 2);
    EXPECT_EQ(keys_parse.events[0].id, cli::RNPKEYS_CMD_REVOKE_KEY);
    EXPECT_EQ(keys_parse.events[1].id, cli::RNPKEYS_CMD_LIST_KEYS);

    /* A short option name with a long-only optional argument does not eat the
     * rest of a short cluster. */
    keys_parse = parse(cli::App::Rnpkeys, {"-gfoo"}, rnp_parse_options());
    EXPECT_EQ(keys_parse.result.error, cli::ParseErrorKind::UnknownOption);

    /* --list-keys takes an optional attached format; a detached or bare
     * occurrence leaves the format unset and keeps following arguments as
     * positionals (filters). */
    keys_parse = parse(cli::App::Rnpkeys,
                       {"--list-keys=json",
                        "--list-keys=pretty",
                        "--list-keys=gpg",
                        "-l",
                        "--list-keys",
                        "alice"},
                       rnp_parse_options());
    ASSERT_TRUE(keys_parse.result.ok());
    ASSERT_EQ(keys_parse.events.size(), 5);
    EXPECT_TRUE(keys_parse.events[0].has_value);
    EXPECT_EQ(keys_parse.events[0].value, "json");
    EXPECT_TRUE(keys_parse.events[1].has_value);
    EXPECT_EQ(keys_parse.events[1].value, "pretty");
    EXPECT_TRUE(keys_parse.events[2].has_value);
    EXPECT_EQ(keys_parse.events[2].value, "gpg");
    EXPECT_FALSE(keys_parse.events[3].has_value);
    EXPECT_FALSE(keys_parse.events[4].has_value);
    for (const auto &event : keys_parse.events) {
        EXPECT_EQ(event.id, cli::RNPKEYS_CMD_LIST_KEYS);
    }
    ASSERT_EQ(keys_parse.positionals.size(), 1);
    EXPECT_EQ(keys_parse.positionals[0], "alice");

    auto bad_keys_format =
      parse(cli::App::Rnpkeys, {"--list-keys=bogus"}, rnp_parse_options());
    EXPECT_EQ(bad_keys_format.result.error, cli::ParseErrorKind::InvalidValue);
    EXPECT_NE(bad_keys_format.result.message.find("invalid --list-keys format 'bogus'"),
              std::string::npos)
      << bad_keys_format.result.message;
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnpkeys, bad_keys_format.result), 1);
}

TEST_F(rnp_tests, test_cli_option_parser_validation)
{
    auto check_invalid = [&](cli::App                        app,
                             const std::vector<std::string> &args,
                             const cli::ParseOptions &       config,
                             const std::string &             expected_message,
                             int                             expected_code) {
        auto parsed = parse(app, args, config);
        EXPECT_EQ(parsed.result.error, cli::ParseErrorKind::InvalidValue) << args[0];
        EXPECT_NE(parsed.result.message.find(expected_message), std::string::npos)
          << parsed.result.message;
        EXPECT_EQ(cli::map_parse_error(app, parsed.result), expected_code);
    };

    cli::ParseOptions rnp = rnp_parse_options();
    check_invalid(cli::App::Rnp, {"--pass-fd=abc"}, rnp, "Invalid file descriptor: abc", 2);
    check_invalid(cli::App::Rnp, {"--pass-fd=-1"}, rnp, "Invalid file descriptor: -1", 2);
    check_invalid(
      cli::App::Rnp, {"--numtries=0"}, rnp, "Incorrect value for --numtries option: 0", 2);
    check_invalid(cli::App::Rnp,
                  {"--aead-chunk-bits=17"},
                  rnp,
                  "Wrong argument value 17 for aead-chunk-bits, must be 0..16.",
                  2);
    check_invalid(
      cli::App::Rnp, {"-z10"}, rnp, "Bad compression level: 10. Should be 0..9", 2);
    check_invalid(cli::App::Rnp, {"--s2k-iterations=0"}, rnp, "Wrong iterations value: 0", 2);

    auto parsed = parse(cli::App::Rnp, {"--pass-fd=0", "--numtries=unlimited"}, rnp);
    ASSERT_TRUE(parsed.result.ok());
    ASSERT_EQ(parsed.events.size(), 2);
    EXPECT_EQ(parsed.events[0].int_value, 0);
    EXPECT_EQ(parsed.events[1].int_value, INFINITE_ATTEMPTS);

    parsed = parse(cli::App::Rnp, {"--aead-chunk-bits=16"}, rnp);
    ASSERT_TRUE(parsed.result.ok());
    EXPECT_EQ(parsed.events[0].int_value, 16);

    cli::ParseOptions keys = rnp_parse_options();
    check_invalid(cli::App::Rnpkeys, {"--numbits=768"}, keys, "wrong bits value: 768", 1);
    check_invalid(cli::App::Rnpkeys, {"--numbits=16385"}, keys, "wrong bits value: 16385", 1);
    parsed = parse(cli::App::Rnpkeys, {"--numbits=128"}, keys);
    ASSERT_TRUE(parsed.result.ok());
    EXPECT_EQ(parsed.events[0].int_value, 128);
    check_invalid(cli::App::Rnpkeys, {"--sub-numbits=768"}, keys, "wrong bits value: 768", 1);
    parsed = parse(cli::App::Rnpkeys, {"--sub-numbits=4096"}, keys);
    ASSERT_TRUE(parsed.result.ok());
    EXPECT_EQ(parsed.events[0].int_value, 4096);

    auto missing = parse(cli::App::Rnp, {"--cipher"}, rnp);
    EXPECT_EQ(missing.result.error, cli::ParseErrorKind::MissingArgument);
    EXPECT_EQ(missing.result.message, "option '--cipher' requires an argument");
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnp, missing.result), 1);

    auto unknown = parse(cli::App::Rnp, {"--bogus"}, rnp);
    EXPECT_EQ(unknown.result.error, cli::ParseErrorKind::UnknownOption);
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnp, unknown.result), 1);

    auto empty_name = parse(cli::App::Rnp, {"--=value"}, rnp);
    EXPECT_EQ(empty_name.result.error, cli::ParseErrorKind::UnknownOption);
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnp, empty_name.result), 1);

    auto unexpected = parse(cli::App::Rnp, {"--armor=yes"}, rnp);
    EXPECT_EQ(unexpected.result.error, cli::ParseErrorKind::UnexpectedValue);
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnp, unexpected.result), 1);

    /* Windows-style and Unicode argument values are passed through unchanged. */
    const std::string winpath = "C:\\Users\\Test User\\My Keys\\out.asc";
    parsed = parse(cli::App::Rnp, {"--output", winpath, winpath}, rnp);
    ASSERT_TRUE(parsed.result.ok());
    ASSERT_EQ(parsed.events.size(), 1);
    EXPECT_EQ(parsed.events[0].value, winpath);
    ASSERT_EQ(parsed.positionals.size(), 1);
    EXPECT_EQ(parsed.positionals[0], winpath);
}

TEST_F(rnp_tests, test_cli_option_parser_sop)
{
    cli::ParseOptions sign_opts = sop_parse_options(cli::SOP_CMD_SIGN);
    auto              parsed = parse(cli::App::Rnpsop,
                        {"--as=text", "--with-key-password=pw", "--no-armor", "--", "-key"},
                        sign_opts);
    ASSERT_TRUE(parsed.result.ok());
    ASSERT_EQ(parsed.events.size(), 3);
    EXPECT_EQ(parsed.events[0].id, cli::SOP_OPT_AS);
    EXPECT_EQ(parsed.events[0].value, "text");
    EXPECT_EQ(parsed.events[1].id, cli::SOP_OPT_WITH_KEY_PASSWORD);
    EXPECT_EQ(parsed.events[2].id, cli::SOP_OPT_NO_ARMOR);
    ASSERT_EQ(parsed.positionals.size(), 1);
    EXPECT_EQ(parsed.positionals[0], "-key");

    /* Options are scoped to their subcommand. */
    auto invalid = parse(cli::App::Rnpsop, {"--as=clearsigned"}, sign_opts);
    EXPECT_EQ(invalid.result.error, cli::ParseErrorKind::InvalidValue);
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnpsop, invalid.result), 41);

    cli::ParseOptions inline_sign_opts = sop_parse_options(cli::SOP_CMD_INLINE_SIGN);
    parsed = parse(cli::App::Rnpsop, {"--as=clearsigned"}, inline_sign_opts);
    EXPECT_TRUE(parsed.result.ok());

    cli::ParseOptions verify_opts = sop_parse_options(cli::SOP_CMD_VERIFY);
    auto              wrong_cmd = parse(cli::App::Rnpsop, {"--signing-only"}, verify_opts);
    EXPECT_EQ(wrong_cmd.result.error, cli::ParseErrorKind::UnknownOption);
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnpsop, wrong_cmd.result), 37);

    cli::ParseOptions encrypt_opts = sop_parse_options(cli::SOP_CMD_ENCRYPT);
    auto              bad_profile = parse(cli::App::Rnpsop, {"--profile=bogus"}, encrypt_opts);
    EXPECT_EQ(bad_profile.result.error, cli::ParseErrorKind::InvalidValue);
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnpsop, bad_profile.result), 89);

    auto missing = parse(cli::App::Rnpsop, {"--with-password"}, encrypt_opts);
    EXPECT_EQ(missing.result.error, cli::ParseErrorKind::MissingArgument);
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnpsop, missing.result), 19);

    parsed = parse(
      cli::App::Rnpsop, {"--with-key=first.key", "--with-key", "second.key"}, encrypt_opts);
    ASSERT_TRUE(parsed.result.ok());
    ASSERT_EQ(parsed.events.size(), 2);
    EXPECT_EQ(parsed.events[0].id, cli::SOP_OPT_WITH_KEY);
    EXPECT_EQ(parsed.events[0].value, "first.key");
    EXPECT_EQ(parsed.events[1].id, cli::SOP_OPT_WITH_KEY);
    EXPECT_EQ(parsed.events[1].value, "second.key");
    auto wrong_with_key = parse(cli::App::Rnpsop, {"--with-key=key"}, sign_opts);
    EXPECT_EQ(wrong_with_key.result.error, cli::ParseErrorKind::UnknownOption);
    EXPECT_EQ(cli::map_parse_error(cli::App::Rnpsop, wrong_with_key.result), 37);
}

TEST_F(rnp_tests, test_cli_password_attempts)
{
    rnp_cfg cfg;
    cfg.load_defaults();
    EXPECT_EQ(cfg.get_pswdtries(), MAX_PASSWORD_ATTEMPTS);
    cfg.set_str(CFG_NUMTRIES, "unlimited");
    EXPECT_EQ(cfg.get_pswdtries(), INFINITE_ATTEMPTS);
    cfg.set_str(CFG_NUMTRIES, "5");
    EXPECT_EQ(cfg.get_pswdtries(), 5);
    cfg.set_int(CFG_NUMTRIES, 7);
    EXPECT_EQ(cfg.get_pswdtries(), 7);
    cfg.set_str(CFG_NUMTRIES, "bogus");
    EXPECT_EQ(cfg.get_pswdtries(), MAX_PASSWORD_ATTEMPTS);
}
