/*
 * Copyright (c) 2017-2023, [Ribose Inc](https://www.ribose.com).
 * Copyright (c) 2009 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is originally derived from software contributed to
 * The NetBSD Foundation by Alistair Crooks (agc@netbsd.org), and
 * carried further by Ribose Inc (https://www.ribose.com).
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
/* Command line program to perform rnp operations */
#ifdef _MSC_VER
#include "uniwin.h"
#else
#include <getopt.h>
#endif
#include <stdio.h>
#include <string.h>
#include <vector>
#include "rnpkeys.h"
#include "str-utils.h"

extern struct option options[];
extern const char *  usage;

static optdefs_t
get_short_cmd(int ch)
{
    switch (ch) {
    case 'V':
        return CMD_VERSION;
    case 'g':
        return CMD_GENERATE_KEY;
    case 'l':
        return CMD_LIST_KEYS;
    case 'h':
        FALLTHROUGH_STATEMENT;
    default:
        return CMD_HELP;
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
        for (int i = 0; i < argc; i++) {
            storage.push_back(wstr_to_utf8(wargv[i]));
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

    if (argc < 2) {
        print_usage(usage);
        return EXIT_FAILURE;
    }

    cli_rnp_t rnp = {};

    rnp_cfg   cfg;
    optdefs_t cmd = CMD_NONE;
    int       optindex = 0;
    int       ch;

    while ((ch = getopt_long(argc, argv, "Vglh", options, &optindex)) != -1) {
        /* Check for unsupported command/option */
        if (ch == '?') {
            print_usage(usage);
            return EXIT_FAILURE;
        }

        optdefs_t newcmd = cmd;
        if (ch >= CMD_LIST_KEYS) {
            if (!setoption(cfg, &newcmd, options[optindex].val, optarg)) {
                ERR_MSG("Failed to process argument --%s", options[optindex].name);
                return EXIT_FAILURE;
            }
        } else {
            newcmd = get_short_cmd(ch);
        }

        if (cmd && newcmd != cmd) {
            ERR_MSG("Conflicting commands!");
            return EXIT_FAILURE;
        }
        cmd = newcmd;
    }

    /* No initialization required for these two commands. */
    if (cmd == CMD_HELP || cmd == CMD_VERSION) {
        return cli_rnp_t::ret_code(rnp_cmd(&rnp, cmd, NULL));
    }

    /* Do not tell the user that the keyring is empty when it is about to be
     * filled by the key generation itself. */
    if (cmd == CMD_GENERATE_KEY) {
        cfg.set_bool(CFG_KR_NO_EMPTY_NOTICE, true);
    }

    if (!rnpkeys_init(rnp, cfg)) {
        return EXIT_FAILURE;
    }

    if (!cli_rnp_setup(&rnp)) {
        return EXIT_FAILURE;
    }

    /* now do the required action for each of the command line args */
    if (optind == argc) {
        return cli_rnp_t::ret_code(rnp_cmd(&rnp, cmd, NULL));
    }
    bool success = true;
    for (int i = optind; i < argc; i++) {
        success = success && rnp_cmd(&rnp, cmd, argv[i]);
    }
    return cli_rnp_t::ret_code(success);
}
