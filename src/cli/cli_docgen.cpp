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

#include <cstdio>
#include <cstring>
#include <string>

int
main(int argc, char **argv)
{
    if ((argc < 2) || (argc > 3)) {
        fprintf(stderr, "Usage: rnp-cli-docgen <rnp|rnpkeys|rnpsop> [output]\n");
        return 1;
    }
    cli::App app;
    if (strcmp(argv[1], "rnp") == 0) {
        app = cli::App::Rnp;
    } else if (strcmp(argv[1], "rnpkeys") == 0) {
        app = cli::App::Rnpkeys;
    } else if (strcmp(argv[1], "rnpsop") == 0) {
        app = cli::App::Rnpsop;
    } else {
        fprintf(stderr, "Unknown CLI: %s\n", argv[1]);
        return 1;
    }
    std::string text = cli::render_man_options(app);
    FILE *      fp = stdout;
    if (argc == 3) {
        fp = fopen(argv[2], "wb");
        if (!fp) {
            fprintf(stderr, "Cannot open '%s' for writing\n", argv[2]);
            return 1;
        }
    }
    bool ok = fwrite(text.data(), 1, text.size(), fp) == text.size();
    if ((argc == 3) && (fclose(fp) != 0)) {
        ok = false;
    }
    return ok ? 0 : 1;
}
