/*
 * Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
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
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "../rnp_tests.h"
#include "../support.h"
#include <fcntl.h>
#include <unistd.h>
#include <cstring>

static void
guess_contents_capturing_stderr(const std::vector<uint8_t> &data, std::string &res)
{
    rnp_input_t input = NULL;
    assert_rnp_success(rnp_input_from_memory(&input, data.data(), data.size(), false));

    /* capture stderr to check that nothing is logged during the type guess */
    const char *errfname = "guess-stderr.log";
    int         errfd = open(errfname, O_RDWR | O_CREAT | O_TRUNC, 0600);
    assert_true(errfd >= 0);
    int saved_stderr = dup(STDERR_FILENO);
    assert_true(saved_stderr >= 0);
    assert_true(dup2(errfd, STDERR_FILENO) >= 0);

    char *contents = NULL;
    assert_rnp_success(rnp_guess_contents(input, &contents));

    fflush(stderr);
    dup2(saved_stderr, STDERR_FILENO);
    close(saved_stderr);
    close(errfd);

    res = contents;
    rnp_buffer_destroy(contents);
    rnp_input_destroy(input);
    /* make sure that nothing was logged to the stderr */
    assert_true(file_to_str(errfname).empty());
    assert_int_equal(rnp_unlink(errfname), 0);
}

TEST_F(rnp_tests, issue_1801_no_log_on_armor_type_guess)
{
    bool prev_log = rnp_log_switch();
    set_rnp_log_switch(1);

    const char *armorhdr = "-----BEGIN PGP MESSAGE-----\n\n";
    const char *armortrl = "\n-----END PGP MESSAGE-----\n";
    const char *b64line = "ywEBBHRlc3QK"; /* literal data packet 0xcb */

    std::string contents;

    /* armored message without the CRC line */
    std::vector<uint8_t> nocrc;
    nocrc.insert(nocrc.end(), armorhdr, armorhdr + strlen(armorhdr));
    nocrc.insert(nocrc.end(), b64line, b64line + strlen(b64line));
    nocrc.insert(nocrc.end(), armortrl, armortrl + strlen(armortrl));
    guess_contents_capturing_stderr(nocrc, contents);
    assert_string_equal(contents.c_str(), "message");

    /* armored message bigger than the source cache, cut in the middle of the base64 data */
    std::vector<uint8_t> big;
    big.insert(big.end(), armorhdr, armorhdr + strlen(armorhdr));
    std::vector<uint8_t> b64data(70000, 'y');
    big.insert(big.end(), b64data.begin(), b64data.end());
    big.insert(big.end(), armortrl, armortrl + strlen(armortrl));
    guess_contents_capturing_stderr(big, contents);
    assert_string_equal(contents.c_str(), "message");

    set_rnp_log_switch(prev_log ? 1 : 0);
}
