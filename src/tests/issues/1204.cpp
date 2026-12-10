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

#include "rnp_tests.h"
#include "support.h"

int rnp_main(int argc, char **argv);

#define FILES "data/test_cli"

static int
call_rnp_va(const char *first, ...)
{
    std::vector<char *> args;
    args.push_back((char *) "rnp");
    va_list ap;
    va_start(ap, first);
    while (first) {
        args.push_back((char *) first);
        first = va_arg(ap, const char *);
    }
    va_end(ap);
    optind = 1;
    return rnp_main(args.size(), args.data());
}

static void
verify_capturing_stderr(std::initializer_list<const char *> args, std::string &err)
{
    std::vector<const char *> all = {"rnp"};
    all.insert(all.end(), args.begin(), args.end());

    const char *errfname = "verify-stderr.log";
    int         errfd = open(errfname, O_RDWR | O_CREAT | O_TRUNC, 0600);
    assert_true(errfd >= 0);
    int saved_stderr = dup(STDERR_FILENO);
    assert_true(saved_stderr >= 0);
    assert_true(dup2(errfd, STDERR_FILENO) >= 0);

    std::vector<char *> argv;
    for (auto a : all) {
        argv.push_back((char *) a);
    }
    optind = 1;
    int ret = rnp_main(argv.size(), argv.data());

    fflush(stderr);
    dup2(saved_stderr, STDERR_FILENO);
    close(saved_stderr);
    close(errfd);
    assert_int_equal(ret, 0);
    err = file_to_str(errfname);
    assert_int_equal(rnp_unlink(errfname), 0);
}

TEST_F(rnp_tests, issue_1204_inform_not_detached)
{
    /* sign a file inline and detached with the default key of the keyring 1 */
    assert_int_equal(0,
                     call_rnp_va("--homedir",
                                 "data/keyrings/1",
                                 "--password",
                                 "password",
                                 "--sign",
                                 FILES "/hello.txt",
                                 "--armor",
                                 "--output",
                                 "inline-signed.asc",
                                 NULL));
    assert_int_equal(0,
                     call_rnp_va("--homedir",
                                 "data/keyrings/1",
                                 "--password",
                                 "password",
                                 "--sign",
                                 "--detach",
                                 FILES "/hello.txt",
                                 "--armor",
                                 "--output",
                                 "detached-sig.asc",
                                 NULL));

    /* verifying inline-signed message must tell that signature is not detached */
    std::string err;
    verify_capturing_stderr({"--homedir",
                             "data/keyrings/1",
                             "--verify",
                             "inline-signed.asc",
                             "--output",
                             "verified.out"},
                            err);
    assert_true(err.find("Signature(s) verified successfully") != std::string::npos);
    assert_true(err.find("not detached") != std::string::npos);

    /* verifying detached signature must not print this warning */
    verify_capturing_stderr({"--homedir",
                             "data/keyrings/1",
                             "--verify",
                             "detached-sig.asc",
                             "--source",
                             FILES "/hello.txt"},
                            err);
    assert_true(err.find("Signature(s) verified successfully") != std::string::npos);
    assert_true(err.find("not detached") == std::string::npos);
}
