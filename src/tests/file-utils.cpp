/*
 * Copyright (c) 2020 [Ribose Inc](https://www.ribose.com).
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
#include "file-utils.h"
#include "env-utils.h"

#ifndef _WIN32
#include <signal.h>
#include <sys/resource.h>
#include <pwd.h>
#include <unistd.h>
#endif

TEST_F(rnp_tests, test_rnp_mkstemp)
{
#ifdef _WIN32
    const char  tmpl[17] = "test-file.XXXXXX";
    char        buf[17];
    const int   size = 20;
    int         fds[size];
    std::string filenames[size];
    for (int i = 0; i < size; i++) {
        memcpy(buf, tmpl, sizeof(buf));
        int fd = rnp_mkstemp(buf);
        assert_int_not_equal(-1, fd);
        fds[i] = fd;
        filenames[i] = buf;
    }
    assert_false(filenames[0] == filenames[1]);
    for (int i = 0; i < size; i++) {
        if (fds[i] != -1) {
            assert_int_equal(0, close(fds[i]));
            assert_int_equal(0, unlink(filenames[i].c_str()));
        }
    }
#endif
}

TEST_F(rnp_tests, test_rnp_access)
{
#ifdef _WIN32
    /* Assume we are running as non-Administrator user */
    assert_int_equal(0, rnp_access("C:\\Windows", F_OK));
    assert_int_equal(0, rnp_access("C:\\Windows", R_OK));
    assert_int_equal(0, rnp_access("C:\\Windows", W_OK));
    assert_int_equal(0, rnp_access("C:\\Windows\\System32\\User32.dll", F_OK));
    assert_int_equal(0, rnp_access("C:\\Windows\\System32\\User32.dll", R_OK));
    /* Should fail, but unfortunately _waccess() works this way */
    assert_int_equal(0, rnp_access("C:\\Windows\\System32\\User32.dll", W_OK));
#else
    /* Assume nothing about '/', '/tmp' or the current uid: sandboxed build
     * environments may deny access even to '/' (MacPorts, #2328), root passes
     * W_OK everywhere, and '/tmp' may be read-only. Check only the paths
     * which this test controls instead. */
    assert_int_equal(0, rnp_access(".", F_OK));
    assert_int_equal(0, rnp_access(".", R_OK));
    FILE *tmpf = fopen("rnp-access-test.tmp", "w");
    assert_non_null(tmpf);
    assert_int_equal(0, fclose(tmpf));
    assert_int_equal(0, rnp_access("rnp-access-test.tmp", F_OK));
    assert_int_equal(0, rnp_access("rnp-access-test.tmp", R_OK | W_OK));
    assert_int_equal(0, unlink("rnp-access-test.tmp"));
    assert_int_equal(-1, rnp_access("rnp-access-test.tmp", F_OK));
    /* Nonexistent paths must fail for any mode, regardless of the uid. */
    assert_int_equal(-1, rnp_access("rnp-access-nonexistent", F_OK));
    assert_int_equal(-1, rnp_access("rnp-access-nonexistent", W_OK));
#endif
}

/* Home directory detection must fall through the environment variables and
 * the system fallback, and must never return an empty path when HOME is
 * unset or empty. The reported Windows symptoms were
 * "Home directory '' does not exist or is not writable!" (issue #2134). */
TEST_F(rnp_tests, test_path_home_env)
{
    std::string saved_home, saved_userprofile, saved_homedrive, saved_homepath;
    bool        had_home = rnp::getenv_utf8("HOME", saved_home);
    bool        had_userprofile = rnp::getenv_utf8("USERPROFILE", saved_userprofile);
    bool        had_homedrive = rnp::getenv_utf8("HOMEDRIVE", saved_homedrive);
    bool        had_homepath = rnp::getenv_utf8("HOMEPATH", saved_homepath);

    /* An empty HOME counts as unset: a fallback must be used instead of
     * returning "". On Windows the setenv() test wrapper deletes the
     * variable for an empty value, which matches the Win32 environment
     * where an empty value removes the variable as well. */
    assert_int_equal(0, setenv("HOME", "", 1));
    unsetenv("USERPROFILE");
    assert_false(rnp::path::HOME().empty());

#ifdef _WIN32
    /* USERPROFILE is used when HOME is unset. */
    unsetenv("HOME");
    assert_int_equal(0, setenv("USERPROFILE", "C:\\rnp-test-home", 1));
    assert_string_equal(rnp::path::HOME().c_str(), "C:\\rnp-test-home");
    /* A subdirectory is appended to the detected home. */
    assert_string_equal(rnp::path::HOME(".rnp").c_str(), "C:\\rnp-test-home\\.rnp");
    /* HOME takes precedence over USERPROFILE when both are set. */
    assert_int_equal(0, setenv("HOME", "C:\\rnp-home", 1));
    assert_string_equal(rnp::path::HOME().c_str(), "C:\\rnp-home");
    /* HOMEDRIVE + HOMEPATH are used when the other variables are unset. */
    unsetenv("HOME");
    unsetenv("USERPROFILE");
    assert_int_equal(0, setenv("HOMEDRIVE", "C:", 1));
    assert_int_equal(0, setenv("HOMEPATH", "\\Users\\rnp", 1));
    assert_string_equal(rnp::path::HOME().c_str(), "C:\\Users\\rnp");
#else
    /* When HOME is unset or empty the passwd database provides the path. */
    unsetenv("HOME");
    assert_false(rnp::path::HOME().empty());
    /* HOME takes precedence when set. */
    assert_int_equal(0, setenv("HOME", "/rnp-test-home", 1));
    assert_string_equal(rnp::path::HOME().c_str(), "/rnp-test-home");
    assert_string_equal(rnp::path::HOME(".rnp").c_str(), "/rnp-test-home/.rnp");
#endif

    /* Restore the environment. */
    if (had_home) {
        setenv("HOME", saved_home.c_str(), 1);
    } else {
        unsetenv("HOME");
    }
    if (had_userprofile) {
        setenv("USERPROFILE", saved_userprofile.c_str(), 1);
    } else {
        unsetenv("USERPROFILE");
    }
    if (had_homedrive) {
        setenv("HOMEDRIVE", saved_homedrive.c_str(), 1);
    } else {
        unsetenv("HOMEDRIVE");
    }
    if (had_homepath) {
        setenv("HOMEPATH", saved_homepath.c_str(), 1);
    } else {
        unsetenv("HOMEPATH");
    }
}

TEST_F(rnp_tests, test_path_expand_tilde)
{
    std::string saved_home;
    bool        had_home = rnp::getenv_utf8("HOME", saved_home);
#ifdef _WIN32
    assert_int_equal(0, setenv("HOME", "C:\\rnp-test-home", 1));
    assert_string_equal(rnp::path::expand_tilde("~").c_str(), "C:\\rnp-test-home");
    assert_string_equal(rnp::path::expand_tilde("~/sub").c_str(), "C:\\rnp-test-home/sub");
    assert_string_equal(rnp::path::expand_tilde("~\\sub").c_str(), "C:\\rnp-test-home\\sub");
    assert_string_equal(rnp::path::expand_tilde("~unknownuser\\sub").c_str(),
                        "~unknownuser\\sub");
#else
    assert_int_equal(0, setenv("HOME", "/rnp-test-home", 1));
    assert_string_equal(rnp::path::expand_tilde("~").c_str(), "/rnp-test-home");
    assert_string_equal(rnp::path::expand_tilde("~/").c_str(), "/rnp-test-home/");
    assert_string_equal(rnp::path::expand_tilde("~/sub").c_str(), "/rnp-test-home/sub");
    assert_string_equal(rnp::path::expand_tilde("~/sub/dir").c_str(),
                        "/rnp-test-home/sub/dir");
    assert_string_equal(rnp::path::expand_tilde("/abs/path").c_str(), "/abs/path");
    assert_string_equal(rnp::path::expand_tilde("rel/~/path").c_str(), "rel/~/path");
    struct passwd *pwd = getpwuid(getuid());
    assert_non_null(pwd);
    std::string tilde_user = std::string("~") + pwd->pw_name;
    std::string user_home = pwd->pw_dir;
    assert_string_equal(rnp::path::expand_tilde(tilde_user).c_str(), user_home.c_str());
    assert_string_equal(rnp::path::expand_tilde(tilde_user + "/keyring").c_str(),
                        (user_home + "/keyring").c_str());
    assert_string_equal(rnp::path::expand_tilde("~rnp-no-such-user/x").c_str(),
                        "~rnp-no-such-user/x");
#endif
    if (had_home) {
        setenv("HOME", saved_home.c_str(), 1);
    } else {
        unsetenv("HOME");
    }
}

TEST_F(rnp_tests, test_rnp_dir_writable)
{
    /* A path which does not exist is not writable, and neither is a missing
     * path at all. */
    assert_false(rnp_dir_writable("no-such-dir-writable-test"));
    assert_false(rnp_dir_writable(NULL));

    /* A directory we create ourselves is writable, and the check must not
     * leave anything behind in it. */
    const std::string dir = "dir-writable-test";
    rmdir(dir.c_str());
    assert_int_equal(0, RNP_MKDIR(dir.c_str(), 0700));
    assert_true(rnp_dir_writable(dir.c_str()));
    assert_true(rnp::path::empty(dir));

#ifndef _WIN32
    /* Without the write permission the directory is not writable. Root
     * bypasses the permission bits, so only check as a non-root user. */
    if (geteuid() != 0) {
        assert_int_equal(0, chmod(dir.c_str(), 0500));
        assert_false(rnp_dir_writable(dir.c_str()));
        assert_int_equal(0, chmod(dir.c_str(), 0700));
    }
#else
    /* A regular file is not a directory to create a file in. */
    FILE *f = rnp_fopen("dir-writable-test-file", "wb");
    assert_non_null(f);
    fclose(f);
    assert_false(rnp_dir_writable("dir-writable-test-file"));
    rnp_unlink("dir-writable-test-file");
#endif
    rmdir(dir.c_str());
}

#ifndef _WIN32
TEST_F(rnp_tests, test_output_short_write)
{
    /* A short write, e.g. on a full filesystem or when a file size limit is
     * hit, must be reported as an error instead of silently dropping the
     * remaining data and reporting success while the output is truncated
     * (#2590). Writes are buffered in the output cache, so the failure
     * surfaces when the cache is flushed on rnp_output_finish(). */
    rnp_output_t output = NULL;
    assert_rnp_success(rnp_output_to_path(&output, "shortwrite-test"));

    std::vector<uint8_t> data(2048, 'A');
    size_t               written = 0;

    /* Limit the file size to 512 bytes: the flush of the 2048 buffered
     * bytes must fail. Lower only the soft limit - the hard limit cannot
     * be raised back by a non-root process. */
    struct rlimit    oldlim = {};
    struct sigaction sa = {}, oldsa = {};
    assert_int_equal(0, getrlimit(RLIMIT_FSIZE, &oldlim));
    struct rlimit lim = {512, oldlim.rlim_max};
    sa.sa_handler = SIG_IGN;
    assert_int_equal(0, sigaction(SIGXFSZ, &sa, &oldsa));
    assert_int_equal(0, setrlimit(RLIMIT_FSIZE, &lim));

    assert_rnp_success(rnp_output_write(output, data.data(), data.size(), NULL));
    assert_rnp_failure(rnp_output_finish(output));

    struct stat st = {};
    assert_int_equal(0, stat("shortwrite-test", &st));
    assert_true(st.st_size < (off_t) data.size());

    assert_int_equal(0, setrlimit(RLIMIT_FSIZE, &oldlim));
    sigaction(SIGXFSZ, &oldsa, NULL);

    rnp_output_destroy(output);
    unlink("shortwrite-test");

    /* Without the limit the same write fully succeeds */
    assert_rnp_success(rnp_output_to_path(&output, "shortwrite-test"));
    assert_rnp_success(rnp_output_write(output, data.data(), data.size(), &written));
    assert_int_equal(written, data.size());
    assert_rnp_success(rnp_output_finish(output));
    rnp_output_destroy(output);
    assert_int_equal(0, stat("shortwrite-test", &st));
    assert_int_equal(st.st_size, (off_t) data.size());
    unlink("shortwrite-test");
}
#endif
