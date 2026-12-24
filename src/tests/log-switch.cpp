/*
 * Copyright (c) 2018-2019 [Ribose Inc](https://www.ribose.com).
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
#include "env-utils.h"
#include <cstring>

static const char LOGTEST_FILENAME[] = "logtest.log";

TEST_F(rnp_tests, test_log_switch)
{
    FILE *stream = fopen(LOGTEST_FILENAME, "w");
    assert_non_null(stream);
    bool saved_rnp_log_switch = rnp_log_switch();

    // reset _rnp_log_switch manually
    set_rnp_log_switch(0);
    RNP_LOG_FD(stream, "x");
    fflush(stream);
    assert_int_equal(0, ftell(stream)); // nothing was written

    // enable _rnp_log_switch manually
    set_rnp_log_switch(1);
    RNP_LOG_FD(stream, "x");
    fflush(stream);
    assert_int_not_equal(0, ftell(stream)); // something was written

    fclose(stream);
    assert_int_equal(0, rnp_unlink(LOGTEST_FILENAME));

    stream = fopen(LOGTEST_FILENAME, "w");
    assert_non_null(stream);

    /* The value is copied: the pointer returned by getenv() is invalidated
     * by the unsetenv()/setenv() calls below (issue #2152). */
    std::string saved_env;
    bool        had_env = rnp::getenv_utf8(RNP_LOG_CONSOLE, saved_env);

    // let _rnp_log_switch initialize to 0 from unset environment variable
    assert_int_equal(0, unsetenv(RNP_LOG_CONSOLE));
    set_rnp_log_switch(-1);
    RNP_LOG_FD(stream, "x");
    fflush(stream);
    assert_int_equal(0, ftell(stream)); // nothing was written

    // let _rnp_log_switch initialize to 0 from environment variable "0"
    setenv(RNP_LOG_CONSOLE, "0", 1);
    set_rnp_log_switch(-1);
    RNP_LOG_FD(stream, "x");
    fflush(stream);
    assert_int_equal(0, ftell(stream)); // nothing was written

    // let _rnp_log_switch initialize to 1 from environment variable "1"
    setenv(RNP_LOG_CONSOLE, "1", 1);
    set_rnp_log_switch(-1);
    RNP_LOG_FD(stream, "x");
    fflush(stream);
    assert_int_not_equal(0, ftell(stream)); // something was written

    // restore environment variable
    if (had_env) {
        assert_int_equal(0, setenv(RNP_LOG_CONSOLE, saved_env.c_str(), 1));
    } else {
        unsetenv(RNP_LOG_CONSOLE);
    }

    // check temporary stopping of logging
    fclose(stream);
    assert_int_equal(0, rnp_unlink(LOGTEST_FILENAME));
    stream = fopen(LOGTEST_FILENAME, "w");

    set_rnp_log_switch(0);
    // make sure it will not allow logging
    rnp_log_continue();
    RNP_LOG_FD(stream, "y");
    fflush(stream);
    assert_int_equal(0, ftell(stream));
    // make sure logging was temporary stopped
    set_rnp_log_switch(1);
    rnp_log_stop();
    RNP_LOG_FD(stream, "y");
    fflush(stream);
    assert_int_equal(0, ftell(stream));
    // make sure logging continued
    rnp_log_continue();
    RNP_LOG_FD(stream, "y");
    fflush(stream);
    auto sz = ftell(stream);
    assert_int_not_equal(0, sz);
    {
        // check C++ object helper
        rnp::LogStop log_stop;
        RNP_LOG_FD(stream, "y");
        fflush(stream);
        assert_int_equal(sz, ftell(stream));
    }
    // make sure this continues logging
    {
        // check C++ object helper
        rnp::LogStop log_stop(false);
        RNP_LOG_FD(stream, "y");
        fflush(stream);
        assert_true(sz < ftell(stream));
        sz = ftell(stream);
    }
    // combine multiple log_stop calls
    rnp_log_stop();
    {
        rnp::LogStop log_stop;
        RNP_LOG_FD(stream, "y");
        fflush(stream);
        assert_int_equal(sz, ftell(stream));
    }
    // this should continue logging
    rnp_log_continue();
    RNP_LOG_FD(stream, "y");
    fflush(stream);
    auto sz2 = ftell(stream);
    assert_int_not_equal(sz2, sz);
    assert_true(sz2 > sz);

    // restore _rnp_log_switch
    set_rnp_log_switch(saved_rnp_log_switch ? 1 : 0);

    fclose(stream);
    assert_int_equal(0, rnp_unlink(LOGTEST_FILENAME));
}

struct LogSinkGuard {
    bool saved_switch;
    explicit LogSinkGuard(bool sw) : saved_switch(sw)
    {
    }
    ~LogSinkGuard()
    {
        rnp_log_set_callback(NULL, NULL);
        set_rnp_log_switch(saved_switch ? 1 : 0);
    }
};

static void
log_capture_cb(void *userdata, const char *message)
{
    static_cast<std::string *>(userdata)->append(message);
}

static int log_reentry_count = 0;

static void
log_reentrant_cb(void *userdata, const char *message)
{
    static_cast<std::string *>(userdata)->append(message);
    if (log_reentry_count++ == 0) {
        RNP_LOG("message from callback");
    }
}

static void
log_reset_cb(void *userdata, const char *message)
{
    static_cast<std::string *>(userdata)->append(message);
    rnp_log_set_callback(NULL, NULL);
}

TEST_F(rnp_tests, test_log_set_fd)
{
    bool         saved_switch = rnp_log_switch();
    LogSinkGuard guard(saved_switch);
    int          fd = rnp_open("logtest_fd.log", O_RDWR | O_CREAT | O_TRUNC, 0666);
    assert_true(fd >= 0);

    /* Installing a sink enables logging and duplicates the descriptor. */
    assert_rnp_success(rnp_log_set_fd(fd));
    close(fd);
    RNP_LOG("fd sink %d", 42);

    std::string text = file_to_str("logtest_fd.log");
    assert_int_equal(text.find("] fd sink 42\n"), text.size() - strlen("] fd sink 42\n"));
    assert_int_equal(text.find("["), 0);
    assert_int_not_equal(text.find("log-switch.cpp:"), std::string::npos);

    /* An invalid descriptor fails without replacing the current sink. */
    int badfd = rnp_open("logtest_bad.log", O_RDWR | O_CREAT | O_TRUNC, 0666);
    assert_true(badfd >= 0);
    close(badfd);
    assert_rnp_failure(rnp_log_set_fd(badfd));
    RNP_LOG("still fd sink");
    text = file_to_str("logtest_fd.log");
    assert_int_not_equal(text.find("] still fd sink\n"), std::string::npos);

    /* A callback replaces the fd sink. */
    std::string captured;
    /* replacing the callback from within a callback must not deadlock */
    std::string reset_captured;
    assert_rnp_success(rnp_log_set_callback(log_reset_cb, &reset_captured));
    RNP_LOG("reset from callback");
    assert_int_not_equal(reset_captured.find("] reset from callback\n"), std::string::npos);
    size_t reset_size = reset_captured.size();
    RNP_LOG("after reset callback");
    assert_int_equal(reset_captured.size(), reset_size);
    assert_rnp_success(rnp_log_set_callback(log_capture_cb, &captured));
    RNP_LOG("to callback");
    assert_int_not_equal(captured.find("] to callback\n"), std::string::npos);
    text = file_to_str("logtest_fd.log");
    assert_int_equal(text.find("to callback"), std::string::npos);

    /* Removing the sink restores the default state. */
    assert_rnp_success(rnp_log_set_callback(NULL, NULL));
    size_t captured_size = captured.size();
    RNP_LOG("not captured");
    assert_int_equal(captured.size(), captured_size);

    assert_int_equal(0, rnp_unlink("logtest_fd.log"));
    assert_int_equal(0, rnp_unlink("logtest_bad.log"));
}

TEST_F(rnp_tests, test_log_set_callback)
{
    bool         saved_switch = rnp_log_switch();
    LogSinkGuard guard(saved_switch);
    std::string  captured;
    assert_rnp_success(rnp_log_set_callback(log_capture_cb, &captured));

    RNP_LOG("callback message %s", "ok");
    assert_int_equal(captured.find("["), 0);
    assert_int_not_equal(captured.find("log-switch.cpp:"), std::string::npos);
    assert_int_not_equal(captured.find("] callback message ok\n"), std::string::npos);
    assert_false(captured.empty());
    if (!captured.empty()) {
        assert_int_equal(captured.back(), '\n');
    }

    /* A longer message still arrives complete and newline-terminated. */
    std::string longarg(700, 'x');
    RNP_LOG("long message %s", longarg.c_str());
    assert_int_not_equal(captured.find("] long message "), std::string::npos);
    assert_false(captured.empty());
    if (!captured.empty()) {
        assert_int_equal(captured.back(), '\n');
    }

    /* logging from inside the callback must not recurse into the callback */
    log_reentry_count = 0;
    assert_rnp_success(rnp_log_set_callback(log_reentrant_cb, &captured));
    size_t outer_size = captured.size();
    RNP_LOG("outer message");
    assert_int_equal(log_reentry_count, 1);
    assert_int_not_equal(captured.find("outer message", outer_size), std::string::npos);
    assert_int_equal(captured.find("message from callback", outer_size), std::string::npos);
    assert_rnp_success(rnp_log_set_callback(log_capture_cb, &captured));

    /* FFI-level messages follow the global sink when the ffi has no log fd. */
    rnp_ffi_t ffi = NULL;
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_input_t input = NULL;
    const char *msg = "hello";
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg, strlen(msg), true));
    size_t captured_size = captured.size();
    assert_rnp_failure(rnp_load_keys(ffi, "GPG", input, 119));
    size_t pos = captured.find("unexpected flags remaining: 0x");
    assert_int_not_equal(pos, std::string::npos);
    assert_true(pos >= captured_size);
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_ffi_destroy(ffi));

    /* Invalid fd does not replace the callback. */
    int badfd = rnp_open("logtest_bad.log", O_RDWR | O_CREAT | O_TRUNC, 0666);
    assert_true(badfd >= 0);
    close(badfd);
    assert_rnp_failure(rnp_log_set_fd(badfd));
    captured_size = captured.size();
    RNP_LOG("callback still");
    assert_true(captured.size() > captured_size);
    assert_int_not_equal(captured.find("] callback still\n"), std::string::npos);

    /* An explicit ffi log fd takes precedence over the global sink. */
    int fd = rnp_open("logtest_cb_ffi.log", O_RDWR | O_CREAT | O_TRUNC, 0666);
    assert_true(fd >= 0);
    assert_rnp_success(rnp_ffi_create(&ffi, "GPG", "GPG"));
    assert_rnp_success(rnp_ffi_set_log_fd(ffi, fd));
    captured_size = captured.size();
    assert_rnp_success(
      rnp_input_from_memory(&input, (const uint8_t *) msg, strlen(msg), true));
    assert_rnp_failure(rnp_load_keys(ffi, "GPG", input, 119));
    assert_int_equal(captured.size(), captured_size);
    assert_rnp_success(rnp_input_destroy(input));
    assert_rnp_success(rnp_ffi_destroy(ffi));
    std::string text = file_to_str("logtest_cb_ffi.log");
    assert_int_not_equal(text.find("unexpected flags remaining: 0x"), std::string::npos);

    /* Installing an fd sink replaces the callback. */
    fd = rnp_open("logtest_cb_fd.log", O_RDWR | O_CREAT | O_TRUNC, 0666);
    assert_true(fd >= 0);
    assert_rnp_success(rnp_log_set_fd(fd));
    close(fd);
    captured_size = captured.size();
    RNP_LOG("to fd sink");
    assert_int_equal(captured.size(), captured_size);
    text = file_to_str("logtest_cb_fd.log");
    assert_int_not_equal(text.find("] to fd sink\n"), std::string::npos);

    assert_rnp_success(rnp_log_set_fd(-1));
    assert_int_equal(0, rnp_unlink("logtest_bad.log"));
    assert_int_equal(0, rnp_unlink("logtest_cb_ffi.log"));
    assert_int_equal(0, rnp_unlink("logtest_cb_fd.log"));
}
