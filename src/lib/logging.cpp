/*-
 * Copyright (c) 2017-2021 Ribose Inc.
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

#include "string.h"
#include "logging.h"
#include "env-utils.h"
#include "file-utils.h"

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <mutex>
#include <string>
#include <vector>
#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

/* Value the switch has at process start: tests which share one process
 * restore it, so the logging state does not leak from one test to the next. */
#ifdef NDEBUG
static const int8_t _rnp_log_switch_default = -1; /* lazy-initialize later */
#else
static const int8_t _rnp_log_switch_default = 1; /* always on in debug build */
#endif

/* -1 -- not initialized
    0 -- logging is off
    1 -- logging is on
*/
static std::atomic<int8_t> _rnp_log_switch(_rnp_log_switch_default);

/* Temporary disable logging */
static thread_local std::atomic<size_t> _rnp_log_disable(0);

void
set_rnp_log_switch(int8_t value)
{
    _rnp_log_switch.store(value, std::memory_order_relaxed);
}

void
reset_rnp_log_switch()
{
    _rnp_log_switch.store(_rnp_log_switch_default, std::memory_order_relaxed);
}

bool
rnp_log_switch()
{
    if (_rnp_log_switch.load(std::memory_order_relaxed) < 0) {
        std::string var;
        int8_t      value = (rnp::getenv_utf8(RNP_LOG_CONSOLE, var) && (var != "0")) ? 1 : 0;
        int8_t      expected = -1;
        _rnp_log_switch.compare_exchange_strong(expected, value, std::memory_order_relaxed);
    }
    return !_rnp_log_disable.load(std::memory_order_relaxed) &&
           (_rnp_log_switch.load(std::memory_order_relaxed) > 0);
}

void
rnp_log_stop()
{
    size_t cur = _rnp_log_disable.load(std::memory_order_relaxed);
    while ((cur < SIZE_MAX) &&
           !_rnp_log_disable.compare_exchange_weak(cur, cur + 1, std::memory_order_relaxed)) {
    }
}

void
rnp_log_continue()
{
    size_t cur = _rnp_log_disable.load(std::memory_order_relaxed);
    while ((cur > 0) &&
           !_rnp_log_disable.compare_exchange_weak(cur, cur - 1, std::memory_order_relaxed)) {
    }
}

namespace rnp {

namespace {

struct LogSink {
    std::recursive_mutex mtx;
    FILE *               fp = nullptr;
    void (*cb)(void *, const char *) = nullptr;
    void *cb_userdata = nullptr;
};

LogSink &
log_sink()
{
    /* Intentionally leaked: logging may still be used from other static destructors. */
    static LogSink *sink = new LogSink();
    return *sink;
}

void
write_line(FILE *fp, const std::string &line)
{
    if (!line.empty()) {
        (void) fwrite(line.data(), 1, line.size(), fp);
    }
    (void) fflush(fp);
}

std::string
format_message(const char *func, const char *file, int line, const char *fmt, va_list ap)
{
    char    stackbuf[512];
    va_list ap_copy;
    va_copy(ap_copy, ap);
    int len = vsnprintf(stackbuf, sizeof(stackbuf), fmt, ap);
    if (len < 0) {
        va_end(ap_copy);
        return std::string();
    }

    std::string body;
    if ((size_t) len < sizeof(stackbuf)) {
        body.assign(stackbuf, (size_t) len);
        va_end(ap_copy);
    } else {
        std::vector<char> buf((size_t) len + 1);
        (void) vsnprintf(buf.data(), buf.size(), fmt, ap_copy);
        va_end(ap_copy);
        body.assign(buf.data(), (size_t) len);
    }

    std::string out;
    if (func) {
        out.append("[");
        out.append(func);
        out.append("() ");
        out.append(file ? file : "");
        out.append(":");
        out.append(std::to_string(line));
        out.append("] ");
    } else {
        out.append("[LOG] ");
    }
    out.append(body);
    out.push_back('\n');
    return out;
}

void
log_emit(
  FILE *explicit_fp, const char *func, const char *file, int line, const char *fmt, va_list ap)
{
    std::string                           msg = format_message(func, file, line, fmt, ap);
    LogSink &                             sink = log_sink();
    std::lock_guard<std::recursive_mutex> lock(sink.mtx);
    if (explicit_fp) {
        write_line(explicit_fp, msg);
        return;
    }
    if (sink.cb) {
        sink.cb(sink.cb_userdata, msg.c_str());
        return;
    }
    write_line(sink.fp ? sink.fp : stderr, msg);
}

void
clear_sink(LogSink &sink)
{
    if (sink.fp) {
        fclose(sink.fp);
        sink.fp = nullptr;
    }
    sink.cb = nullptr;
    sink.cb_userdata = nullptr;
}

} // namespace

bool
log_set_fd(int fd)
{
    if (fd < 0) {
        LogSink &sink = log_sink();
        {
            std::lock_guard<std::recursive_mutex> lock(sink.mtx);
            clear_sink(sink);
        }
        reset_rnp_log_switch();
        return true;
    }

#ifdef _WIN32
    int dupfd = _dup(fd);
#else
    int dupfd = dup(fd);
#endif
    if (dupfd < 0) {
        return false;
    }
    FILE *fp = rnp_fdopen(dupfd, "a");
    if (!fp) {
#ifdef _WIN32
        _close(dupfd);
#else
        close(dupfd);
#endif
        return false;
    }

    LogSink &sink = log_sink();
    {
        std::lock_guard<std::recursive_mutex> lock(sink.mtx);
        if (sink.fp) {
            fclose(sink.fp);
        }
        sink.fp = fp;
        sink.cb = nullptr;
        sink.cb_userdata = nullptr;
    }
    set_rnp_log_switch(1);
    return true;
}

void
log_set_callback(void (*cb)(void *, const char *), void *userdata)
{
    LogSink &sink = log_sink();
    {
        std::lock_guard<std::recursive_mutex> lock(sink.mtx);
        if (sink.fp) {
            fclose(sink.fp);
            sink.fp = nullptr;
        }
        sink.cb = cb;
        sink.cb_userdata = userdata;
    }
    if (cb) {
        set_rnp_log_switch(1);
    } else {
        reset_rnp_log_switch();
    }
}

void
log_write(const char *func, const char *file, int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_emit(nullptr, func, file, line, fmt, ap);
    va_end(ap);
}

void
log_write_fp(FILE *fp, const char *func, const char *file, int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_emit(fp, func, file, line, fmt, ap);
    va_end(ap);
}

void
log_write_plain(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_emit(nullptr, nullptr, nullptr, 0, fmt, ap);
    va_end(ap);
}

void
log_write_fp_plain(FILE *fp, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_emit(fp, nullptr, nullptr, 0, fmt, ap);
    va_end(ap);
}

} // namespace rnp
