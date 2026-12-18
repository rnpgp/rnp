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
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <memory>
#include <mutex>
#ifdef _WIN32
#include <io.h>
#else
#include <fcntl.h>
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

struct LogCallback {
    void (*fn)(void *, const char *) = nullptr;
    void *userdata = nullptr;
};

struct LogSink {
    std::mutex                   mtx;
    FILE *                       fp = nullptr;
    std::shared_ptr<LogCallback> cb;
};

LogSink &
log_sink()
{
    /* Intentionally leaked: logging may still be used from other static destructors. */
    static LogSink *sink = new LogSink();
    return *sink;
}

void
write_line(FILE *fp, const char *line, size_t len) noexcept
{
    if (!fp || !len) {
        return;
    }
    (void) fwrite(line, 1, len, fp);
    (void) fflush(fp);
}

/* Format one complete, newline-terminated line into buf without allocating.
 * Returns the number of bytes written (excluding the terminating NUL). */
size_t
format_line(char *      buf,
            size_t      size,
            const char *func,
            const char *file,
            int         line,
            const char *fmt,
            va_list     ap) noexcept
{
    if (size < 2) {
        if (size) {
            buf[0] = '\0';
        }
        return 0;
    }

    size_t pos = 0;
    int    n;
    if (func) {
        n = snprintf(buf, size, "[%s() %s:%d] ", func, file ? file : "", line);
    } else {
        n = snprintf(buf, size, "[LOG] ");
    }
    if (n < 0) {
        buf[0] = '\0';
        return 0;
    }
    pos = ((size_t) n < size) ? (size_t) n : size - 1;

    if (pos + 1 < size) {
        /* Reserve one byte for the newline and one for the terminating NUL. */
        n = vsnprintf(buf + pos, size - pos - 1, fmt, ap);
        if (n >= 0) {
            if ((size_t) n < size - pos - 1) {
                pos += (size_t) n;
            } else {
                pos = size - 2;
            }
        }
    } else {
        pos = size - 2;
    }

    buf[pos++] = '\n';
    buf[pos] = '\0';
    return pos;
}

void
log_emit(FILE *      explicit_fp,
         const char *func,
         const char *file,
         int         line,
         const char *fmt,
         va_list     ap) noexcept
{
    char   buf[2048];
    size_t len = format_line(buf, sizeof(buf), func, file, line, fmt, ap);

    if (explicit_fp) {
        write_line(explicit_fp, buf, len);
        return;
    }

    LogSink &                    sink = log_sink();
    std::shared_ptr<LogCallback> cb;
    {
        std::lock_guard<std::mutex> lock(sink.mtx);
        if (sink.fp) {
            write_line(sink.fp, buf, len);
            return;
        }
        cb = sink.cb;
        if (!cb) {
            write_line(stderr, buf, len);
            return;
        }
    }

    /* Call the user callback without holding the sink lock. A message emitted from
     * within the callback falls back to stderr to avoid recursion. */
    static thread_local bool in_callback = false;
    if (in_callback) {
        write_line(stderr, buf, len);
        return;
    }
    in_callback = true;
    try {
        cb->fn(cb->userdata, buf);
    } catch (...) {
    }
    in_callback = false;
}

} // namespace

bool
log_set_fd(int fd)
{
    LogSink &sink = log_sink();
    if (fd < 0) {
        std::lock_guard<std::mutex> lock(sink.mtx);
        if (sink.fp) {
            fclose(sink.fp);
            sink.fp = nullptr;
        }
        sink.cb.reset();
        reset_rnp_log_switch();
        return true;
    }

#ifdef _WIN32
    int dupfd = _dup(fd);
#else
#ifdef F_DUPFD_CLOEXEC
    int dupfd;
    do {
        dupfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    } while ((dupfd < 0) && (errno == EINTR));
#else
    int dupfd = dup(fd);
    if (dupfd >= 0) {
        (void) fcntl(dupfd, F_SETFD, FD_CLOEXEC);
    }
#endif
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

    {
        std::lock_guard<std::mutex> lock(sink.mtx);
        if (sink.fp) {
            fclose(sink.fp);
        }
        sink.fp = fp;
        sink.cb.reset();
        set_rnp_log_switch(1);
    }
    return true;
}

void
log_set_callback(void (*cb)(void *, const char *), void *userdata)
{
    std::shared_ptr<LogCallback> holder;
    if (cb) {
        holder = std::make_shared<LogCallback>();
        holder->fn = cb;
        holder->userdata = userdata;
    }

    LogSink &                   sink = log_sink();
    std::lock_guard<std::mutex> lock(sink.mtx);
    if (sink.fp) {
        fclose(sink.fp);
        sink.fp = nullptr;
    }
    sink.cb = std::move(holder);
    if (cb) {
        set_rnp_log_switch(1);
    } else {
        reset_rnp_log_switch();
    }
}

void
log_write(const char *func, const char *file, int line, const char *fmt, ...) noexcept
{
    va_list ap;
    va_start(ap, fmt);
    log_emit(nullptr, func, file, line, fmt, ap);
    va_end(ap);
}

void
log_write_fp(
  FILE *fp, const char *func, const char *file, int line, const char *fmt, ...) noexcept
{
    va_list ap;
    va_start(ap, fmt);
    log_emit(fp, func, file, line, fmt, ap);
    va_end(ap);
}

void
log_write_plain(const char *fmt, ...) noexcept
{
    va_list ap;
    va_start(ap, fmt);
    log_emit(nullptr, nullptr, nullptr, 0, fmt, ap);
    va_end(ap);
}

void
log_write_fp_plain(FILE *fp, const char *fmt, ...) noexcept
{
    va_list ap;
    va_start(ap, fmt);
    log_emit(fp, nullptr, nullptr, 0, fmt, ap);
    va_end(ap);
}

} // namespace rnp
