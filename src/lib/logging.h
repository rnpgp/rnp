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

#ifndef RNP_LOGGING_H_
#define RNP_LOGGING_H_

#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
#define RNP_LOG_PRINTF_ATTR(fmt_index, args_index) \
    __attribute__((format(printf, fmt_index, args_index)))
#else
#define RNP_LOG_PRINTF_ATTR(fmt_index, args_index)
#endif

/* environment variable name */
static const char RNP_LOG_CONSOLE[] = "RNP_LOG_CONSOLE";

bool rnp_log_switch();
void set_rnp_log_switch(int8_t);
/* Put the switch back to the value it has at process start, undoing both
 * set_rnp_log_switch() and the lazy RNP_LOG_CONSOLE lookup. */
void reset_rnp_log_switch();
void rnp_log_stop();
void rnp_log_continue();

namespace rnp {
class LogStop {
    bool stop_;

  public:
    LogStop(bool stop = true) : stop_(stop)
    {
        if (stop_) {
            rnp_log_stop();
        }
    }
    ~LogStop()
    {
        if (stop_) {
            rnp_log_continue();
        }
    }
};

/* Diagnostic log sinks (see rnp_log_set_fd() and rnp_log_set_callback() in the public
 * API). log_write() routes to the installed sink, falling back to stderr; log_write_fp()
 * writes to an explicit stream, bypassing the sink. */
bool log_set_fd(int fd);
void log_set_callback(void (*cb)(void *, const char *), void *userdata);
void log_write(const char *func,
               const char *filename,
               int         line_num,
               const char *format,
               ...) noexcept RNP_LOG_PRINTF_ATTR(4, 5);
void log_write_fp(FILE *      fp,
                  const char *func,
                  const char *filename,
                  int         line_num,
                  const char *format,
                  ...) noexcept RNP_LOG_PRINTF_ATTR(5, 6);
void log_write_plain(const char *fmt, ...) noexcept RNP_LOG_PRINTF_ATTR(1, 2);
void log_write_fp_plain(FILE *fp, const char *fmt, ...) noexcept RNP_LOG_PRINTF_ATTR(2, 3);
} // namespace rnp

/* MSVC builds crop the computed prefix (plus the leading "src") from __FILE__;
 * other builds get a relative __FILE__ via -fmacro-prefix-map, so no cropping
 * is needed - and offset arithmetic here would corrupt paths when the build
 * system applies its own prefix mapping */
#ifndef SOURCE_PATH_SIZE
#define SOURCE_PATH_SIZE 0
#endif
#if SOURCE_PATH_SIZE
#define __SOURCE_PATH_FILE__ (&(__FILE__[SOURCE_PATH_SIZE + 3]))
#else
#define __SOURCE_PATH_FILE__ (__FILE__)
#endif

#define RNP_LOG_FD(fd, ...)                                                             \
    do {                                                                                \
        if (!rnp_log_switch())                                                          \
            break;                                                                      \
        rnp::log_write_fp((fd), __func__, __SOURCE_PATH_FILE__, __LINE__, __VA_ARGS__); \
    } while (0)

#define RNP_LOG(...)                                                           \
    do {                                                                       \
        if (!rnp_log_switch())                                                 \
            break;                                                             \
        rnp::log_write(__func__, __SOURCE_PATH_FILE__, __LINE__, __VA_ARGS__); \
    } while (0)

#define RNP_LOG_KEY(msg, key)                                                           \
    do {                                                                                \
        if (!(key)) {                                                                   \
            RNP_LOG(msg, "(null)");                                                     \
            break;                                                                      \
        }                                                                               \
        auto keyid = (key)->keyid();                                                    \
        auto idhex = bin_to_hex(keyid.data(), keyid.size(), rnp::HexFormat::Lowercase); \
        RNP_LOG(msg, idhex.c_str());                                                    \
    } while (0)

#if defined(ENABLE_PQC_DBG_LOG)

#define RNP_LOG_FD_NO_POS_INFO(fd, ...)             \
    do {                                            \
        if (!rnp_log_switch())                      \
            break;                                  \
        rnp::log_write_fp_plain((fd), __VA_ARGS__); \
    } while (0)

#define RNP_LOG_NO_POS_INFO(...)           \
    do {                                   \
        if (!rnp_log_switch())             \
            break;                         \
        rnp::log_write_plain(__VA_ARGS__); \
    } while (0)

#define RNP_LOG_U8VEC(msg, vec)                             \
    do {                                                    \
        if (vec.empty()) {                                  \
            RNP_LOG(msg, "(empty)");                        \
            break;                                          \
        }                                                   \
        std::vector<char> _tmp_hex_vec(vec.size() * 2 + 1); \
        rnp::hex_encode(vec.data(),                         \
                        vec.size(),                         \
                        _tmp_hex_vec.data(),                \
                        _tmp_hex_vec.size(),                \
                        rnp::HexFormat::Lowercase);         \
        RNP_LOG_NO_POS_INFO(msg, _tmp_hex_vec.data());      \
    } while (0)
#endif

#endif
