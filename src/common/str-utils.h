/*
 * Copyright (c) 2019-2020 [Ribose Inc](https://www.ribose.com).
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

#ifndef RNP_STR_UTILS_H_
#define RNP_STR_UTILS_H_

#include <string>

namespace rnp {
char *strip_eol(char *s);
/**
 * @brief Strip EOL characters from the string's end.
 *
 * @param s string to check
 * @return true if EOL was found and stripped, or false otherwise.
 */
bool strip_eol(std::string &s);
bool is_blank_line(const char *line, size_t len);
bool str_case_eq(const char *s1, const char *s2);
bool str_case_eq(const std::string &s1, const std::string &s2);

bool        is_hex(const std::string &s);
std::string strip_hex(const std::string &s);

/**
 * @brief Convert string to lowercase and return it.
 */
char *lowercase(char *s);
bool  str_to_int(const std::string &s, int &val);
bool  is_slash(char c);

/**
 * @brief Escape control characters for safe display in a terminal.
 *
 * Replaces every byte in the range 0x00-0x1f and the DEL byte 0x7f with a
 * printable \xNN escape. All other bytes are copied unchanged, so UTF-8
 * text (including multi-byte sequences and printable non-ASCII characters)
 * is preserved. Intended for untrusted strings such as user IDs, notation
 * names and literal file names printed in text output; JSON renderers must
 * keep using a JSON escaper instead.
 */
std::string escape_terminal_text(const std::string &s);
} // namespace rnp
#ifdef _WIN32
std::wstring wstr_from_utf8(const char *s);
std::wstring wstr_from_utf8(const char *first, const char *last);
std::wstring wstr_from_utf8(const std::string &s);
std::string  wstr_to_utf8(const wchar_t *ws);
std::string  wstr_to_utf8(const std::wstring &ws);

/**
 * @brief Make the console decode the UTF-8 bytes written to it for the
 *        lifetime of the object, restoring the previous code page afterwards.
 *
 * Strings are handled as UTF-8 throughout the CLI (arguments arrive as UTF-16
 * through wmain and are converted), but the Windows console decodes the bytes
 * written to it using the console output code page, which defaults to the
 * system ANSI code page. Non-ASCII output, such as a userid, therefore shows
 * up as mojibake (issue #1370).
 *
 * Only a real console is touched: when both stdout and stderr are redirected
 * to a file or a pipe nothing is changed, so the consumer of the redirected
 * output still receives the raw UTF-8 bytes.
 */
class win_console_utf8 {
    unsigned prev_cp_;

  public:
    win_console_utf8();
    ~win_console_utf8();
    win_console_utf8(const win_console_utf8 &) = delete;
    win_console_utf8 &operator=(const win_console_utf8 &) = delete;
};
#endif // _WIN32
#endif
