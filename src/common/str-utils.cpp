/*
 * Copyright (c) 2017 [Ribose Inc](https://www.ribose.com).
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
/** String utilities
 *  @file
 */

#include <cstddef>
#include <cstring>
#include <cctype>
#include <stdexcept>
#include "str-utils.h"
#ifdef _WIN32
#include <cstdio>
#include <windows.h>
#endif

using std::size_t;
using std::strlen;

namespace rnp {
char *
strip_eol(char *s)
{
    size_t len = strlen(s);

    while ((len > 0) && ((s[len - 1] == '\n') || (s[len - 1] == '\r'))) {
        s[--len] = '\0';
    }

    return s;
}

bool
strip_eol(std::string &s)
{
    size_t len = s.size();
    while (len && ((s[len - 1] == '\n') || (s[len - 1] == '\r'))) {
        len--;
    }
    if (len == s.size()) {
        return false;
    }
    s.resize(len);
    return true;
}

bool
is_blank_line(const char *line, size_t len)
{
    for (size_t i = 0; i < len && line[i]; i++) {
        if (line[i] != ' ' && line[i] != '\t' && line[i] != '\r') {
            return false;
        }
    }
    return true;
}

bool
str_case_eq(const char *s1, const char *s2)
{
    while (*s1 && *s2) {
        if (std::tolower(*s1) != std::tolower(*s2)) {
            return false;
        }
        s1++;
        s2++;
    }
    return !*s1 && !*s2;
}

bool
str_case_eq(const std::string &s1, const std::string &s2)
{
    if (s1.size() != s2.size()) {
        return false;
    }
    return str_case_eq(s1.c_str(), s2.c_str());
}

static size_t
hex_prefix_len(const std::string &str)
{
    if ((str.length() >= 2) && (str[0] == '0') && ((str[1] == 'x') || (str[1] == 'X'))) {
        return 2;
    }
    return 0;
}

bool
is_hex(const std::string &s)
{
    for (size_t i = hex_prefix_len(s); i < s.length(); i++) {
        auto &ch = s[i];
        if ((ch >= '0') && (ch <= '9')) {
            continue;
        }
        if ((ch >= 'a') && (ch <= 'f')) {
            continue;
        }
        if ((ch >= 'A') && (ch <= 'F')) {
            continue;
        }
        if ((ch == ' ') || (ch == '\t')) {
            continue;
        }
        return false;
    }
    return true;
}

std::string
strip_hex(const std::string &s)
{
    std::string res = "";
    for (size_t idx = hex_prefix_len(s); idx < s.length(); idx++) {
        auto ch = s[idx];
        if ((ch == ' ') || (ch == '\t')) {
            continue;
        }
        res.push_back(ch);
    }
    return res;
}

char *
lowercase(char *s)
{
    if (!s) {
        return s;
    }
    for (char *ptr = s; *ptr; ++ptr) {
        *ptr = tolower(*ptr);
    }
    return s;
}

bool
str_to_int(const std::string &s, int &val)
{
    for (const char &ch : s) {
        if ((ch < '0') || (ch > '9')) {
            return false;
        }
    }
    try {
        val = std::stoi(s);
    } catch (std::out_of_range const &ex) {
        return false;
    }
    return true;
}

bool
is_slash(char c)
{
    return (c == '/') || (c == '\\');
}

std::string
escape_terminal_text(const std::string &s)
{
    static const char hex[] = "0123456789abcdef";
    std::string       out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if ((c < 0x20) || (c == 0x7f)) {
            out += "\\x";
            out += hex[c >> 4];
            out += hex[c & 0x0f];
        } else {
            out += static_cast<char>(c);
        }
    }
    return out;
}

} // namespace rnp

#ifdef _WIN32
/* Replace the deprecated std::wstring_convert / std::codecvt_utf8_utf16
 * pair (issue #2302) with the Win32 conversion APIs, which are the
 * supported path on modern Windows toolchains and avoid the known
 * Microsoft STL memory leak in wstring_convert. */

std::wstring
wstr_from_utf8(const char *s)
{
    if (!s || !*s) {
        return std::wstring();
    }
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0) {
        throw std::runtime_error("MultiByteToWideChar failed");
    }
    std::wstring out(static_cast<size_t>(n), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, &out[0], n) != n) {
        throw std::runtime_error("MultiByteToWideChar failed");
    }
    out.resize(static_cast<size_t>(n - 1));
    return out;
}

std::wstring
wstr_from_utf8(const char *first, const char *last)
{
    if (!first || first >= last) {
        return std::wstring();
    }
    int len = static_cast<int>(last - first);
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, first, len, NULL, 0);
    if (n <= 0) {
        throw std::runtime_error("MultiByteToWideChar failed");
    }
    std::wstring out(static_cast<size_t>(n), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, first, len, &out[0], n) != n) {
        throw std::runtime_error("MultiByteToWideChar failed");
    }
    return out;
}

std::wstring
wstr_from_utf8(const std::string &s)
{
    if (s.empty()) {
        return std::wstring();
    }
    return wstr_from_utf8(s.data(), s.data() + s.size());
}

std::string
wstr_to_utf8(const wchar_t *ws)
{
    if (!ws || !*ws) {
        return std::string();
    }
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ws, -1, NULL, 0, NULL, NULL);
    if (n <= 0) {
        throw std::runtime_error("WideCharToMultiByte failed");
    }
    std::string out(static_cast<size_t>(n), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ws, -1, &out[0], n, NULL, NULL) !=
        n) {
        throw std::runtime_error("WideCharToMultiByte failed");
    }
    out.resize(static_cast<size_t>(n - 1));
    return out;
}

std::string
wstr_to_utf8(const std::wstring &ws)
{
    if (ws.empty()) {
        return std::string();
    }
    int n = WideCharToMultiByte(CP_UTF8,
                                WC_ERR_INVALID_CHARS,
                                ws.data(),
                                static_cast<int>(ws.size()),
                                NULL,
                                0,
                                NULL,
                                NULL);
    if (n <= 0) {
        throw std::runtime_error("WideCharToMultiByte failed");
    }
    std::string out(static_cast<size_t>(n), '\0');
    if (WideCharToMultiByte(CP_UTF8,
                            WC_ERR_INVALID_CHARS,
                            ws.data(),
                            static_cast<int>(ws.size()),
                            &out[0],
                            n,
                            NULL,
                            NULL) != n) {
        throw std::runtime_error("WideCharToMultiByte failed");
    }
    return out;
}

win_console_utf8::win_console_utf8() : prev_cp_(0)
{
    /* Only a console decodes the bytes written to it. When both stdout and
     * stderr are redirected there is nothing to adjust, and the raw UTF-8
     * bytes must reach the consumer of the file or pipe unchanged. */
    DWORD  mode = 0;
    HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!handle || (handle == INVALID_HANDLE_VALUE) || !GetConsoleMode(handle, &mode)) {
        handle = GetStdHandle(STD_ERROR_HANDLE);
        if (!handle || (handle == INVALID_HANDLE_VALUE) || !GetConsoleMode(handle, &mode)) {
            return;
        }
    }
    const UINT cp = GetConsoleOutputCP();
    /* Nothing to do when the code page is unknown or already UTF-8, and no
     * point in remembering a code page we failed to replace. */
    if (!cp || (cp == CP_UTF8) || !SetConsoleOutputCP(CP_UTF8)) {
        return;
    }
    prev_cp_ = cp;
}

win_console_utf8::~win_console_utf8()
{
    if (!prev_cp_) {
        return;
    }
    /* Anything still buffered has to reach the console while it decodes UTF-8,
     * and the console shared with the parent shell is left as it was found. */
    fflush(nullptr);
    SetConsoleOutputCP(prev_cp_);
}
#endif
