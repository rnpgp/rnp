/*-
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

/*
 * rnpsop : Stateless OpenPGP Command Line interface tool.
 *
 * Implements a subset of draft-dkg-openpgp-stateless-cli, including the
 * complete `sopv` verification subset:
 *
 *   rnpsop version [--extended|--backend|--sop-spec|--sopv]
 *   rnpsop list-profiles SUBCOMMAND
 *   rnpsop verify [--not-before=DATE] [--not-after=DATE] [--]
 *                 SIGNATURES CERTS [CERTS...]
 *   rnpsop inline-verify [--not-before=DATE] [--not-after=DATE]
 *                        [--verifications-out=VERIFICATIONS] [--]
 *                        CERTS [CERTS...]
 *   rnpsop validate-userid [--addr-spec-only] [--validate-at=DATE] [--]
 *                          USERID CERTS [CERTS...]
 *   rnpsop extract-cert [--no-armor] [--confirm-key-password=PASSWORD...]
 *                        [--] [KEYS...]
 *   rnpsop armor
 *   rnpsop dearmor
 *   rnpsop inline-detach [--no-armor] --signatures-out=SIGNATURES
 *   rnpsop sign [--no-armor] [--micalg-out=MICALG]
 *               [--with-key-password=PASSWORD...] [--as={binary|text}] [--] KEYS [KEYS...]
 *   rnpsop inline-sign [--no-armor] [--with-key-password=PASSWORD...]
 *                      [--as={binary|text|clearsigned}] [--] KEYS [KEYS...]
 *   rnpsop encrypt [--as={binary|text}] [--no-armor] [--with-password=PASSWORD...]
 *                  [--with-key=KEYS...] [--sign-with=KEYS...]
 *                  [--with-key-password=PASSWORD...] [--profile=PROFILE]
 *                  [--session-key-out=SESSIONKEY]
 *                  [--for={storage|communications|any}] [--] [CERTS...]
 *   rnpsop decrypt [--session-key-out=SESSIONKEY] [--with-session-key=SESSIONKEY...]
 *                  [--with-password=PASSWORD...] [--with-key-password=PASSWORD...]
 *                  [--verifications-out=VERIFICATIONS [--verify-with=CERTS...]
 *                   [--verify-not-before=DATE] [--verify-not-after=DATE]]
 *                  [--] [KEYS...]
 *   rnpsop generate-key [--no-armor] [--with-key-password=PASSWORD]
 *                       [--profile=PROFILE] [--signing-only] [--] [USERID...]
 *   rnpsop revoke-key [--no-armor] [--with-key-password=PASSWORD...]
 *   rnpsop certify-userid [--no-armor] --userid=USERID [--userid=USERID...]
 *                         [--with-key-password=PASSWORD...] [--no-require-self-sig]
 *                         [--] KEYS [KEYS...]
 *   rnpsop merge-certs [--no-armor] [--] CERTS [CERTS...]
 *   rnpsop change-key-password [--no-armor] [--new-key-password=PASSWORD]
 *                              [--old-key-password=PASSWORD...]
 *   rnpsop update-key [--no-armor] [--signing-only] [--revoke-deprecated-keys]
 *                     [--no-added-capabilities] [--profile=PROFILE]
 *                     [--with-key-password=PASSWORD...] [--merge-certs=CERTS...]
 *
 * The tool is fully stateless: it reads all OpenPGP material from the
 * files (or @ENV:/@FD: designators) named on the command line and never
 * touches any keyring on disk.
 */

#include <rnp/rnp.h>
#include <rnp/rnp_err.h>

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include <nlohmann/json.hpp>

#include "cli/cli_options.h"
#include "cli/typed_options.h"
#include "str-utils.h"
#include "crypto/alg_registry.h"
#include "key_capability_policy.hpp"
#include "sec_profile_defs.hpp"

/* The feature-indicator macros are emitted into rnp_export.h; accept both the
 * original and the renamed spelling. */
#if defined(RNP_CRYPTO_REFRESH) || defined(RNP_EXPERIMENTAL_CRYPTO_REFRESH)
#define RNPSOP_HAVE_CRYPTO_REFRESH 1
#endif
#if defined(RNP_PQC) || defined(RNP_EXPERIMENTAL_PQC)
#define RNPSOP_HAVE_PQC 1
#endif

namespace rnpsop {

/* SOP failure modes, see section 8 of the Stateless OpenPGP CLI draft. */
enum sop_err : int {
    SOP_OK = 0,
    SOP_UNSPECIFIED_FAILURE = 1,
    SOP_NO_SIGNATURE = 3,
    SOP_UNSUPPORTED_ASYMMETRIC_ALGO = 13,
    SOP_CERT_CANNOT_ENCRYPT = 17,
    SOP_MISSING_ARG = 19,
    SOP_INCOMPLETE_VERIFICATION = 23,
    SOP_CANNOT_DECRYPT = 29,
    SOP_PASSWORD_NOT_HUMAN_READABLE = 31,
    SOP_UNSUPPORTED_OPTION = 37,
    SOP_BAD_DATA = 41,
    SOP_EXPECTED_TEXT = 53,
    SOP_OUTPUT_EXISTS = 59,
    SOP_MISSING_INPUT = 61,
    SOP_KEY_IS_PROTECTED = 67,
    SOP_KEY_IS_NOT_PROTECTED = 68,
    SOP_UNSUPPORTED_SUBCOMMAND = 69,
    SOP_UNSUPPORTED_SPECIAL_PREFIX = 71,
    SOP_AMBIGUOUS_INPUT = 73,
    SOP_KEY_CANNOT_SIGN = 79,
    SOP_INCOMPATIBLE_OPTIONS = 83,
    SOP_UNSUPPORTED_PROFILE = 89,
    SOP_CERT_USERID_NO_MATCH = 107,
    SOP_KEY_CANNOT_CERTIFY = 109,
    SOP_PRIMARY_KEY_BAD = 103,
    SOP_RESOURCE_LIMIT_EXCEEDED = 113,
};

static const char *PROGRAM_NAME = "rnpsop";
/* highest version of the sopv interface which is covered completely */
static const char *SOPV_VERSION = "1.2";
static const char *SOP_SPEC = "draft-dkg-openpgp-stateless-cli-17";

/* Resource limits for verification and decryption of untrusted messages (issue #2847).
 * Defaults come from rnp_resource_profile_init(); the RNPSOP_MAX_* environment variables
 * and the repeatable --resource-limit NAME=VALUE option override them for this process. */
static void                   warn_msg(const char *fmt, ...);
static rnp_resource_profile_t g_resource_profile{};
static bool                   g_resource_profile_ready = false;

static bool
parse_resource_u64(const std::string &value, uint64_t &out)
{
    if (value.empty() || (value[0] == '-')) {
        return false;
    }
    errno = 0;
    char *             end = NULL;
    unsigned long long v = strtoull(value.c_str(), &end, 10);
    if (errno || !end || *end) {
        return false;
    }
    out = v;
    return true;
}

static bool
set_resource_limit(const std::string &name, uint64_t value)
{
    if (name == "max-input-bytes") {
        g_resource_profile.max_input_bytes = value;
    } else if (name == "max-decompressed-bytes") {
        g_resource_profile.max_decompressed_bytes = value;
    } else if (name == "max-packets") {
        g_resource_profile.max_packets = value;
    } else if (name == "max-nesting-depth") {
        g_resource_profile.max_nesting_depth = value;
    } else if (name == "max-signatures") {
        g_resource_profile.max_signatures = value;
    } else if (name == "max-keys") {
        g_resource_profile.max_keys = value;
    } else if (name == "max-time-ms") {
        g_resource_profile.max_time_ms = value;
    } else {
        return false;
    }
    return true;
}

static void
ensure_resource_profile()
{
    if (g_resource_profile_ready) {
        return;
    }
    g_resource_profile_ready = true;
    rnp_resource_profile_init(&g_resource_profile);
    static const char *const vars[][2] = {
      {"RNPSOP_MAX_INPUT_BYTES", "max-input-bytes"},
      {"RNPSOP_MAX_DECOMPRESSED_BYTES", "max-decompressed-bytes"},
      {"RNPSOP_MAX_PACKETS", "max-packets"},
      {"RNPSOP_MAX_NESTING_DEPTH", "max-nesting-depth"},
      {"RNPSOP_MAX_SIGNATURES", "max-signatures"},
      {"RNPSOP_MAX_KEYS", "max-keys"},
      {"RNPSOP_MAX_TIME_MS", "max-time-ms"},
    };
    for (const auto &v : vars) {
        const char *env = getenv(v[0]);
        if (!env || !*env) {
            continue;
        }
        uint64_t value = 0;
        if (!parse_resource_u64(env, value)) {
            warn_msg("invalid %s value '%s', using the default", v[0], env);
            continue;
        }
        set_resource_limit(v[1], value);
    }
}

static int
apply_resource_profile(rnp_op_verify_t op)
{
    ensure_resource_profile();
    if (rnp_op_verify_set_resource_profile(op, &g_resource_profile)) {
        warn_msg("failed to apply the resource limits");
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static bool g_debug = false;

/* printf-style diagnostics; C-compatible varargs are the format API. */
static void
warn_msg(const char *fmt, ...) // NOLINT(cert-dcl50-cpp)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "%s: ", PROGRAM_NAME);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* printf-style diagnostics; C-compatible varargs are the format API. */
static void
debug_msg(const char *fmt, ...) // NOLINT(cert-dcl50-cpp)
{
    if (!g_debug) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "%s: debug: ", PROGRAM_NAME);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static void
print_usage(FILE *fp)
{
    std::string help = cli::render_help(cli::App::Rnpsop);
    fputs(help.c_str(), fp);
}

/* ---------- basic I/O helpers ---------- */

static bool
file_exists(const std::string &path)
{
    FILE *fp = fopen(path.c_str(), "rb");
    if (!fp) {
        return false;
    }
    fclose(fp);
    return true;
}

static bool
read_all(FILE *fp, std::vector<uint8_t> &out)
{
    uint8_t buf[8192];
    size_t  nread = 0;
    while ((nread = fread(buf, 1, sizeof(buf), fp)) > 0) {
        try {
            out.insert(out.end(), buf, buf + nread);
        } catch (const std::exception &e) {
            warn_msg("failed to buffer input: %s", e.what());
            return false;
        }
    }
    return !ferror(fp);
}

#ifdef _WIN32
static bool
read_fd_bytes(int fd, std::vector<uint8_t> &out)
{
    uint8_t buf[8192];
    int     nread = 0;
    while ((nread = _read(fd, buf, sizeof(buf))) > 0) {
        try {
            out.insert(out.end(), buf, buf + nread);
        } catch (const std::exception &e) {
            warn_msg("failed to buffer input: %s", e.what());
            return false;
        }
    }
    return nread == 0;
}

static bool
write_fd_bytes(int fd, const uint8_t *data, size_t len)
{
    while (len > 0) {
        int written = _write(fd, data, (unsigned) (len > 0x7fffffff ? 0x7fffffff : len));
        if (written <= 0) {
            return false;
        }
        data += written;
        len -= written;
    }
    return true;
}
#else
static bool
read_fd_bytes(int fd, std::vector<uint8_t> &out)
{
    uint8_t buf[8192];
    ssize_t nread = 0;
    while ((nread = read(fd, buf, sizeof(buf))) > 0) {
        try {
            out.insert(out.end(), buf, buf + nread);
        } catch (const std::exception &e) {
            warn_msg("failed to buffer input: %s", e.what());
            return false;
        }
    }
    return nread == 0;
}

static bool
write_fd_bytes(int fd, const uint8_t *data, size_t len)
{
    while (len > 0) {
        ssize_t written = write(fd, data, len);
        if (written <= 0) {
            if ((written < 0) && (errno == EINTR)) {
                continue;
            }
            return false;
        }
        data += written;
        len -= written;
    }
    return true;
}
#endif

/*
 * Read an indirect input argument, handling the @ENV: and @FD: special
 * designators (section 7.1 of the draft). Returns one of sop_err.
 */
static int
read_input(const std::string &arg, std::vector<uint8_t> &out)
{
    out.clear();
    if (!arg.empty() && (arg[0] == '@')) {
        /* Warn about the ambiguity with an actual file of the same name,
         * as permitted by section 11.9 of the draft. */
        if (file_exists(arg)) {
            warn_msg("input '%s' matches an existing file", arg.c_str());
            return SOP_AMBIGUOUS_INPUT;
        }
        if (arg.compare(0, 5, "@ENV:") == 0) {
            std::string name = arg.substr(5);
            if (name.empty()) {
                return SOP_UNSUPPORTED_SPECIAL_PREFIX;
            }
            const char *val = getenv(name.c_str());
            if (!val) {
                warn_msg("environment variable '%s' is not set", name.c_str());
                return SOP_MISSING_INPUT;
            }
            try {
                out.assign(val, val + strlen(val));
            } catch (const std::exception &e) {
                warn_msg("failed to buffer input: %s", e.what());
                return SOP_UNSPECIFIED_FAILURE;
            }
            return SOP_OK;
        }
        if (arg.compare(0, 4, "@FD:") == 0) {
            char *end = NULL;
            errno = 0;
            long fd = strtol(arg.c_str() + 4, &end, 10);
            if ((end == arg.c_str() + 4) || *end || (fd < 0) || (fd > INT32_MAX) ||
                (errno == ERANGE)) {
                return SOP_UNSUPPORTED_SPECIAL_PREFIX;
            }
            return read_fd_bytes((int) fd, out) ? SOP_OK : SOP_UNSPECIFIED_FAILURE;
        }
        return SOP_UNSUPPORTED_SPECIAL_PREFIX;
    }
    FILE *fp = fopen(arg.c_str(), "rb");
    if (!fp) {
        warn_msg("cannot open input '%s'", arg.c_str());
        return SOP_MISSING_INPUT;
    }
    bool res = read_all(fp, out);
    fclose(fp);
    return res ? SOP_OK : SOP_UNSPECIFIED_FAILURE;
}

/*
 * Create a brand new output file. Never follows a symbolic link (dangling or
 * not) and never replaces an existing directory entry: a path that already
 * exists fails with SOP_OUTPUT_EXISTS. The file is created with 0600
 * permissions so that outputs such as the session key stay private.
 */
static int
create_output_file(const std::string &path, int &fd)
{
#ifdef _WIN32
    int fdes = -1;
    try {
        fdes = _wopen(wstr_from_utf8(path).c_str(),
                      _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY,
                      _S_IREAD | _S_IWRITE);
    } catch (...) {
        errno = EINVAL;
        fdes = -1;
    }
    if (fdes < 0) {
        if (errno == EEXIST) {
            warn_msg("output file '%s' already exists", path.c_str());
            return SOP_OUTPUT_EXISTS;
        }
        warn_msg("cannot open output file '%s'", path.c_str());
        return SOP_UNSPECIFIED_FAILURE;
    }
#else
    int fdes = -1;
    do {
        fdes = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    } while ((fdes < 0) && (errno == EINTR));
    if (fdes < 0) {
        if ((errno == EEXIST) || (errno == ELOOP)) {
            warn_msg("output file '%s' already exists", path.c_str());
            return SOP_OUTPUT_EXISTS;
        }
        warn_msg("cannot open output file '%s'", path.c_str());
        return SOP_UNSPECIFIED_FAILURE;
    }
#endif
    fd = fdes;
    return SOP_OK;
}

static bool
write_output_fd(int fd, const std::string &data)
{
    const char *ptr = data.data();
    size_t      left = data.size();
    while (left) {
#ifdef _WIN32
        unsigned int chunk = (left > (1u << 30)) ? (1u << 30) : (unsigned int) left;
        int          n = _write(fd, ptr, chunk);
#else
        ssize_t n = write(fd, ptr, left);
#endif
        if (n < 0) {
#ifndef _WIN32
            if (errno == EINTR) {
                continue;
            }
#endif
            return false;
        }
        if (n == 0) {
            return false;
        }
        ptr += (size_t) n;
        left -= (size_t) n;
    }
    return true;
}

static void
remove_output_file(const std::string &path)
{
#ifdef _WIN32
    try {
        _wremove(wstr_from_utf8(path).c_str());
    } catch (...) {
    }
#else
    unlink(path.c_str());
#endif
}

/*
 * Write data to an indirect output argument. Only the @FD: designator is
 * supported for outputs (@ENV: is input-only), see section 7.1 of the draft.
 * Returns one of sop_err.
 */
static int
write_output(const std::string &arg, const std::string &data)
{
    if (!arg.empty() && (arg[0] == '@')) {
        if (arg.compare(0, 4, "@FD:") == 0) {
            char *end = NULL;
            errno = 0;
            long fd = strtol(arg.c_str() + 4, &end, 10);
            if ((end == arg.c_str() + 4) || *end || (fd < 0) || (fd > INT32_MAX) ||
                (errno == ERANGE)) {
                return SOP_UNSUPPORTED_SPECIAL_PREFIX;
            }
            return write_fd_bytes((int) fd, (const uint8_t *) data.data(), data.size()) ?
                     SOP_OK :
                     SOP_UNSPECIFIED_FAILURE;
        }
        return SOP_UNSUPPORTED_SPECIAL_PREFIX;
    }
    int fd = -1;
    int err = create_output_file(arg, fd);
    if (err != SOP_OK) {
        return err;
    }
    bool written = write_output_fd(fd, data);
#ifdef _WIN32
    if (_close(fd) != 0) {
        written = false;
    }
#else
    if (close(fd) != 0) {
        written = false;
    }
#endif
    if (!written) {
        remove_output_file(arg);
        warn_msg("failed to write output file '%s'", arg.c_str());
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

/* ---------- date handling (section 6.1 of the draft) ---------- */

/* days from civil, Howard Hinnant's algorithm */
static int64_t
days_from_civil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    const int64_t  era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned) (y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t) doe - 719468;
}

static bool
parse_num(const char *&p, int digits, long &out)
{
    long val = 0;
    for (int idx = 0; idx < digits; idx++) {
        if (!isdigit((unsigned char) *p)) {
            return false;
        }
        val = val * 10 + (*p - '0');
        p++;
    }
    out = val;
    return true;
}

/*
 * Parse a DATE argument: `-` (no limit), `now`, or an ISO-8601 timestamp
 * with (optional) timezone. Timezone-less values are treated as UTC.
 */
static bool
parse_sop_date(const std::string &str, bool &is_none, uint64_t &out)
{
    is_none = false;
    if (str == "-") {
        is_none = true;
        return true;
    }
    if (str == "now") {
        out = (uint64_t)::time(NULL);
        return true;
    }
    const char *p = str.c_str();
    long        year = 0, mon = 0, mday = 0, hour = 0, min = 0, sec = 0;
    bool        basic = false;
    if (!parse_num(p, 4, year)) {
        return false;
    }
    if (*p != '-') {
        basic = true;
    } else {
        p++;
    }
    if (!parse_num(p, 2, mon)) {
        return false;
    }
    if (!basic && (*p == '-')) {
        p++;
    }
    if (!parse_num(p, 2, mday)) {
        return false;
    }
    if ((*p == 'T') || (*p == 't') || (*p == ' ')) {
        p++;
        if (!parse_num(p, 2, hour)) {
            return false;
        }
        if (!basic && (*p == ':')) {
            p++;
        }
        if (!parse_num(p, 2, min)) {
            return false;
        }
        if (!basic && (*p == ':')) {
            p++;
        }
        if (!parse_num(p, 2, sec)) {
            return false;
        }
        if (*p == '.') {
            p++;
            while (isdigit((unsigned char) *p)) {
                p++;
            }
        }
    }
    /* timezone */
    int64_t offset = 0;
    if ((*p == 'Z') || (*p == 'z')) {
        p++;
    } else if ((*p == '+') || (*p == '-')) {
        int64_t sign = (*p == '+') ? 1 : -1;
        p++;
        long zhour = 0, zmin = 0;
        if (!parse_num(p, 2, zhour)) {
            return false;
        }
        if (*p == ':') {
            p++;
        }
        if (isdigit((unsigned char) *p)) {
            if (!parse_num(p, 2, zmin)) {
                return false;
            }
        }
        if ((zhour > 23) || (zmin > 59)) {
            return false;
        }
        offset = sign * (zhour * 3600 + zmin * 60);
    }
    if (*p) {
        return false;
    }
    if ((mon < 1) || (mon > 12) || (mday < 1) || (mday > 31) || (hour > 23) || (min > 59) ||
        (sec > 60)) {
        return false;
    }
    int64_t val =
      days_from_civil(year, mon, mday) * 86400 + hour * 3600 + min * 60 + sec - offset;
    if (val < 0) {
        /* clamp to the epoch, OpenPGP timestamps are unsigned */
        val = 0;
    }
    out = (uint64_t) val;
    return true;
}

static std::string
format_iso8601(uint32_t stamp)
{
    time_t    ttime = (time_t) stamp;
    struct tm tms;
#ifdef _WIN32
    gmtime_s(&tms, &ttime);
#else
    gmtime_r(&ttime, &tms);
#endif
    char buf[32] = {0};
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tms);
    return buf;
}

/*
 * JSON string escaping that also validates UTF-8: a byte sequence which is
 * not valid UTF-8 is replaced with the U+FFFD escape so the resulting JSON
 * document is always valid UTF-8, as required by RFC 8259.
 */
static std::string
json_escape(const std::string &s)
{
    std::string res = "\"";
    for (size_t i = 0; i < s.size();) {
        unsigned char c = (unsigned char) s[i];
        if (c < 0x80) {
            switch (c) {
            case '"':
                res += "\\\"";
                break;
            case '\\':
                res += "\\\\";
                break;
            case '\b':
                res += "\\b";
                break;
            case '\f':
                res += "\\f";
                break;
            case '\n':
                res += "\\n";
                break;
            case '\r':
                res += "\\r";
                break;
            case '\t':
                res += "\\t";
                break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    res += buf;
                } else {
                    res += (char) c;
                }
                break;
            }
            i++;
            continue;
        }
        size_t   need = 0;
        uint32_t cp = 0;
        if ((c & 0xE0) == 0xC0) {
            need = 1;
            cp = c & 0x1F;
        } else if ((c & 0xF0) == 0xE0) {
            need = 2;
            cp = c & 0x0F;
        } else if ((c & 0xF8) == 0xF0) {
            need = 3;
            cp = c & 0x07;
        }
        bool valid = need && (i + need < s.size());
        for (size_t j = 1; valid && j <= need; j++) {
            unsigned char b = (unsigned char) s[i + j];
            if ((b & 0xC0) != 0x80) {
                valid = false;
            } else {
                cp = (cp << 6) | (b & 0x3F);
            }
        }
        if (valid && (need == 1) && (cp < 0x80)) {
            valid = false;
        }
        if (valid && (need == 2) && (cp < 0x800)) {
            valid = false;
        }
        if (valid && (need == 3) && ((cp < 0x10000) || (cp > 0x10FFFF))) {
            valid = false;
        }
        if (valid && (cp >= 0xD800) && (cp <= 0xDFFF)) {
            valid = false;
        }
        if (valid) {
            res.append(s, i, need + 1);
            i += need + 1;
        } else {
            res += "\\ufffd";
            i++;
        }
    }
    res += "\"";
    return res;
}

/* ---------- FFI helpers ---------- */

class RnpFfi {
  public:
    RnpFfi()
    {
        if (rnp_ffi_create(&ffi_, "GPG", "GPG")) {
            ffi_ = NULL;
        }
    }
    ~RnpFfi()
    {
        if (ffi_) {
            rnp_ffi_destroy(ffi_);
        }
    }
    RnpFfi(const RnpFfi &) = delete;
    RnpFfi &operator=(const RnpFfi &) = delete;
    bool
    ok() const
    {
        return ffi_ != NULL;
    }
    rnp_ffi_t
    get() const
    {
        return ffi_;
    }

  private:
    rnp_ffi_t ffi_;
};

class RnpInput {
  public:
    rnp_input_t in = NULL;
    ~RnpInput()
    {
        rnp_input_destroy(in);
    }
};

class RnpOutput {
  public:
    rnp_output_t out = NULL;
    ~RnpOutput()
    {
        rnp_output_destroy(out);
    }
};

class RnpKey {
  public:
    rnp_key_handle_t key = NULL;
    ~RnpKey()
    {
        rnp_key_handle_destroy(key);
    }
};

class RnpSigHandle {
  public:
    rnp_signature_handle_t sig = NULL;
    ~RnpSigHandle()
    {
        rnp_signature_handle_destroy(sig);
    }
};

static int
read_stdin(std::vector<uint8_t> &out)
{
    if (!read_all(stdin, out)) {
        warn_msg("failed to read standard input");
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static int
write_stdout(const std::vector<uint8_t> &data)
{
    if (!data.empty() && (fwrite(data.data(), 1, data.size(), stdout) != data.size())) {
        warn_msg("failed to write standard output");
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (fflush(stdout)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

/* Finalize a memory output and copy its contents out. */
static bool
output_get_bytes(rnp_output_t out, std::vector<uint8_t> &data)
{
    data.clear();
    if (rnp_output_finish(out)) {
        warn_msg("failed to finalize output");
        return false;
    }
    uint8_t *buf = NULL;
    size_t   len = 0;
    if (rnp_output_memory_get_buf(out, &buf, &len, false)) {
        return false;
    }
    try {
        data.assign(buf, buf + len);
    } catch (const std::exception &e) {
        warn_msg("failed to buffer output: %s", e.what());
        return false;
    }
    return true;
}

/* ---------- SOP packet stream classification ---------- */

/*
 * Shape of an OpenPGP packet stream as defined by draft
 * draft-dkg-openpgp-stateless-cli-17 section 7 and section 11.4:
 * SIGNATURES, CERTS, KEYS, CIPHERTEXT or INLINESIGNED.
 */
enum class SopStreamType {
    Invalid = 0,
    Signatures,
    Certs,
    Keys,
    Ciphertext,
    Inlinesigned,
};

static bool
dump_packet_tags(const std::vector<uint8_t> &blob, std::vector<int> &tags)
{
    tags.clear();
    if (blob.empty()) {
        return false;
    }
    RnpInput in;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true)) {
        return false;
    }
    char *       json = NULL;
    rnp_result_t ret = rnp_dump_packets_to_json(in.in, 0, &json);
    if (ret || !json) {
        rnp_buffer_destroy(json);
        return false;
    }
    bool ok = false;
    try {
        auto parsed = nlohmann::json::parse(json);
        if (parsed.is_array()) {
            ok = true;
            for (const auto &item : parsed) {
                if (!item.is_object() || !item.contains("header") ||
                    !item["header"].is_object()) {
                    ok = false;
                    break;
                }
                const auto &header = item["header"];
                if (!header.contains("tag") || !header["tag"].is_number_integer()) {
                    ok = false;
                    break;
                }
                tags.push_back(header["tag"].get<int>());
            }
        }
    } catch (const std::exception &e) {
        debug_msg("failed to parse packet dump: %s", e.what());
        ok = false;
    }
    rnp_buffer_destroy(json);
    if (!ok) {
        tags.clear();
    }
    return ok;
}

static SopStreamType
classify_packet_tags(const std::vector<int> &tags)
{
    if (tags.empty()) {
        return SopStreamType::Invalid;
    }
    /* SIGNATURES: one or more Signature packets, nothing else. */
    bool all_signatures = true;
    for (int tag : tags) {
        if (tag != 2) {
            all_signatures = false;
            break;
        }
    }
    if (all_signatures) {
        return SopStreamType::Signatures;
    }
    /* KEYS: Transferable Secret Keys start with a Secret-Key packet. */
    if (tags[0] == 5) {
        for (int tag : tags) {
            switch (tag) {
            case 5:  /* Secret-Key */
            case 7:  /* Secret-Subkey */
            case 14: /* Public-Subkey */
            case 13: /* User ID */
            case 17: /* User Attribute */
            case 2:  /* Signature */
                break;
            default:
                return SopStreamType::Invalid;
            }
        }
        return SopStreamType::Keys;
    }
    /* CERTS: Transferable Public Keys start with a Public-Key packet. */
    if (tags[0] == 6) {
        for (int tag : tags) {
            switch (tag) {
            case 6:  /* Public-Key */
            case 14: /* Public-Subkey */
            case 13: /* User ID */
            case 17: /* User Attribute */
            case 2:  /* Signature */
                break;
            default:
                return SopStreamType::Invalid;
            }
        }
        return SopStreamType::Certs;
    }
    /* CIPHERTEXT: PKESKs and SKESKs followed by one encrypted data packet. */
    {
        const int last = tags[tags.size() - 1];
        if ((last == 9) || (last == 18) || (last == 20)) {
            bool ok = true;
            for (size_t i = 0; (i + 1) < tags.size(); i++) {
                if ((tags[i] != 1) && (tags[i] != 3)) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                return SopStreamType::Ciphertext;
            }
        }
    }
    /* INLINESIGNED: One-Pass Signature packets, one Literal Data packet,
     * followed by the matching Signature packets. */
    {
        size_t ops = 0;
        while ((ops < tags.size()) && (tags[ops] == 4)) {
            ops++;
        }
        if (ops && ((ops + 1) < tags.size()) && (tags[ops] == 11) &&
            ((tags.size() - ops - 1) == ops)) {
            bool ok = true;
            for (size_t i = ops + 1; i < tags.size(); i++) {
                if (tags[i] != 2) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                return SopStreamType::Inlinesigned;
            }
        }
    }
    /* INLINESIGNED: a series of Signature packets followed by a Literal Data
     * packet (a Signature-leading stream with another packet is inline-signed,
     * not a detached SIGNATURES stream). */
    if ((tags.size() >= 2) && (tags[tags.size() - 1] == 11)) {
        bool ok = true;
        for (size_t i = 0; (i + 1) < tags.size(); i++) {
            if (tags[i] != 2) {
                ok = false;
                break;
            }
        }
        if (ok) {
            return SopStreamType::Inlinesigned;
        }
    }
    /* Compressed inline-signed messages are accepted as a single packet;
     * RNP validates the contents after decompression. */
    if ((tags.size() == 1) && (tags[0] == 8)) {
        return SopStreamType::Inlinesigned;
    }
    return SopStreamType::Invalid;
}

static SopStreamType
classify_sop_stream(const std::vector<uint8_t> &blob)
{
    std::vector<int> tags;
    if (!dump_packet_tags(blob, tags)) {
        return SopStreamType::Invalid;
    }
    return classify_packet_tags(tags);
}

static const char *
armor_type_for_stream(SopStreamType type)
{
    switch (type) {
    case SopStreamType::Signatures:
        return "signature";
    case SopStreamType::Certs:
        return "public key";
    case SopStreamType::Keys:
        return "secret key";
    case SopStreamType::Ciphertext:
    case SopStreamType::Inlinesigned:
        return "message";
    default:
        return NULL;
    }
}

static bool
starts_with_armor_header(const std::vector<uint8_t> &blob)
{
    size_t pos = 0;
    while (pos < blob.size() && isspace((unsigned char) blob[pos])) {
        pos++;
    }
    static const char hdr[] = "-----BEGIN PGP ";
    size_t            len = sizeof(hdr) - 1;
    return (blob.size() - pos >= len) && !memcmp(blob.data() + pos, hdr, len);
}

static bool
is_cleartext_signed(const std::vector<uint8_t> &blob)
{
    size_t pos = 0;
    while (pos < blob.size() && isspace((unsigned char) blob[pos])) {
        pos++;
    }
    static const char hdr[] = "-----BEGIN PGP SIGNED MESSAGE-----";
    size_t            len = sizeof(hdr) - 1;
    return (blob.size() - pos >= len) && !memcmp(blob.data() + pos, hdr, len);
}

static int
input_from_bytes(RnpInput &in, const std::vector<uint8_t> &data)
{
    static const uint8_t empty = 0;
    const uint8_t *      ptr = data.empty() ? &empty : data.data();
    return rnp_input_from_memory(&in.in, ptr, data.size(), true) ? SOP_UNSPECIFIED_FAILURE :
                                                                   SOP_OK;
}

static bool
is_valid_utf8(const std::vector<uint8_t> &data)
{
    size_t idx = 0;
    while (idx < data.size()) {
        uint8_t c = data[idx];
        if (c < 0x80) {
            idx++;
            continue;
        }
        size_t   extra = 0;
        uint32_t cp = 0;
        if ((c & 0xE0) == 0xC0) {
            extra = 1;
            cp = c & 0x1F;
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            cp = c & 0x0F;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            cp = c & 0x07;
        } else {
            return false;
        }
        if (idx + extra >= data.size()) {
            return false;
        }
        for (size_t j = 1; j <= extra; j++) {
            uint8_t cc = data[idx + j];
            if ((cc & 0xC0) != 0x80) {
                return false;
            }
            cp = (cp << 6) | (cc & 0x3F);
        }
        if (((extra == 1) && (cp < 0x80)) || ((extra == 2) && (cp < 0x800)) ||
            ((extra == 3) && (cp < 0x10000)) || (cp > 0x10FFFF) ||
            ((cp >= 0xD800) && (cp <= 0xDFFF))) {
            return false;
        }
        idx += extra + 1;
    }
    return true;
}

/* Canonical text for PGP/MIME (RFC 3156): 7-bit clean, CRLF line endings,
 * no trailing whitespace. */
static bool
is_canonical_text(const std::vector<uint8_t> &data)
{
    for (size_t idx = 0; idx < data.size(); idx++) {
        uint8_t c = data[idx];
        if (c >= 0x80) {
            return false;
        }
        if (c == '\r') {
            if ((idx + 1 >= data.size()) || (data[idx + 1] != '\n')) {
                return false;
            }
            if (idx && ((data[idx - 1] == ' ') || (data[idx - 1] == '\t'))) {
                return false;
            }
            idx++;
            continue;
        }
        if (c == '\n') {
            return false;
        }
    }
    if (data.size() &&
        ((data.size() < 2) || (data[data.size() - 2] != '\r') || (data.back() != '\n'))) {
        return false;
    }
    return true;
}

static int
read_indirect_value(const std::string &arg, std::string &value)
{
    std::vector<uint8_t> blob;
    int                  err = read_input(arg, blob);
    if (err != SOP_OK) {
        return err;
    }
    try {
        if (blob.empty()) {
            value.clear();
        } else {
            value.assign((const char *) blob.data(), blob.size());
        }
    } catch (const std::exception &e) {
        warn_msg("failed to buffer value: %s", e.what());
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static bool
trim_trailing_whitespace(std::string &s)
{
    size_t old = s.size();
    while (!s.empty() && isspace((unsigned char) s.back())) {
        s.pop_back();
    }
    return s.size() != old;
}

static int
read_password_option(const std::string &arg, std::vector<std::string> &passwords)
{
    std::vector<uint8_t> blob;
    int                  err = read_input(arg, blob);
    if (err != SOP_OK) {
        return err;
    }
    try {
        if (blob.empty()) {
            passwords.emplace_back();
        } else {
            passwords.emplace_back((const char *) blob.data(), blob.size());
        }
    } catch (const std::exception &e) {
        warn_msg("failed to buffer password: %s", e.what());
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static bool
unlock_key_with_passwords(rnp_key_handle_t key, const std::vector<std::string> &passwords)
{
    if (!key) {
        return false;
    }
    bool locked = false;
    if (rnp_key_is_locked(key, &locked) || !locked) {
        return true;
    }
    for (const auto &pw : passwords) {
        if (!rnp_key_unlock(key, pw.c_str())) {
            return true;
        }
        std::string trimmed = pw;
        trim_trailing_whitespace(trimmed);
        if ((trimmed != pw) && !rnp_key_unlock(key, trimmed.c_str())) {
            return true;
        }
    }
    return false;
}

static bool
unprotect_key_with_passwords(rnp_key_handle_t key, const std::vector<std::string> &passwords)
{
    if (!key) {
        return false;
    }
    if (!rnp_key_unprotect(key, NULL)) {
        return true;
    }
    for (const auto &pw : passwords) {
        if (!rnp_key_unprotect(key, pw.c_str())) {
            return true;
        }
        std::string trimmed = pw;
        trim_trailing_whitespace(trimmed);
        if ((trimmed != pw) && !rnp_key_unprotect(key, trimmed.c_str())) {
            return true;
        }
    }
    return false;
}

static void
unlock_signing_keys(rnp_key_handle_t primary, const std::vector<std::string> &passwords)
{
    if (!primary) {
        return;
    }
    unlock_key_with_passwords(primary, passwords);
    size_t count = 0;
    if (rnp_key_get_subkey_count(primary, &count)) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        RnpKey sub;
        if (!rnp_key_get_subkey_at(primary, i, &sub.key) && sub.key) {
            unlock_key_with_passwords(sub.key, passwords);
        }
    }
}

static int import_keys(rnp_ffi_t                   ffi,
                       const std::vector<uint8_t> &blob,
                       std::vector<std::string> &  primary_fprs);

static int
add_signatures_from_keys(rnp_op_sign_t                   op,
                         rnp_ffi_t                       ffi,
                         const std::vector<std::string> &key_args,
                         const std::vector<std::string> &passwords)
{
    for (const auto &arg : key_args) {
        std::vector<uint8_t> blob;
        int                  err = read_input(arg, blob);
        if (err != SOP_OK) {
            return err;
        }
        if (blob.empty()) {
            warn_msg("invalid KEYS input");
            return SOP_BAD_DATA;
        }
        std::vector<std::string> fprs;
        err = import_keys(ffi, blob, fprs);
        if (err != SOP_OK) {
            return err;
        }
        for (const auto &fpr : fprs) {
            RnpKey primary;
            if (rnp_locate_key(ffi, "fingerprint", fpr.c_str(), &primary.key) ||
                !primary.key) {
                return SOP_UNSPECIFIED_FAILURE;
            }
            bool have_secret = false;
            if (rnp_key_have_secret(primary.key, &have_secret) || !have_secret) {
                warn_msg("no secret key material found in KEYS input");
                return SOP_BAD_DATA;
            }
            unlock_signing_keys(primary.key, passwords);
            rnp_key_handle_t signkey = NULL;
            if (!rnp_key_get_default_key(primary.key, "sign", 0, &signkey) && signkey) {
                bool locked = false;
                if (!rnp_key_is_locked(signkey, &locked) && locked) {
                    rnp_key_handle_destroy(signkey);
                    warn_msg("key %s is password-protected", fpr.c_str());
                    return SOP_KEY_IS_PROTECTED;
                }
                rnp_key_handle_destroy(signkey);
            }
            if (rnp_op_sign_add_signature(op, primary.key, NULL)) {
                warn_msg("key %s cannot be used for signing", fpr.c_str());
                return SOP_KEY_CANNOT_SIGN;
            }
        }
    }
    return SOP_OK;
}

/*
 * Import a certificate input into a throwaway key store to check that it does
 * not carry secret key material (a KEYS object where CERTS are expected,
 * section 7.2 of the draft). Inspecting a fresh key store keeps the result
 * independent of the keys already loaded into the destination store.
 */
static int
check_cert_blob(const std::vector<uint8_t> &blob)
{
    RnpFfi probe;
    if (!probe.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    RnpInput in;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_import_keys(
          probe.get(), in.in, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL)) {
        debug_msg("failed to import OpenPGP certificates");
        return SOP_BAD_DATA;
    }
    size_t secrets = 0;
    if (rnp_get_secret_key_count(probe.get(), &secrets)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (secrets) {
        warn_msg("certificate input contains secret key material");
        return SOP_BAD_DATA;
    }
    return SOP_OK;
}

/*
 * Import OpenPGP material into the FFI key store. Fails with SOP_BAD_DATA
 * if the material cannot be parsed or if it contains secret key material
 * (a KEYS object where CERTS are expected, section 7.2 of the draft).
 */
static int
import_certs(rnp_ffi_t ffi, const std::vector<uint8_t> &blob)
{
    int err = check_cert_blob(blob);
    if (err != SOP_OK) {
        return err;
    }
    RnpInput in;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_import_keys(
          ffi, in.in, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL)) {
        debug_msg("failed to import OpenPGP certificates");
        return SOP_BAD_DATA;
    }
    return SOP_OK;
}

/*
 * Import OpenPGP certificates and return the primary key fingerprints found in
 * the material. Rejects secret key material and inputs without a certificate.
 */
static int
import_certs_fprs(rnp_ffi_t                   ffi,
                  const std::vector<uint8_t> &blob,
                  std::vector<std::string> &  primary_fprs,
                  bool                        include_subkeys)
{
    primary_fprs.clear();
    if (blob.empty()) {
        warn_msg("empty certificate input");
        return SOP_BAD_DATA;
    }
    int err = check_cert_blob(blob);
    if (err != SOP_OK) {
        return err;
    }
    RnpInput in;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    char *results = NULL;
    if (rnp_import_keys(
          ffi, in.in, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, &results)) {
        rnp_buffer_destroy(results);
        warn_msg("failed to import OpenPGP certificates");
        return SOP_BAD_DATA;
    }
    if (!results) {
        return SOP_BAD_DATA;
    }
    err = SOP_OK;
    try {
        auto parsed = nlohmann::json::parse(results);
        if (!parsed.is_object() || !parsed.contains("keys") || !parsed["keys"].is_array()) {
            err = SOP_BAD_DATA;
        } else {
            for (const auto &item : parsed["keys"]) {
                if (!item.is_object() || !item.contains("fingerprint") ||
                    !item["fingerprint"].is_string()) {
                    continue;
                }
                std::string fpr = item["fingerprint"].get<std::string>();
                RnpKey      key;
                if (rnp_locate_key(ffi, "fingerprint", fpr.c_str(), &key.key) || !key.key) {
                    continue;
                }
                bool is_sub = false;
                if (!include_subkeys && !rnp_key_is_sub(key.key, &is_sub) && is_sub) {
                    continue;
                }
                bool known = false;
                for (const auto &existing : primary_fprs) {
                    if (existing == fpr) {
                        known = true;
                        break;
                    }
                }
                if (!known) {
                    primary_fprs.push_back(fpr);
                }
            }
            if (primary_fprs.empty()) {
                warn_msg("no OpenPGP certificates found in input");
                err = SOP_BAD_DATA;
            }
        }
    } catch (const std::exception &e) {
        warn_msg("failed to parse import results: %s", e.what());
        err = SOP_UNSPECIFIED_FAILURE;
    }
    rnp_buffer_destroy(results);
    return err;
}

/* Extract the addr-spec from a conventional OpenPGP User ID ("Name <addr>"). */
static bool
uid_addr_spec(const std::string &uid, std::string &addr)
{
    size_t end = uid.size();
    while (end && isspace((unsigned char) uid[end - 1])) {
        end--;
    }
    if (!end || (uid[end - 1] != '>')) {
        return false;
    }
    size_t lt = uid.rfind('<', end - 1);
    if ((lt == std::string::npos) || (lt + 1 >= end - 1)) {
        return false;
    }
    std::string candidate = uid.substr(lt + 1, end - 1 - (lt + 1));
    size_t      at = candidate.find('@');
    if ((at == std::string::npos) || !at || (at + 1 >= candidate.size()) ||
        (candidate.find('@', at + 1) != std::string::npos)) {
        return false;
    }
    for (unsigned char c : candidate) {
        if (isspace(c) || (c == '<') || (c == '>') || (c < 0x20) || (c == 0x7f)) {
            return false;
        }
    }
    addr = candidate;
    return true;
}

static bool
is_certification_type(const char *type)
{
    return type && (!strcmp(type, "certification (generic)") ||
                    !strcmp(type, "certification (persona)") ||
                    !strcmp(type, "certification (casual)") ||
                    !strcmp(type, "certification (positive)"));
}

static bool
signer_in_authorities(rnp_signature_handle_t          sig,
                      const std::vector<std::string> &authority_fprs)
{
    RnpKey signer;
    if (rnp_signature_get_signer(sig, &signer.key) || !signer.key) {
        return false;
    }
    /* the signer must be valid at the evaluation time: not expired, revoked or, for a
     * subkey, without a valid binding to its primary */
    bool valid = false;
    if (rnp_key_is_valid(signer.key, &valid) || !valid) {
        return false;
    }
    char *fpr = NULL;
    if (rnp_key_get_fprint(signer.key, &fpr) || !fpr) {
        return false;
    }
    bool found = false;
    for (const auto &authority : authority_fprs) {
        if (rnp::str_case_eq(authority, fpr)) {
            found = true;
            break;
        }
    }
    rnp_buffer_destroy(fpr);
    return found;
}

/*
 * Import Transferable Secret Keys (KEYS, section 7.3 of the draft). Returns
 * the list of primary key fingerprints found in the imported material. Every
 * key in the input must be a Transferable Secret Key; mixed public and secret
 * material is rejected with BAD_DATA.
 */
static int
import_keys(rnp_ffi_t                   ffi,
            const std::vector<uint8_t> &blob,
            std::vector<std::string> &  primary_fprs)
{
    RnpInput in;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    char *results = NULL;
    if (rnp_import_keys(
          ffi, in.in, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, &results)) {
        warn_msg("failed to parse OpenPGP key material");
        return SOP_BAD_DATA;
    }
    if (results) {
        bool have_secret = false;
        try {
            auto parsed = nlohmann::json::parse(results);
            if (parsed.is_object() && parsed.contains("keys") && parsed["keys"].is_array()) {
                for (const auto &item : parsed["keys"]) {
                    if (!item.is_object() || !item.contains("fingerprint") ||
                        !item["fingerprint"].is_string()) {
                        continue;
                    }
                    bool has_secret = item.contains("secret") && item["secret"].is_string() &&
                                      (item["secret"].get<std::string>() != "none");
                    std::string fpr = item["fingerprint"].get<std::string>();
                    RnpKey      key;
                    if (rnp_locate_key(ffi, "fingerprint", fpr.c_str(), &key.key)) {
                        continue;
                    }
                    bool is_sub = false;
                    if (!key.key || rnp_key_is_sub(key.key, &is_sub) || is_sub) {
                        /* skip subkeys : their packets are exported together
                         * with the primary key */
                        continue;
                    }
                    if (!has_secret) {
                        warn_msg("KEYS input contains a key without secret key material");
                        rnp_buffer_destroy(results);
                        return SOP_BAD_DATA;
                    }
                    have_secret = true;
                    primary_fprs.push_back(fpr);
                }
            }
        } catch (const std::exception &e) {
            warn_msg("failed to parse import results: %s", e.what());
            rnp_buffer_destroy(results);
            return SOP_UNSPECIFIED_FAILURE;
        }
        rnp_buffer_destroy(results);
        if (!have_secret) {
            /* KEYS input must contain Transferable Secret Keys, see
             * section 7.3 of the draft */
            warn_msg("no secret key material found in KEYS input");
            return SOP_BAD_DATA;
        }
    }
    return SOP_OK;
}

/* ---------- verified signature collection ---------- */

struct Verification {
    uint32_t    create = 0;
    bool        is_text = false;
    std::string key_fpr;
    std::string primary_fpr;
};

/* ---------- draft 13.2 strong-algorithm verification policy ---------- */

/*
 * Prohibit the weak hashes regardless of the historical-time rules of the
 * default profile, matching the policy libsopv installs. Applying the rules
 * to the context makes RNP reject weak signature hashes and weak binding or
 * self signatures while validating the signer's certificate.
 */
static bool
configure_verification_policy(rnp_ffi_t ffi)
{
    static const char *const weak_hashes[] = {"MD5", "SHA1", "RIPEMD160"};
    for (auto hash : weak_hashes) {
        if (rnp_add_security_rule(ffi,
                                  RNP_FEATURE_HASH_ALG,
                                  hash,
                                  RNP_SECURITY_OVERRIDE | RNP_SECURITY_VERIFY_KEY |
                                    RNP_SECURITY_VERIFY_DATA,
                                  0,
                                  RNP_SECURITY_PROHIBITED)) {
            return false;
        }
    }
    return true;
}

static bool
key_algorithm_strong(rnp_key_handle_t key)
{
    if (!key) {
        return false;
    }
    char *alg = NULL;
    if (rnp_key_get_alg(key, &alg) || !alg) {
        rnp_buffer_destroy(alg);
        return false;
    }
    bool bits_checked = rnp::str_case_eq(alg, "RSA") || rnp::str_case_eq(alg, "DSA") ||
                        rnp::str_case_eq(alg, "ELGAMAL");
    rnp_buffer_destroy(alg);
    if (!bits_checked) {
        return true;
    }
    uint32_t bits = 0;
    if (rnp_key_get_bits(key, &bits)) {
        return false;
    }
    return bits == 0 || bits >= 2048;
}

/* A soft revocation only disqualifies signatures made after the revocation;
 * a hard revocation disqualifies all of them. */
static bool
key_revocation_allows(rnp_key_handle_t key, uint32_t create)
{
    bool revoked = false;
    if (rnp_key_is_revoked(key, &revoked) || !revoked) {
        return true;
    }
    bool superseded = false;
    bool retired = false;
    if (rnp_key_is_superseded(key, &superseded) || rnp_key_is_retired(key, &retired)) {
        return false;
    }
    if (!superseded && !retired) {
        return false;
    }
    rnp_signature_handle_t rsig = NULL;
    if (rnp_key_get_revocation_signature(key, &rsig) || !rsig) {
        return false;
    }
    uint32_t rtime = 0;
    bool     ok = !rnp_signature_get_creation(rsig, &rtime);
    rnp_signature_handle_destroy(rsig);
    return ok && (create < rtime);
}

static bool
key_chain_allowed(rnp_ffi_t ffi, rnp_key_handle_t key, uint32_t create)
{
    if (!key_revocation_allows(key, create) || !key_algorithm_strong(key)) {
        return false;
    }
    bool is_sub = false;
    if (rnp_key_is_sub(key, &is_sub) || !is_sub) {
        return true;
    }
    char *pfpr = NULL;
    if (rnp_key_get_primary_fprint(key, &pfpr) || !pfpr) {
        rnp_buffer_destroy(pfpr);
        return false;
    }
    RnpKey primary;
    bool   located = !rnp_locate_key(ffi, "fingerprint", pfpr, &primary.key) && primary.key;
    rnp_buffer_destroy(pfpr);
    if (!located) {
        return false;
    }
    return key_revocation_allows(primary.key, create) && key_algorithm_strong(primary.key);
}

/*
 * Walk the signatures of a finished verification operation, keeping the
 * ones which satisfy the requirements of section 13.2 of the draft:
 * valid, made by a known signing-capable key with strong algorithms,
 * of type 0x00 or 0x01, and created within the requested time window.
 */
static void
collect_verifications(rnp_op_verify_t            op,
                      rnp_ffi_t                  ffi,
                      uint64_t                   not_before,
                      bool                       has_not_before,
                      uint64_t                   not_after,
                      bool                       has_not_after,
                      std::vector<Verification> &out)
{
    size_t count = 0;
    if (rnp_op_verify_get_signature_count(op, &count)) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        rnp_op_verify_signature_t sig = NULL;
        if (rnp_op_verify_get_signature_at(op, i, &sig)) {
            continue;
        }
        if (rnp_op_verify_signature_get_status(sig) != RNP_SUCCESS) {
            continue;
        }
        uint32_t create = 0, expires = 0;
        rnp_op_verify_signature_get_times(sig, &create, &expires);
        if (has_not_before && (create < not_before)) {
            debug_msg("signature created before the requested time window");
            continue;
        }
        if (has_not_after && (create > not_after)) {
            debug_msg("signature created after the requested time window");
            continue;
        }
        /* only binary (0x00) and canonical text (0x01) data signatures */
        RnpSigHandle handle;
        if (rnp_op_verify_signature_get_handle(sig, &handle.sig)) {
            continue;
        }
        char *type = NULL;
        if (rnp_signature_get_type(handle.sig, &type)) {
            continue;
        }
        bool is_text = false;
        if (strcmp(type, "binary") == 0) {
            is_text = false;
        } else if (strcmp(type, "text") == 0) {
            is_text = true;
        } else {
            debug_msg("ignoring signature of type '%s'", type);
            rnp_buffer_destroy(type);
            continue;
        }
        rnp_buffer_destroy(type);
        char *halg = NULL;
        if (rnp_signature_get_hash_alg(handle.sig, &halg) || !halg) {
            rnp_buffer_destroy(halg);
            continue;
        }
        bool weak_hash = rnp::str_case_eq(halg, "MD5") || rnp::str_case_eq(halg, "SHA1") ||
                         rnp::str_case_eq(halg, "RIPEMD160");
        rnp_buffer_destroy(halg);
        if (weak_hash) {
            debug_msg("ignoring signature made with a weak hash algorithm");
            continue;
        }
        RnpKey key;
        if (rnp_op_verify_signature_get_key(sig, &key.key)) {
            continue;
        }
        if (!key.key || !key_chain_allowed(ffi, key.key, create)) {
            debug_msg("ignoring signature made by a weak or revoked key");
            continue;
        }
        char *fpr = NULL;
        if (rnp_key_get_fprint(key.key, &fpr) || !fpr) {
            rnp_buffer_destroy(fpr);
            continue;
        }
        std::string key_fpr(fpr);
        rnp_buffer_destroy(fpr);
        bool        is_sub = false;
        std::string primary_fpr = key_fpr;
        if (!rnp_key_is_sub(key.key, &is_sub) && is_sub) {
            char *pfpr = NULL;
            if (!rnp_key_get_primary_fprint(key.key, &pfpr) && pfpr) {
                primary_fpr = pfpr;
                rnp_buffer_destroy(pfpr);
            }
        }
        Verification ver;
        ver.create = create;
        ver.is_text = is_text;
        ver.key_fpr = key_fpr;
        ver.primary_fpr = primary_fpr;
        out.push_back(ver);
    }
}

/*
 * Report which of the CERTS arguments could have issued the signature,
 * as required by section 7.10.1 of the draft ("signers" member).
 * cert_ffis holds one key store per CERTS argument, parallel to cert_names.
 */
static std::string
verification_line(const Verification &                  ver,
                  const std::vector<std::string> &      cert_names,
                  std::vector<std::unique_ptr<RnpFfi>> &cert_ffis)
{
    std::string line = format_iso8601(ver.create);
    line += " " + ver.key_fpr;
    line += " " + ver.primary_fpr;
    line += ver.is_text ? " mode:text " : " mode:binary ";
    line += "{\"signers\": [";
    bool first = true;
    for (size_t i = 0; i < cert_names.size(); i++) {
        bool could_sign = false;
        if (cert_ffis[i] && cert_ffis[i]->ok()) {
            RnpKey key;
            if (!rnp_locate_key(
                  cert_ffis[i]->get(), "fingerprint", ver.primary_fpr.c_str(), &key.key) &&
                key.key) {
                could_sign = true;
            }
            if (!could_sign) {
                RnpKey ckey;
                if (!rnp_locate_key(
                      cert_ffis[i]->get(), "fingerprint", ver.key_fpr.c_str(), &ckey.key) &&
                    ckey.key) {
                    could_sign = true;
                }
            }
        }
        if (could_sign) {
            if (!first) {
                line += ", ";
            }
            line += json_escape(cert_names[i]);
            first = false;
        }
    }
    line += "]}";
    return line;
}

/* ---------- option parsing ---------- */

/*
 * Check an output target early, before producing anything: only @FD: is a
 * valid designator for outputs and a file may not be overwritten.
 */
static int
check_output_target(const std::string &arg)
{
    if (!arg.empty() && (arg[0] == '@')) {
        if (arg.compare(0, 4, "@FD:") == 0) {
            char *end = NULL;
            errno = 0;
            long fd = strtol(arg.c_str() + 4, &end, 10);
            if ((end == arg.c_str() + 4) || *end || (fd < 0) || (fd > INT32_MAX) ||
                (errno == ERANGE)) {
                return SOP_UNSUPPORTED_SPECIAL_PREFIX;
            }
            return SOP_OK;
        }
        return SOP_UNSUPPORTED_SPECIAL_PREFIX;
    }
    if (file_exists(arg)) {
        warn_msg("output file '%s' already exists", arg.c_str());
        return SOP_OUTPUT_EXISTS;
    }
    return SOP_OK;
}

/* ---------- operation receipt helpers ---------- */

/*
 * Write the canonical JSON operation receipt to path and, when key arguments
 * are supplied, a detached binary signature over the exact JSON bytes to
 * path + ".sig". Returns one of sop_err.
 */
static int
write_receipt(rnp_ffi_t                       ffi,
              const std::string &             path,
              const std::string &             receipt,
              const std::vector<std::string> &key_args,
              const std::vector<std::string> &key_passwords)
{
    if (receipt.empty()) {
        warn_msg("failed to obtain operation receipt");
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (path.empty() || (path[0] == '@')) {
        warn_msg("invalid --receipt target '%s'", path.c_str());
        return SOP_UNSUPPORTED_OPTION;
    }
    int err = check_output_target(path);
    if (err != SOP_OK) {
        return err;
    }
    std::vector<uint8_t> sigdata;
    if (!key_args.empty()) {
        err = check_output_target(path + ".sig");
        if (err != SOP_OK) {
            return err;
        }
        RnpInput             receipt_in;
        RnpOutput            rout;
        static const uint8_t empty = 0;
        const uint8_t *data = receipt.empty() ? &empty : (const uint8_t *) receipt.data();
        if (rnp_input_from_memory(&receipt_in.in, data, receipt.size(), true) ||
            rnp_output_to_memory(&rout.out, 0)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        rnp_op_sign_t op = NULL;
        if (rnp_op_sign_detached_create(&op, ffi, receipt_in.in, rout.out) ||
            rnp_op_sign_set_hash(op, "SHA256")) {
            warn_msg("failed to initialize receipt signing");
            rnp_op_sign_destroy(op);
            return SOP_UNSPECIFIED_FAILURE;
        }
        err = add_signatures_from_keys(op, ffi, key_args, key_passwords);
        if (err != SOP_OK) {
            rnp_op_sign_destroy(op);
            return err;
        }
        if (rnp_op_sign_execute(op)) {
            warn_msg("failed to sign the operation receipt");
            rnp_op_sign_destroy(op);
            return SOP_UNSPECIFIED_FAILURE;
        }
        rnp_op_sign_destroy(op);
        if (!output_get_bytes(rout.out, sigdata)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
    }
    if (!key_args.empty()) {
        std::string sigstr((const char *) sigdata.data(), sigdata.size());
        err = write_output(path + ".sig", sigstr);
        if (err != SOP_OK) {
            return err;
        }
    }
    return write_output(path, receipt);
}

static int
get_sign_receipt(rnp_op_sign_t op, std::string &receipt)
{
    char *       rcpt = NULL;
    rnp_result_t ret = rnp_op_sign_get_receipt(op, &rcpt);
    if (!ret && rcpt) {
        receipt = rcpt;
    }
    rnp_buffer_destroy(rcpt);
    return ret ? SOP_UNSPECIFIED_FAILURE : SOP_OK;
}

static int
get_encrypt_receipt(rnp_op_encrypt_t op, std::string &receipt)
{
    char *       rcpt = NULL;
    rnp_result_t ret = rnp_op_encrypt_get_receipt(op, &rcpt);
    if (!ret && rcpt) {
        receipt = rcpt;
    }
    rnp_buffer_destroy(rcpt);
    return ret ? SOP_UNSPECIFIED_FAILURE : SOP_OK;
}

static int
get_verify_receipt(rnp_op_verify_t op, std::string &receipt)
{
    char *       rcpt = NULL;
    rnp_result_t ret = rnp_op_verify_get_receipt(op, &rcpt);
    if (!ret && rcpt) {
        receipt = rcpt;
    }
    rnp_buffer_destroy(rcpt);
    return ret ? SOP_UNSPECIFIED_FAILURE : SOP_OK;
}

/* ---------- encryption and decryption helpers ---------- */

/* OpenPGP symmetric algorithm identifiers (RFC 9580, section 9.3) are
 * resolved from the algorithm registry. */
static const rnp::registry::AlgInfo *
symm_alg_by_id(unsigned id)
{
    const rnp::registry::AlgInfo *info =
      rnp::registry::find_by_id(rnp::registry::AlgType::SymmetricCipher, id);
    return (info && (rnp::registry::primary_id(*info) == id)) ? info : NULL;
}

static const rnp::registry::AlgInfo *
symm_alg_by_name(const std::string &name)
{
    return rnp::registry::find_by_name(rnp::registry::AlgType::SymmetricCipher, name.c_str());
}

static int
hex_digit_value(char c)
{
    if ((c >= '0') && (c <= '9')) {
        return c - '0';
    }
    if ((c >= 'a') && (c <= 'f')) {
        return c - 'a' + 10;
    }
    if ((c >= 'A') && (c <= 'F')) {
        return c - 'A' + 10;
    }
    return -1;
}

/* Parse an ALGONUM:HEXKEY SESSIONKEY (draft-dkg-openpgp-stateless-cli, 7.7). */
static int
parse_session_key(const std::string &text, std::string &cipher, std::vector<uint8_t> &key)
{
    size_t end = text.size();
    while (end && isspace((unsigned char) text[end - 1])) {
        end--;
    }
    std::string value = text.substr(0, end);
    size_t      colon = value.find(':');
    if ((colon == std::string::npos) || !colon) {
        return SOP_BAD_DATA;
    }
    unsigned id = 0;
    for (size_t i = 0; i < colon; i++) {
        if (!isdigit((unsigned char) value[i])) {
            return SOP_BAD_DATA;
        }
        id = id * 10 + (unsigned) (value[i] - '0');
        if (id > 255) {
            return SOP_BAD_DATA;
        }
    }
    const rnp::registry::AlgInfo *alg = symm_alg_by_id(id);
    if (!alg) {
        return SOP_BAD_DATA;
    }
    std::string hex = value.substr(colon + 1);
    if (hex.empty() || (hex.size() % 2) || ((hex.size() / 2) != alg->params.key_size)) {
        return SOP_BAD_DATA;
    }
    key.clear();
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_digit_value(hex[i]);
        int lo = hex_digit_value(hex[i + 1]);
        if ((hi < 0) || (lo < 0)) {
            return SOP_BAD_DATA;
        }
        key.push_back((uint8_t)((hi << 4) | lo));
    }
    cipher = alg->name;
    return SOP_OK;
}

static int
format_session_key(const std::string &cipher,
                   const uint8_t *    key,
                   size_t             key_len,
                   std::string &      out)
{
    const rnp::registry::AlgInfo *alg = symm_alg_by_name(cipher);
    if (!alg || (alg->params.key_size != key_len) || (!key && key_len)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    char idbuf[16];
    snprintf(idbuf, sizeof(idbuf), "%u:", alg->codes[0].code);
    out = idbuf;
    static const char hexdigits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < key_len; i++) {
        out.push_back(hexdigits[key[i] >> 4]);
        out.push_back(hexdigits[key[i] & 0x0F]);
    }
    out.push_back('\n');
    return SOP_OK;
}

/* Read and validate an indirect PASSWORD for sop encrypt (section 11.8.1). */
static int
read_encrypt_password_option(const std::string &arg, std::string &password)
{
    std::vector<uint8_t> blob;
    int                  err = read_input(arg, blob);
    if (err != SOP_OK) {
        return err;
    }
    if (!is_valid_utf8(blob)) {
        warn_msg("password is not valid UTF-8");
        return SOP_PASSWORD_NOT_HUMAN_READABLE;
    }
    std::string pw;
    if (!blob.empty()) {
        pw.assign((const char *) blob.data(), blob.size());
    }
    trim_trailing_whitespace(pw);
    if (pw.empty() || (pw.find('\0') != std::string::npos)) {
        warn_msg("password is not human-readable");
        return SOP_PASSWORD_NOT_HUMAN_READABLE;
    }
    password = pw;
    return SOP_OK;
}

/* Password candidates for SKESK decryption; each supplied password is tried as-is
 * and then with trailing whitespace removed (section 11.8.2). */
struct SeskPasswordProvider {
    std::vector<std::string> candidates;
    size_t                   index;
    explicit SeskPasswordProvider(const std::vector<std::string> &passwords) : index(0)
    {
        for (const auto &pw : passwords) {
            candidates.push_back(pw);
            std::string trimmed = pw;
            if (trim_trailing_whitespace(trimmed) && (trimmed != pw)) {
                candidates.push_back(trimmed);
            }
        }
    }
    bool
    has_remaining() const
    {
        return index < candidates.size();
    }
};

static bool
sop_password_cb(rnp_ffi_t        ffi,
                void *           app_ctx,
                rnp_key_handle_t key,
                const char *     pgp_context,
                char             buf[],
                size_t           buf_len)
{
    (void) ffi;
    (void) key;
    if (!app_ctx || !pgp_context || !buf || !buf_len ||
        strcmp(pgp_context, "decrypt (symmetric)") != 0) {
        return false;
    }
    auto *provider = static_cast<SeskPasswordProvider *>(app_ctx);
    while (provider->has_remaining()) {
        const std::string &pw = provider->candidates[provider->index++];
        if (pw.size() < buf_len) {
            memcpy(buf, pw.data(), pw.size());
            buf[pw.size()] = '\0';
            return true;
        }
    }
    return false;
}

static const uint32_t KEY_FLAGS_ENCRYPT = 0x0CU;
static const uint32_t KEY_FLAGS_COMMS = 0x04U;
static const uint32_t KEY_FLAGS_STORAGE = 0x08U;

static void
unlock_decryption_key_component(rnp_key_handle_t                key,
                                const std::vector<std::string> &passwords,
                                std::vector<std::string> &      locked_keyids)
{
    if (!key) {
        return;
    }
    bool have_secret = false;
    if (rnp_key_have_secret(key, &have_secret) || !have_secret) {
        return;
    }
    unlock_key_with_passwords(key, passwords);
    bool locked = false;
    if (!rnp_key_is_locked(key, &locked) && locked) {
        uint32_t flags = 0;
        if (!rnp_key_get_key_flags(key, &flags) && (flags & KEY_FLAGS_ENCRYPT)) {
            char *keyid = NULL;
            if (!rnp_key_get_keyid(key, &keyid) && keyid) {
                locked_keyids.emplace_back(keyid);
                rnp_buffer_destroy(keyid);
            } else {
                if (keyid) {
                    rnp_buffer_destroy(keyid);
                }
                locked_keyids.emplace_back();
            }
        }
    }
}

static void
unlock_decryption_keys(rnp_key_handle_t                primary,
                       const std::vector<std::string> &passwords,
                       std::vector<std::string> &      locked_keyids)
{
    if (!primary) {
        return;
    }
    unlock_decryption_key_component(primary, passwords, locked_keyids);
    size_t count = 0;
    if (rnp_key_get_subkey_count(primary, &count)) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        RnpKey sub;
        if (!rnp_key_get_subkey_at(primary, i, &sub.key) && sub.key) {
            unlock_decryption_key_component(sub.key, passwords, locked_keyids);
        }
    }
}

/* Check whether key matches the requested --for mode, is valid, and whether its
 * algorithm is supported by the crypto backend. */
static bool
key_encryption_capable(rnp_key_handle_t key, uint32_t want, bool &alg_supported)
{
    alg_supported = false;
    if (!key) {
        return false;
    }
    uint32_t flags = 0;
    if (rnp_key_get_key_flags(key, &flags) || !(flags & want)) {
        return false;
    }
    bool valid = false;
    if (rnp_key_is_valid(key, &valid) || !valid) {
        return false;
    }
    char *alg = NULL;
    if (rnp_key_get_alg(key, &alg) || !alg) {
        if (alg) {
            rnp_buffer_destroy(alg);
        }
        return false;
    }
    bool supported = false;
    if (rnp_supports_feature(RNP_FEATURE_PK_ALG, alg, &supported)) {
        supported = false;
    }
    rnp_buffer_destroy(alg);
    alg_supported = supported;
    return true;
}

/* Check whether the active security profile permits public-key encryption
 * with this key's algorithm. */
static bool
encryption_key_allowed(rnp_ffi_t ffi, rnp_key_handle_t key)
{
    char *alg = NULL;
    if (!key || rnp_key_get_alg(key, &alg) || !alg) {
        if (alg) {
            rnp_buffer_destroy(alg);
        }
        return false;
    }
    uint32_t     flags = RNP_SECURITY_ENCRYPT;
    uint32_t     level = RNP_SECURITY_DEFAULT;
    rnp_result_t ret = rnp_get_security_rule(
      ffi, RNP_FEATURE_PK_ALG, alg, (uint64_t) time(NULL), &flags, NULL, &level);
    rnp_buffer_destroy(alg);
    return !ret && (level >= RNP_SECURITY_DEFAULT);
}

/* Result of probing a certificate or secret key for an encryption-capable
 * component key, without modifying the encryption operation. */
struct RecipientKeyChoice {
    bool   usable = false;
    bool   on_primary = false;
    size_t subkey_index = 0;
    bool   encryption_capable = false;
    bool   alg_unsupported = false;
    bool   alg_disallowed = false;
    int    failure_code = SOP_CERT_CANNOT_ENCRYPT;
};

static RecipientKeyChoice
probe_recipient_key(rnp_ffi_t ffi, rnp_key_handle_t primary, const std::string &for_mode)
{
    RecipientKeyChoice choice;
    uint32_t           want = KEY_FLAGS_ENCRYPT;
    if (for_mode == "communications") {
        want = KEY_FLAGS_COMMS;
    } else if (for_mode == "storage") {
        want = KEY_FLAGS_STORAGE;
    }

    bool supported = false;
    if (key_encryption_capable(primary, want, supported)) {
        choice.encryption_capable = true;
        if (!supported) {
            choice.alg_unsupported = true;
        } else if (!encryption_key_allowed(ffi, primary)) {
            choice.alg_disallowed = true;
        } else {
            choice.usable = true;
            choice.on_primary = true;
            return choice;
        }
    }

    size_t   count = 0;
    bool     have_best = false;
    size_t   best_idx = 0;
    uint32_t best_creation = 0;
    if (!rnp_key_get_subkey_count(primary, &count)) {
        for (size_t i = 0; i < count; i++) {
            RnpKey sub;
            if (rnp_key_get_subkey_at(primary, i, &sub.key) || !sub.key) {
                continue;
            }
            bool sub_supported = false;
            if (!key_encryption_capable(sub.key, want, sub_supported)) {
                continue;
            }
            choice.encryption_capable = true;
            if (!sub_supported) {
                choice.alg_unsupported = true;
                continue;
            }
            if (!encryption_key_allowed(ffi, sub.key)) {
                choice.alg_disallowed = true;
                continue;
            }
            uint32_t creation = 0;
            if (rnp_key_get_creation(sub.key, &creation)) {
                creation = 0;
            }
            if (!have_best || (creation > best_creation)) {
                best_idx = i;
                best_creation = creation;
                have_best = true;
            }
        }
    }
    if (have_best) {
        choice.usable = true;
        choice.on_primary = false;
        choice.subkey_index = best_idx;
        return choice;
    }
    if (choice.alg_disallowed) {
        choice.failure_code = SOP_CERT_CANNOT_ENCRYPT;
    } else if (choice.alg_unsupported) {
        choice.failure_code = SOP_UNSUPPORTED_ASYMMETRIC_ALGO;
    } else {
        choice.failure_code = SOP_CERT_CANNOT_ENCRYPT;
    }
    return choice;
}

static void
warn_recipient_failure(const RecipientKeyChoice &choice,
                       const std::string &       cert_fpr,
                       const std::string &       for_mode)
{
    if (choice.failure_code == SOP_UNSPECIFIED_FAILURE) {
        warn_msg("failed to add recipient certificate %s", cert_fpr.c_str());
        return;
    }
    if (choice.alg_disallowed) {
        warn_msg("certificate %s requires an encryption algorithm disabled by the active "
                 "profile",
                 cert_fpr.c_str());
    } else if (choice.alg_unsupported) {
        warn_msg("certificate %s requires an unsupported encryption algorithm",
                 cert_fpr.c_str());
    } else {
        warn_msg("certificate %s is not encryption-capable for --for=%s",
                 cert_fpr.c_str(),
                 for_mode.c_str());
    }
}

/* Add the component key selected by a probe to the encryption operation. On
 * failure the choice is updated so that the caller can classify the skipped
 * certificate. */
static int
add_recipient_choice(rnp_op_encrypt_t op, rnp_key_handle_t primary, RecipientKeyChoice &choice)
{
    RnpKey           sub;
    rnp_key_handle_t target = primary;
    if (!choice.on_primary) {
        if (rnp_key_get_subkey_at(primary, choice.subkey_index, &sub.key) || !sub.key) {
            choice.usable = false;
            choice.failure_code = SOP_UNSPECIFIED_FAILURE;
            return SOP_UNSPECIFIED_FAILURE;
        }
        target = sub.key;
    }
    rnp_result_t ret = rnp_op_encrypt_add_recipient(op, target);
    if (!ret) {
        return SOP_OK;
    }
    choice.usable = false;
    if (ret == RNP_ERROR_DEPRECATED_ALGORITHM) {
        choice.alg_disallowed = true;
        choice.failure_code = SOP_CERT_CANNOT_ENCRYPT;
    } else if (ret == RNP_ERROR_NO_SUITABLE_KEY) {
        choice.failure_code = SOP_CERT_CANNOT_ENCRYPT;
    } else {
        choice.failure_code = SOP_UNSPECIFIED_FAILURE;
    }
    return choice.failure_code;
}

static void
unlock_recipient_key(rnp_key_handle_t primary, const std::vector<std::string> &passwords)
{
    unlock_key_with_passwords(primary, passwords);
    size_t count = 0;
    if (rnp_key_get_subkey_count(primary, &count)) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        RnpKey sub;
        if (!rnp_key_get_subkey_at(primary, i, &sub.key) && sub.key) {
            unlock_key_with_passwords(sub.key, passwords);
        }
    }
}

static bool
key_alg_is_psk(rnp_key_handle_t key)
{
    char *alg = NULL;
    if (!key || rnp_key_get_alg(key, &alg) || !alg) {
        if (alg) {
            rnp_buffer_destroy(alg);
        }
        return false;
    }
    bool psk = rnp::str_case_eq(alg, RNP_ALGNAME_PERSISTENT_SYMMETRIC);
    rnp_buffer_destroy(alg);
    return psk;
}

/* Encrypt to a secret key selected from a --with-key KEYS object. A Persistent
 * Symmetric Key, when present, is preferred and must be unlockable. */
static int
add_recipient_from_keys(rnp_op_encrypt_t                op,
                        rnp_ffi_t                       ffi,
                        const std::string &             key_arg,
                        const std::string &             for_mode,
                        const std::vector<std::string> &passwords)
{
    std::vector<uint8_t> blob;
    int                  err = read_input(key_arg, blob);
    if (err != SOP_OK) {
        return err;
    }
    if (blob.empty()) {
        warn_msg("invalid KEYS input");
        return SOP_BAD_DATA;
    }
    std::vector<std::string> fprs;
    err = import_keys(ffi, blob, fprs);
    if (err != SOP_OK) {
        return err;
    }
    if (fprs.empty()) {
        warn_msg("no secret key material found in KEYS input");
        return SOP_BAD_DATA;
    }

    struct SecretKeyEntry {
        std::string fpr;
        RnpKey      key;
        bool        secret = false;
        bool        psk = false;
    };
    std::vector<std::unique_ptr<SecretKeyEntry>> keys;
    bool                                         have_psk = false;
    for (const auto &fpr : fprs) {
        std::unique_ptr<SecretKeyEntry> entry(new SecretKeyEntry());
        entry->fpr = fpr;
        if (rnp_locate_key(ffi, "fingerprint", fpr.c_str(), &entry->key.key) ||
            !entry->key.key) {
            continue;
        }
        if (rnp_key_have_secret(entry->key.key, &entry->secret) || !entry->secret) {
            continue;
        }
        entry->psk = key_alg_is_psk(entry->key.key);
        have_psk = have_psk || entry->psk;
        keys.push_back(std::move(entry));
    }
    if (keys.empty()) {
        warn_msg("no secret key material found in KEYS input");
        return SOP_BAD_DATA;
    }

    size_t added = 0;
    if (have_psk) {
        for (auto &entry : keys) {
            if (!entry->psk) {
                continue;
            }
            unlock_key_with_passwords(entry->key.key, passwords);
            bool locked = false;
            if (rnp_key_is_locked(entry->key.key, &locked)) {
                return SOP_UNSPECIFIED_FAILURE;
            }
            if (locked) {
                warn_msg("key %s is password-protected", entry->fpr.c_str());
                return SOP_KEY_IS_PROTECTED;
            }
            if (rnp_op_encrypt_add_recipient(op, entry->key.key)) {
                warn_msg("key %s cannot be used for encryption", entry->fpr.c_str());
                continue;
            }
            added++;
        }
        if (!added) {
            return SOP_BAD_DATA;
        }
        return SOP_OK;
    }

    for (auto &entry : keys) {
        RecipientKeyChoice choice = probe_recipient_key(ffi, entry->key.key, for_mode);
        if (!choice.usable) {
            continue;
        }
        unlock_recipient_key(entry->key.key, passwords);
        RnpKey           sub;
        rnp_key_handle_t selected = entry->key.key;
        if (!choice.on_primary) {
            if (rnp_key_get_subkey_at(entry->key.key, choice.subkey_index, &sub.key) ||
                !sub.key) {
                continue;
            }
            selected = sub.key;
        }
        bool locked = false;
        if (rnp_key_is_locked(selected, &locked)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        if (locked) {
            warn_msg("key %s is password-protected", entry->fpr.c_str());
            return SOP_KEY_IS_PROTECTED;
        }
        if (add_recipient_choice(op, entry->key.key, choice) == SOP_OK) {
            added++;
            break;
        }
    }
    if (!added) {
        warn_msg("no usable encryption key found in KEYS input");
        return SOP_BAD_DATA;
    }
    return SOP_OK;
}

struct CertEntry {
    std::string        fpr;
    RnpKey             primary;
    RecipientKeyChoice choice;
};

static size_t
cert_index_for_fpr(const std::vector<std::unique_ptr<CertEntry>> &certs,
                   const std::string &                            fpr)
{
    for (size_t i = 0; i < certs.size(); i++) {
        if (rnp::str_case_eq(certs[i]->fpr, fpr)) {
            return i;
        }
    }
    return certs.size();
}

/* Order the certificates of an Identity Equivalence Set by decreasing
 * preference, following section 6 of draft-ietf-openpgp-replacementkey: the
 * replacement certificate first, then the deprecated certificates in the
 * order listed by its backward Replacement Key subpacket. */
static std::vector<size_t>
group_preference_order(const std::vector<size_t> &                    group,
                       const std::vector<std::unique_ptr<CertEntry>> &certs)
{
    const size_t n = group.size();
    auto         group_pos = [&](size_t cert_idx) -> size_t {
        for (size_t i = 0; i < n; i++) {
            if (group[i] == cert_idx) {
                return i;
            }
        }
        return n;
    };
    std::vector<std::vector<size_t>> less_preferred(n);
    auto                             add_edge = [&](size_t preferred, size_t less) {
        if ((preferred == less) || (preferred >= n) || (less >= n)) {
            return;
        }
        for (size_t existing : less_preferred[preferred]) {
            if (existing == less) {
                return;
            }
        }
        less_preferred[preferred].push_back(less);
    };
    /* Backward references carry the deprecated-key order, so collect them
     * first; forward references add the same preference relation from the
     * deprecated side. */
    for (int pass = 0; pass < 2; pass++) {
        for (size_t gi = 0; gi < n; gi++) {
            rnp_key_handle_t primary = certs[group[gi]]->primary.key;
            bool             backward = false;
            size_t           count = 0;
            if (rnp_key_get_replacement_key_count(primary, &backward, &count) || !count ||
                (backward != (pass == 0))) {
                continue;
            }
            for (size_t ri = 0; ri < count; ri++) {
                char *target = NULL;
                if (rnp_key_get_replacement_key_at(primary, ri, &target) || !target) {
                    if (target) {
                        rnp_buffer_destroy(target);
                    }
                    continue;
                }
                size_t target_pos = group_pos(cert_index_for_fpr(certs, target));
                rnp_buffer_destroy(target);
                if (target_pos >= n) {
                    continue;
                }
                if (backward) {
                    /* this key replaces the listed deprecated keys, in order */
                    add_edge(gi, target_pos);
                } else {
                    /* this key is deprecated in favour of its listed replacement */
                    add_edge(target_pos, gi);
                }
            }
        }
    }
    std::vector<size_t> indegree(n, 0);
    for (size_t i = 0; i < n; i++) {
        for (size_t j : less_preferred[i]) {
            indegree[j]++;
        }
    }
    std::vector<bool>   used(n, false);
    std::vector<size_t> order;
    order.reserve(n);
    auto visit = [&](size_t start) {
        std::vector<size_t> stack;
        stack.push_back(start);
        while (!stack.empty()) {
            size_t cur = stack.back();
            stack.pop_back();
            if (used[cur]) {
                continue;
            }
            used[cur] = true;
            order.push_back(group[cur]);
            const auto &next = less_preferred[cur];
            for (size_t i = next.size(); i > 0; i--) {
                if (!used[next[i - 1]]) {
                    stack.push_back(next[i - 1]);
                }
            }
        }
    };
    for (size_t i = 0; i < n; i++) {
        if (!indegree[i] && !used[i]) {
            visit(i);
        }
    }
    for (size_t i = 0; i < n; i++) {
        if (!used[i]) {
            visit(i);
        }
    }
    return order;
}

static int
add_encrypt_signatures_from_keys(rnp_op_encrypt_t                op,
                                 rnp_ffi_t                       ffi,
                                 const std::vector<std::string> &key_args,
                                 const std::vector<std::string> &passwords)
{
    for (const auto &arg : key_args) {
        std::vector<uint8_t> blob;
        int                  err = read_input(arg, blob);
        if (err != SOP_OK) {
            return err;
        }
        if (blob.empty()) {
            warn_msg("invalid KEYS input");
            return SOP_BAD_DATA;
        }
        std::vector<std::string> fprs;
        err = import_keys(ffi, blob, fprs);
        if (err != SOP_OK) {
            return err;
        }
        for (const auto &fpr : fprs) {
            RnpKey primary;
            if (rnp_locate_key(ffi, "fingerprint", fpr.c_str(), &primary.key) ||
                !primary.key) {
                return SOP_UNSPECIFIED_FAILURE;
            }
            bool have_secret = false;
            if (rnp_key_have_secret(primary.key, &have_secret) || !have_secret) {
                warn_msg("no secret key material found in KEYS input");
                return SOP_BAD_DATA;
            }
            unlock_signing_keys(primary.key, passwords);
            rnp_key_handle_t signkey = NULL;
            if (!rnp_key_get_default_key(primary.key, "sign", 0, &signkey) && signkey) {
                bool locked = false;
                if (!rnp_key_is_locked(signkey, &locked) && locked) {
                    rnp_key_handle_destroy(signkey);
                    warn_msg("key %s is password-protected", fpr.c_str());
                    return SOP_KEY_IS_PROTECTED;
                }
                rnp_key_handle_destroy(signkey);
            }
            if (rnp_op_encrypt_add_signature(op, primary.key, NULL)) {
                warn_msg("key %s cannot be used for signing", fpr.c_str());
                return SOP_KEY_CANNOT_SIGN;
            }
        }
    }
    return SOP_OK;
}

/* ---------- update-key helpers ---------- */

static const uint64_t KEY_RENEWAL_WINDOW = 365ULL * 86400;
static const uint64_t KEY_RENEWAL_PERIOD = 2ULL * 365 * 86400;

static bool
signature_hash_is_weak(rnp_signature_handle_t sig)
{
    if (!sig) {
        return false;
    }
    char *alg = NULL;
    if (rnp_signature_get_hash_alg(sig, &alg) || !alg) {
        if (alg) {
            rnp_buffer_destroy(alg);
        }
        return false;
    }
    bool weak = rnp::str_case_eq(alg, "MD5") || rnp::str_case_eq(alg, "SHA1") ||
                rnp::str_case_eq(alg, "RIPEMD160");
    rnp_buffer_destroy(alg);
    return weak;
}

/*
 * Whether a self-signature advertises capabilities that update-key must
 * remove (draft section 5.2.5): weak or deprecated algorithm preferences,
 * unknown or deprecated Features bits, and unknown/deprecated AEAD choices.
 * The predicate matches the library's update path (key_capability_policy.hpp).
 */
static bool
signature_capabilities_need_cleanup(rnp_signature_handle_t sig)
{
    size_t count = 0;
    if (!sig || rnp_signature_subpacket_count(sig, &count)) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        rnp_sig_subpacket_t subpkt = NULL;
        if (rnp_signature_subpacket_at(sig, i, &subpkt) || !subpkt) {
            continue;
        }
        uint8_t type = 0;
        bool    hashed = false;
        bool    critical = false;
        if (rnp_signature_subpacket_info(subpkt, &type, &hashed, &critical)) {
            rnp_signature_subpacket_destroy(subpkt);
            continue;
        }
        (void) hashed;
        (void) critical;
        uint8_t *data = NULL;
        size_t   len = 0;
        bool     has_data = !rnp_signature_subpacket_data(subpkt, &data, &len);
        bool     bad = false;
        switch (type) {
        case 30: { /* Features */
            const uint8_t features = (has_data && len) ? data[0] : 0;
            const uint8_t mask = rnp::key_capability::supported_features_mask();
            bad = (features & static_cast<uint8_t>(~mask)) != 0;
            break;
        }
        case 11: /* Preferred symmetric algorithms */
        case 21: /* Preferred hash algorithms */
        case 22: /* Preferred compression algorithms */
        case 34: /* Preferred AEAD algorithms (legacy) */
            if (has_data) {
                for (size_t j = 0; j < len; j++) {
                    bool ok = false;
                    if (type == 11) {
                        ok = rnp::key_capability::algorithm_supported(
                          rnp::registry::AlgType::SymmetricCipher, data[j]);
                    } else if (type == 21) {
                        ok = rnp::key_capability::algorithm_supported(
                          rnp::registry::AlgType::Hash, data[j]);
                    } else if (type == 22) {
                        ok = rnp::key_capability::compression_algorithm_supported(data[j]);
                    } else {
                        ok = rnp::key_capability::aead_algorithm_supported(data[j]);
                    }
                    if (!ok) {
                        bad = true;
                        break;
                    }
                }
            }
            break;
        case 39: /* Preferred AEAD Ciphersuites (RFC 9580) */
#if defined(ENABLE_CRYPTO_REFRESH)
            if (has_data) {
                if (len % 2) {
                    bad = true;
                } else {
                    for (size_t j = 0; j + 1 < len; j += 2) {
                        if (!rnp::key_capability::algorithm_supported(
                              rnp::registry::AlgType::SymmetricCipher, data[j]) ||
                            !rnp::key_capability::aead_algorithm_supported(data[j + 1])) {
                            bad = true;
                            break;
                        }
                    }
                }
            }
#endif
            break;
        default:
            break;
        }
        if (data) {
            rnp_buffer_destroy(data);
        }
        rnp_signature_subpacket_destroy(subpkt);
        if (bad) {
            return true;
        }
    }
    return false;
}

/* Evaluate pred() on the most recent self-signature of the requested type. */
template <typename Pred>
static bool
key_latest_selfsig_matches(rnp_key_handle_t   key,
                           bool               subkey,
                           const std::string &primary_fpr,
                           Pred               pred)
{
    size_t count = 0;
    if (rnp_key_get_signature_count(key, &count)) {
        return false;
    }
    uint32_t latest = 0;
    bool     latest_match = false;
    for (size_t i = 0; i < count; i++) {
        RnpSigHandle sig;
        if (rnp_key_get_signature_at(key, i, &sig.sig) || !sig.sig) {
            continue;
        }
        char *type = NULL;
        if (rnp_signature_get_type(sig.sig, &type) || !type) {
            continue;
        }
        bool wanted =
          subkey ? (strcmp(type, "subkey binding") == 0) : (strcmp(type, "direct") == 0);
        rnp_buffer_destroy(type);
        if (!wanted) {
            continue;
        }
        RnpKey signer;
        if (rnp_signature_get_signer(sig.sig, &signer.key) || !signer.key) {
            continue;
        }
        char *fpr = NULL;
        if (rnp_key_get_fprint(signer.key, &fpr) || !fpr) {
            rnp_buffer_destroy(fpr);
            continue;
        }
        bool is_self = rnp::str_case_eq(fpr, primary_fpr.c_str());
        rnp_buffer_destroy(fpr);
        if (!is_self) {
            continue;
        }
        uint32_t creation = 0;
        if (rnp_signature_get_creation(sig.sig, &creation)) {
            continue;
        }
        if (creation >= latest) {
            latest = creation;
            latest_match = pred(sig.sig);
        }
    }
    return latest_match;
}

static bool
key_sigs_have_weak_hash(rnp_key_handle_t key, bool subkey, const std::string &primary_fpr)
{
    return key_latest_selfsig_matches(key, subkey, primary_fpr, signature_hash_is_weak);
}

static bool
key_sigs_need_capability_cleanup(rnp_key_handle_t   key,
                                 bool               subkey,
                                 const std::string &primary_fpr)
{
    return key_latest_selfsig_matches(
      key, subkey, primary_fpr, signature_capabilities_need_cleanup);
}

/* Evaluate pred() on the most recent self-certification of each User ID. */
template <typename Pred>
static bool
uid_selfsigs_match(rnp_key_handle_t primary, const std::string &primary_fpr, Pred pred)
{
    size_t count = 0;
    if (rnp_key_get_uid_count(primary, &count)) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        rnp_uid_handle_t uid = NULL;
        if (rnp_key_get_uid_handle_at(primary, i, &uid) || !uid) {
            continue;
        }
        size_t   sigcount = 0;
        uint32_t latest = 0;
        bool     latest_match = false;
        if (!rnp_uid_get_signature_count(uid, &sigcount)) {
            for (size_t j = 0; j < sigcount; j++) {
                RnpSigHandle sig;
                if (rnp_uid_get_signature_at(uid, j, &sig.sig) || !sig.sig) {
                    continue;
                }
                char *type = NULL;
                if (rnp_signature_get_type(sig.sig, &type) || !type) {
                    continue;
                }
                bool is_cert = is_certification_type(type);
                rnp_buffer_destroy(type);
                if (!is_cert) {
                    continue;
                }
                RnpKey signer;
                if (rnp_signature_get_signer(sig.sig, &signer.key) || !signer.key) {
                    continue;
                }
                char *fpr = NULL;
                if (rnp_key_get_fprint(signer.key, &fpr) || !fpr) {
                    if (fpr) {
                        rnp_buffer_destroy(fpr);
                    }
                    continue;
                }
                bool is_self = rnp::str_case_eq(fpr, primary_fpr.c_str());
                rnp_buffer_destroy(fpr);
                if (!is_self) {
                    continue;
                }
                uint32_t creation = 0;
                if (rnp_signature_get_creation(sig.sig, &creation)) {
                    continue;
                }
                if (creation >= latest) {
                    latest = creation;
                    latest_match = pred(sig.sig);
                }
            }
        }
        rnp_uid_handle_destroy(uid);
        if (latest_match) {
            return true;
        }
    }
    return false;
}

static bool
uid_selfsigs_have_weak_hash(rnp_key_handle_t primary, const std::string &primary_fpr)
{
    return uid_selfsigs_match(primary, primary_fpr, signature_hash_is_weak);
}

static bool
uid_selfsigs_need_capability_cleanup(rnp_key_handle_t primary, const std::string &primary_fpr)
{
    return uid_selfsigs_match(primary, primary_fpr, signature_capabilities_need_cleanup);
}

static bool
key_expiration_needs_renewal(rnp_key_handle_t key, uint32_t &new_expiry)
{
    uint32_t exp = 0, creation = 0;
    if (!key || rnp_key_get_expiration(key, &exp) || rnp_key_get_creation(key, &creation)) {
        return false;
    }
    if (!exp) {
        return false;
    }
    uint64_t now = (uint64_t) time(NULL);
    uint64_t abs = (uint64_t) creation + exp;
    if (abs >= now + KEY_RENEWAL_WINDOW) {
        return false;
    }
    uint64_t target = now + KEY_RENEWAL_PERIOD;
    uint64_t val = (target > creation) ? (target - creation) : KEY_RENEWAL_PERIOD;
    if (val > UINT32_MAX) {
        val = UINT32_MAX;
    }
    new_expiry = (uint32_t) val;
    return true;
}

static uint32_t
key_current_expiration(rnp_key_handle_t key)
{
    uint32_t exp = 0;
    if (rnp_key_get_expiration(key, &exp)) {
        return 0;
    }
    return exp;
}

static int
check_update_primary(rnp_key_handle_t primary)
{
    bool revoked = false;
    if (!rnp_key_is_revoked(primary, &revoked) && revoked) {
        bool compromised = false, superseded = false, retired = false;
        rnp_key_is_compromised(primary, &compromised);
        rnp_key_is_superseded(primary, &superseded);
        rnp_key_is_retired(primary, &retired);
        if (compromised || (!superseded && !retired)) {
            warn_msg("primary key is revoked");
            return SOP_PRIMARY_KEY_BAD;
        }
    }
    char *alg = NULL;
    if (rnp_key_get_alg(primary, &alg) || !alg) {
        if (alg) {
            rnp_buffer_destroy(alg);
        }
        return SOP_PRIMARY_KEY_BAD;
    }
    uint32_t bits = 0;
    if (!rnp_key_get_bits(primary, &bits) && bits &&
        (rnp::str_case_eq(alg, "RSA") || rnp::str_case_eq(alg, "DSA") ||
         rnp::str_case_eq(alg, "ELGAMAL")) &&
        (bits < 2048)) {
        warn_msg("primary key algorithm is too weak");
        rnp_buffer_destroy(alg);
        return SOP_PRIMARY_KEY_BAD;
    }
    bool supported = false;
    if (rnp_supports_feature(RNP_FEATURE_PK_ALG, alg, &supported) || !supported) {
        warn_msg("primary key algorithm '%s' is not supported", alg);
        rnp_buffer_destroy(alg);
        return SOP_PRIMARY_KEY_BAD;
    }
    rnp_buffer_destroy(alg);
    return SOP_OK;
}

static bool
key_valid_for_encryption(rnp_key_handle_t key)
{
    bool     valid = false;
    uint32_t flags = 0;
    if (rnp_key_is_valid(key, &valid) || !valid) {
        return false;
    }
    return !rnp_key_get_key_flags(key, &flags) && (flags & KEY_FLAGS_ENCRYPT);
}

static bool
certificate_has_encryption_usage(rnp_key_handle_t key)
{
    if (key_valid_for_encryption(key)) {
        return true;
    }
    size_t count = 0;
    if (rnp_key_get_subkey_count(key, &count)) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        RnpKey sub;
        if (rnp_key_get_subkey_at(key, i, &sub.key) || !sub.key) {
            continue;
        }
        if (key_valid_for_encryption(sub.key)) {
            return true;
        }
    }
    return false;
}

/* ---------- shared option parsing ---------- */

static int
handle_sop_option(cli::SopOptions &opts, uint64_t subcommand, const cli::ParsedOption &parsed)
{
    /*
     * Map each shared rnpsop option identifier onto SopOptions.  The
     * subcommand mask and range checks run in the shared parser before this
     * handler, so cases only translate parsed values and report SOP error
     * codes.  Timestamp options use the shared SOP date parser, and state that
     * spans commands is stored on the caller-owned SopOptions structure.
     */
    const cli::OptionSpec &spec = *parsed.spec;
    switch (spec.id) {
    case cli::SOP_OPT_EXTENDED:
        opts.extended = true;
        return SOP_OK;
    case cli::SOP_OPT_BACKEND:
        opts.backend = true;
        return SOP_OK;
    case cli::SOP_OPT_SOP_SPEC:
        opts.sop_spec = true;
        return SOP_OK;
    case cli::SOP_OPT_SOPV:
        opts.sopv = true;
        return SOP_OK;
    case cli::SOP_OPT_DEBUG:
        opts.debug = true;
        g_debug = true;
        return SOP_OK;
    case cli::SOP_OPT_NOT_BEFORE: {
        bool is_none = false;
        if (!parse_sop_date(parsed.value, is_none, opts.not_before)) {
            warn_msg("invalid --not-before value '%s'", parsed.value.c_str());
            return SOP_BAD_DATA;
        }
        opts.given_not_before = true;
        opts.has_not_before = !is_none;
        return SOP_OK;
    }
    case cli::SOP_OPT_NOT_AFTER: {
        bool is_none = false;
        if (!parse_sop_date(parsed.value, is_none, opts.not_after)) {
            warn_msg("invalid --not-after value '%s'", parsed.value.c_str());
            return SOP_BAD_DATA;
        }
        opts.given_not_after = true;
        opts.has_not_after = !is_none;
        return SOP_OK;
    }
    case cli::SOP_OPT_VERIFICATIONS_OUT:
        opts.verifications_out = parsed.value;
        opts.has_verifications_out = true;
        return SOP_OK;
    case cli::SOP_OPT_VERIFY_OUT:
        warn_msg("--verify-out is deprecated, use --verifications-out");
        opts.verifications_out = parsed.value;
        opts.has_verifications_out = true;
        return SOP_OK;
    case cli::SOP_OPT_VERIFY_WITH:
        opts.verify_args.push_back(parsed.value);
        return SOP_OK;
    case cli::SOP_OPT_VERIFY_NOT_BEFORE: {
        bool is_none = false;
        if (!parse_sop_date(parsed.value, is_none, opts.verify_not_before)) {
            warn_msg("invalid --verify-not-before value '%s'", parsed.value.c_str());
            return SOP_BAD_DATA;
        }
        opts.given_verify_not_before = true;
        opts.has_verify_not_before = !is_none;
        return SOP_OK;
    }
    case cli::SOP_OPT_VERIFY_NOT_AFTER: {
        bool is_none = false;
        if (!parse_sop_date(parsed.value, is_none, opts.verify_not_after)) {
            warn_msg("invalid --verify-not-after value '%s'", parsed.value.c_str());
            return SOP_BAD_DATA;
        }
        opts.given_verify_not_after = true;
        opts.has_verify_not_after = !is_none;
        return SOP_OK;
    }
    case cli::SOP_OPT_ADDR_SPEC_ONLY:
        opts.addr_spec_only = true;
        return SOP_OK;
    case cli::SOP_OPT_AUTHENTICATED_OUTPUT:
        opts.authenticated_output = true;
        return SOP_OK;
    case cli::SOP_OPT_RESOURCE_LIMIT: {
        ensure_resource_profile();
        size_t eq = parsed.value.find('=');
        if (eq == std::string::npos) {
            warn_msg("invalid --resource-limit value '%s' (expected NAME=VALUE)",
                     parsed.value.c_str());
            return SOP_BAD_DATA;
        }
        uint64_t    value = 0;
        std::string name = parsed.value.substr(0, eq);
        if (!parse_resource_u64(parsed.value.substr(eq + 1), value) ||
            !set_resource_limit(name, value)) {
            warn_msg("invalid --resource-limit value '%s'", parsed.value.c_str());
            return SOP_BAD_DATA;
        }
        return SOP_OK;
    }
    case cli::SOP_OPT_VALIDATE_AT:
        if (!parse_sop_date(parsed.value, opts.validate_at_none, opts.validate_at)) {
            warn_msg("invalid --validate-at value '%s'", parsed.value.c_str());
            return SOP_BAD_DATA;
        }
        opts.has_validate_at = true;
        return SOP_OK;
    case cli::SOP_OPT_NO_ARMOR:
        opts.armor = false;
        return SOP_OK;
    case cli::SOP_OPT_SIGNATURES_OUT:
        opts.signatures_out = parsed.value;
        opts.has_signatures_out = true;
        return SOP_OK;
    case cli::SOP_OPT_MICALG_OUT:
        opts.micalg_out = parsed.value;
        opts.has_micalg_out = true;
        return SOP_OK;
    case cli::SOP_OPT_WITH_KEY_PASSWORD:
        if (subcommand == cli::SOP_CMD_GENERATE_KEY) {
            std::vector<uint8_t> blob;
            int                  err = read_input(parsed.value, blob);
            if (err != SOP_OK) {
                return err;
            }
            if (!is_valid_utf8(blob)) {
                warn_msg("password is not valid UTF-8");
                return SOP_PASSWORD_NOT_HUMAN_READABLE;
            }
            while (!blob.empty() && ((blob.back() == ' ') || (blob.back() == '\t') ||
                                     (blob.back() == '\r') || (blob.back() == '\n'))) {
                blob.pop_back();
            }
            try {
                opts.generated_password.assign((const char *) blob.data(), blob.size());
            } catch (const std::exception &e) {
                warn_msg("failed to buffer password: %s", e.what());
                return SOP_UNSPECIFIED_FAILURE;
            }
            opts.has_password = true;
            return SOP_OK;
        }
        if (subcommand == cli::SOP_CMD_ENCRYPT) {
            std::string pw;
            int         err = read_encrypt_password_option(parsed.value, pw);
            if (err != SOP_OK) {
                return err;
            }
            opts.key_passwords.push_back(pw);
            return SOP_OK;
        }
        return read_password_option(parsed.value, opts.key_passwords);
    case cli::SOP_OPT_AS:
        opts.as = parsed.value;
        return SOP_OK;
    case cli::SOP_OPT_WITH_PASSWORD:
        if (subcommand == cli::SOP_CMD_ENCRYPT) {
            std::string pw;
            int         err = read_encrypt_password_option(parsed.value, pw);
            if (err != SOP_OK) {
                return err;
            }
            opts.skesk_passwords.push_back(pw);
            opts.has_password = true;
            return SOP_OK;
        }
        return read_password_option(parsed.value, opts.skesk_passwords);
    case cli::SOP_OPT_WITH_KEY:
        opts.with_key_args.push_back(parsed.value);
        return SOP_OK;
    case cli::SOP_OPT_SIGN_WITH:
        opts.sign_args.push_back(parsed.value);
        return SOP_OK;
    case cli::SOP_OPT_CONFIRM_KEY_PASSWORD:
        return read_password_option(parsed.value, opts.confirm_key_passwords);
    case cli::SOP_OPT_PROFILE:
        opts.profile = parsed.value;
        opts.has_profile = true;
        return SOP_OK;
    case cli::SOP_OPT_SESSION_KEY_OUT:
        opts.session_key_out = parsed.value;
        opts.has_session_key_out = true;
        return SOP_OK;
    case cli::SOP_OPT_WITH_SESSION_KEY:
        opts.session_key_args.push_back(parsed.value);
        return SOP_OK;
    case cli::SOP_OPT_FOR:
        opts.for_mode = parsed.value;
        opts.has_for = true;
        return SOP_OK;
    case cli::SOP_OPT_SIGNING_ONLY:
        opts.signing_only = true;
        return SOP_OK;
    case cli::SOP_OPT_USERID:
        opts.userids.push_back(parsed.value);
        return SOP_OK;
    case cli::SOP_OPT_NO_REQUIRE_SELF_SIG:
        opts.no_require_self_sig = true;
        return SOP_OK;
    case cli::SOP_OPT_NEW_KEY_PASSWORD: {
        int err = read_indirect_value(parsed.value, opts.new_password);
        if (err != SOP_OK) {
            return err;
        }
        opts.has_new_password = true;
        return SOP_OK;
    }
    case cli::SOP_OPT_OLD_KEY_PASSWORD:
        return read_password_option(parsed.value, opts.old_passwords);
    case cli::SOP_OPT_REVOKE_DEPRECATED_KEYS:
        opts.revoke_deprecated_keys = true;
        return SOP_OK;
    case cli::SOP_OPT_NO_ADDED_CAPABILITIES:
        opts.no_added_capabilities = true;
        return SOP_OK;
    case cli::SOP_OPT_MERGE_CERTS:
        opts.merge_certs.push_back(parsed.value);
        return SOP_OK;
    case cli::SOP_OPT_RECEIPT:
        opts.receipt = parsed.value;
        opts.has_receipt = true;
        return SOP_OK;
    case cli::SOP_OPT_RECEIPT_KEY:
        opts.receipt_key_args.push_back(parsed.value);
        return SOP_OK;
    default:
        warn_msg("unsupported option '--%s'", spec.long_name.c_str());
        return SOP_UNSUPPORTED_OPTION;
    }
}

static int
parse_sop_command(const char *              subcommand,
                  uint64_t                  subcommand_bit,
                  int                       argc,
                  char **                   argv,
                  cli::SopOptions &         opts,
                  std::vector<std::string> &positionals,
                  bool                      allow_dashdash = true)
{
    (void) subcommand;
    cli::ParseOptions parse_opts;
    parse_opts.first_index = 2;
    parse_opts.allow_dashdash = allow_dashdash;
    parse_opts.allow_short_options = false;
    parse_opts.allow_abbreviations = false;
    parse_opts.subcommands = subcommand_bit;

    cli::ParseResult result = cli::parse_args(
      cli::App::Rnpsop, argc, argv, parse_opts, [&](const cli::ParsedOption &parsed) {
          return handle_sop_option(opts, subcommand_bit, parsed);
      });
    if (!result.ok()) {
        int code = cli::map_parse_error(cli::App::Rnpsop, result);
        if (result.error != cli::ParseErrorKind::HandlerError) {
            warn_msg("%s", result.message.c_str());
        }
        return code;
    }
    positionals = std::move(result.positionals);
    return SOP_OK;
}

/* ---------- subcommands ---------- */

static int
cmd_version(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err =
      parse_sop_command("version", cli::SOP_CMD_VERSION, argc, argv, opts, positionals, false);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    if (!positionals.empty()) {
        warn_msg("unsupported option '%s'", positionals[0].c_str());
        return SOP_UNSUPPORTED_OPTION;
    }
    bool extended = opts.extended;
    bool backend = opts.backend;
    bool sopspec = opts.sop_spec;
    bool sopv = opts.sopv;
    int  flags = (int) extended + (int) backend + (int) sopspec + (int) sopv;
    if (flags > 1) {
        warn_msg("--extended, --backend, --sop-spec and --sopv are mutually exclusive");
        return SOP_INCOMPATIBLE_OPTIONS;
    }
    if (sopv) {
        printf("%s\n", SOPV_VERSION);
    } else if (sopspec) {
        printf("%s\n", SOP_SPEC);
    } else if (backend) {
        printf("%s %s\n", rnp_backend_string(), rnp_backend_version());
    } else if (extended) {
        printf("RNP %s\n", rnp_version_string());
        printf("librnp %s\n", rnp_version_string_full());
        printf("Backend: %s\n", rnp_backend_string());
        printf("Backend version: %s\n", rnp_backend_version());
        uint64_t commit = rnp_version_commit_timestamp();
        if (commit) {
            printf("librnp commit timestamp: %llu\n", (unsigned long long) commit);
        }
        printf("sopv interface version: %s\n", SOPV_VERSION);
        printf("Targets: %s\n", SOP_SPEC);
    } else {
        printf("RNP %s\n", rnp_version_string());
    }
    return SOP_OK;
}

static bool
is_known_subcommand(const std::string &sub)
{
    return cli::find_sop_command(sub) != nullptr;
}

static bool
profile_alg_supported(const char *alg)
{
    if (!alg) {
        return true;
    }
    bool supported = false;
    return !rnp_supports_feature(RNP_FEATURE_PK_ALG, alg, &supported) && supported;
}

static bool
generate_profile_supported(const rnp::BuiltinProfileSpec *profile)
{
    if (!profile || !profile->generate_primary) {
        return false;
    }
#if !defined(RNPSOP_HAVE_CRYPTO_REFRESH)
    if (profile->generate_v6 || profile->generate_pref_aead || profile->generate_seipdv2) {
        return false;
    }
#endif
    return profile_alg_supported(profile->generate_primary) &&
           profile_alg_supported(profile->generate_subkey) &&
           profile_alg_supported(profile->generate_extra_subkey);
}

static bool
parse_generate_profile(const std::string &name, const rnp::BuiltinProfileSpec *&profile)
{
    const rnp::BuiltinProfileSpec *found =
      rnp::find_builtin_profile_for(name.c_str(), rnp::ProfileUsageGenerateKey);
    if (!found || !found->generate_primary || !generate_profile_supported(found)) {
        return false;
    }
    profile = found;
    return true;
}

static void
print_profile_line(const rnp::BuiltinProfileSpec &profile,
                   const char *                   summary,
                   bool                           include_generate_aliases)
{
    if (!summary) {
        return;
    }
    std::string aliases;
    size_t      alias_count = 0;
    auto        add_alias = [&](const char *alias) {
        if (!alias) {
            return;
        }
        if (!aliases.empty()) {
            aliases += ", ";
        }
        aliases += alias;
        alias_count++;
    };
    if (include_generate_aliases) {
        for (const char *const *alias = profile.generate_aliases; *alias; alias++) {
            add_alias(*alias);
        }
    }
    for (const char *const *alias = profile.aliases; *alias; alias++) {
        add_alias(*alias);
    }
    std::string line = std::string(profile.name) + ": " + summary;
    if (alias_count) {
        line += (alias_count == 1) ? " (alias: " : " (aliases: ";
        line += aliases;
        line += ")";
    }
    printf("%s\n", line.c_str());
}

static int
apply_profile_rules(rnp_ffi_t ffi, const rnp::BuiltinProfileSpec &profile)
{
    if (profile.id == rnp::BuiltinProfile::Default) {
        return SOP_OK;
    }
    /* Apply the selected profile's chain from base to leaf. The default
     * profile is already compiled into the fresh FFI context, so skip it to
     * avoid adding duplicate rules. */
    const rnp::BuiltinProfileSpec *chain[8];
    size_t                         chain_len = 0;
    const rnp::BuiltinProfileSpec *current = &profile;
    while (current && (current->id != rnp::BuiltinProfile::None) &&
           (current->id != rnp::BuiltinProfile::Default) && (chain_len < 8)) {
        chain[chain_len++] = current;
        current = rnp::builtin_profile_by_id(current->base);
    }
    size_t                         count = 0;
    const rnp::BuiltinProfileRule *rules = rnp::builtin_profile_rules(&count);
    for (size_t level = chain_len; level > 0; level--) {
        const rnp::BuiltinProfileSpec &spec = *chain[level - 1];
        for (size_t i = 0; i < count; i++) {
            const rnp::BuiltinProfileRule &rule = rules[i];
            if ((rule.profile != spec.id) || !rnp::builtin_profile_rule_enabled(rule)) {
                continue;
            }
            const char *type = NULL;
            switch (rule.feature) {
            case rnp::FeatureType::Hash:
                type = RNP_FEATURE_HASH_ALG;
                break;
            case rnp::FeatureType::Cipher:
                type = RNP_FEATURE_SYMM_ALG;
                break;
            case rnp::FeatureType::PublicKey:
                type = RNP_FEATURE_PK_ALG;
                break;
            case rnp::FeatureType::S2k:
            case rnp::FeatureType::Integrity:
            case rnp::FeatureType::Aead:
            case rnp::FeatureType::Any:
                break;
            }
            if (!type) {
                continue;
            }
            uint32_t flags = 0;
            if (rule.override) {
                flags |= RNP_SECURITY_OVERRIDE;
            }
            switch (rule.action) {
            case rnp::SecurityAction::VerifyKey:
                flags |= RNP_SECURITY_VERIFY_KEY;
                break;
            case rnp::SecurityAction::VerifyData:
                flags |= RNP_SECURITY_VERIFY_DATA;
                break;
            case rnp::SecurityAction::SignKey:
                flags |= RNP_SECURITY_SIGN_KEY;
                break;
            case rnp::SecurityAction::SignData:
                flags |= RNP_SECURITY_SIGN_DATA;
                break;
            case rnp::SecurityAction::Encrypt:
                flags |= RNP_SECURITY_ENCRYPT;
                break;
            case rnp::SecurityAction::Decrypt:
                flags |= RNP_SECURITY_DECRYPT;
                break;
            case rnp::SecurityAction::GenerateKey:
                flags |= RNP_SECURITY_GENERATE_KEY;
                break;
            case rnp::SecurityAction::Any:
                break;
            }
            uint32_t level = RNP_SECURITY_DEFAULT;
            switch (rule.level) {
            case rnp::SecurityLevel::Disabled:
                level = RNP_SECURITY_PROHIBITED;
                break;
            case rnp::SecurityLevel::Insecure:
                level = RNP_SECURITY_INSECURE;
                break;
            case rnp::SecurityLevel::Default:
                level = RNP_SECURITY_DEFAULT;
                break;
            }
            if (rnp_add_security_rule(ffi, type, rule.algorithm, flags, rule.from, level)) {
                return SOP_UNSPECIFIED_FAILURE;
            }
        }
    }
    return SOP_OK;
}

static int
cmd_list_profiles(int argc, char **argv)
{
    /* --debug is a universal option and may appear anywhere in the invocation */
    std::vector<std::string> positionals;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--debug") == 0) {
            g_debug = true;
            continue;
        }
        positionals.emplace_back(argv[i]);
    }
    if (positionals.empty()) {
        warn_msg("list-profiles requires a subcommand argument");
        return SOP_MISSING_ARG;
    }
    if (positionals.size() > 1) {
        warn_msg("unsupported option '%s'", positionals[1].c_str());
        return SOP_UNSUPPORTED_OPTION;
    }
    const std::string &sub = positionals[0];
    if (!is_known_subcommand(sub)) {
        warn_msg("unsupported subcommand '%s'", sub.c_str());
        return SOP_UNSUPPORTED_SUBCOMMAND;
    }
    size_t                         count = 0;
    const rnp::BuiltinProfileSpec *profiles = rnp::builtin_profiles(&count);
    if (sub == "generate-key") {
        for (size_t i = 0; i < count; i++) {
            if ((profiles[i].usage & rnp::ProfileUsageGenerateKey) &&
                profiles[i].generate_primary && generate_profile_supported(&profiles[i])) {
                print_profile_line(profiles[i], profiles[i].generate_summary, true);
            }
        }
        return SOP_OK;
    }
    if (sub == "encrypt") {
        for (size_t i = 0; i < count; i++) {
            if ((profiles[i].usage & rnp::ProfileUsageEncrypt) &&
                profiles[i].encrypt_summary) {
                print_profile_line(profiles[i], profiles[i].encrypt_summary, false);
            }
        }
        return SOP_OK;
    }
    if (sub == "update-key") {
        for (size_t i = 0; i < count; i++) {
            if ((profiles[i].usage & rnp::ProfileUsageUpdateKey) &&
                profiles[i].update_summary) {
                print_profile_line(profiles[i], profiles[i].update_summary, false);
            }
        }
        return SOP_OK;
    }
    /* the other rnpsop subcommands do not accept a --profile option */
    warn_msg("subcommand '%s' does not accept a --profile option", sub.c_str());
    return SOP_UNSUPPORTED_PROFILE;
}

static int
setup_cert_ffi(const std::vector<std::string> &      cert_args,
               RnpFfi &                              ffi,
               std::vector<std::vector<uint8_t>> &   blobs,
               std::vector<std::unique_ptr<RnpFfi>> &cert_ffis)
{
    blobs.resize(cert_args.size());
    if (!configure_verification_policy(ffi.get())) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    for (size_t i = 0; i < cert_args.size(); i++) {
        int err = read_input(cert_args[i], blobs[i]);
        if (err != SOP_OK) {
            return err;
        }
        err = import_certs(ffi.get(), blobs[i]);
        if (err != SOP_OK) {
            return err;
        }
        /* key store per CERTS argument, used for the "signers" output */
        cert_ffis[i] = std::unique_ptr<RnpFfi>(new RnpFfi());
        if (!cert_ffis[i]->ok()) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        if (!configure_verification_policy(cert_ffis[i]->get())) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        err = import_certs(cert_ffis[i]->get(), blobs[i]);
        if (err != SOP_OK) {
            return err;
        }
        ensure_resource_profile();
        if (g_resource_profile.max_keys) {
            size_t keycount = 0;
            if (rnp_get_public_key_count(cert_ffis[i]->get(), &keycount)) {
                return SOP_UNSPECIFIED_FAILURE;
            }
            if (keycount > g_resource_profile.max_keys) {
                warn_msg("certificate contains %zu keys, exceeding the resource limit of %llu",
                         keycount,
                         (unsigned long long) g_resource_profile.max_keys);
                return SOP_RESOURCE_LIMIT_EXCEEDED;
            }
        }
    }
    return SOP_OK;
}

static void
emit_verifications(const std::vector<Verification> &     verifications,
                   const std::vector<std::string> &      cert_names,
                   std::vector<std::unique_ptr<RnpFfi>> &cert_ffis)
{
    for (const auto &ver : verifications) {
        std::string line = verification_line(ver, cert_names, cert_ffis);
        line += "\n";
        fwrite(line.data(), 1, line.size(), stdout);
    }
    fflush(stdout);
}

static void
report_no_signature()
{
    warn_msg("No valid signatures found");
}

static int
cmd_armor(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err =
      parse_sop_command("armor", cli::SOP_CMD_ARMOR, argc, argv, opts, positionals, false);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    if (!positionals.empty()) {
        if (!positionals[0].empty() && positionals[0][0] == '-') {
            warn_msg("unsupported option '%s'", positionals[0].c_str());
        } else {
            warn_msg("unexpected argument '%s'", positionals[0].c_str());
        }
        return SOP_UNSUPPORTED_OPTION;
    }
    std::vector<uint8_t> blob;
    int                  err = read_stdin(blob);
    if (err != SOP_OK) {
        return err;
    }
    if (starts_with_armor_header(blob)) {
        if (is_cleartext_signed(blob)) {
            return write_stdout(blob);
        }
        /* Already armored input is left unchanged, after validating it. */
        RnpInput  in;
        RnpOutput out;
        if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true) ||
            rnp_output_to_memory(&out.out, 0)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        if (rnp_dearmor(in.in, out.out)) {
            warn_msg("invalid ASCII armor");
            return SOP_BAD_DATA;
        }
        std::vector<uint8_t> bin;
        if (!output_get_bytes(out.out, bin)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        if (classify_sop_stream(bin) == SopStreamType::Invalid) {
            warn_msg("invalid OpenPGP data");
            return SOP_BAD_DATA;
        }
        return write_stdout(blob);
    }
    SopStreamType stream_type = classify_sop_stream(blob);
    const char *  armor_type = armor_type_for_stream(stream_type);
    if (!armor_type) {
        warn_msg("invalid OpenPGP data");
        return SOP_BAD_DATA;
    }
    RnpInput  in;
    RnpOutput out;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true) ||
        rnp_output_to_memory(&out.out, 0)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_enarmor(in.in, out.out, armor_type)) {
        warn_msg("failed to ASCII-armor the input");
        return SOP_BAD_DATA;
    }
    std::vector<uint8_t> armored;
    if (!output_get_bytes(out.out, armored)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return write_stdout(armored);
}

static int
cmd_dearmor(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err =
      parse_sop_command("dearmor", cli::SOP_CMD_DEARMOR, argc, argv, opts, positionals, false);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    if (!positionals.empty()) {
        if (!positionals[0].empty() && positionals[0][0] == '-') {
            warn_msg("unsupported option '%s'", positionals[0].c_str());
        } else {
            warn_msg("unexpected argument '%s'", positionals[0].c_str());
        }
        return SOP_UNSUPPORTED_OPTION;
    }
    std::vector<uint8_t> blob;
    int                  err = read_stdin(blob);
    if (err != SOP_OK) {
        return err;
    }
    if (!starts_with_armor_header(blob) || is_cleartext_signed(blob)) {
        if (classify_sop_stream(blob) == SopStreamType::Invalid) {
            warn_msg("invalid OpenPGP data");
            return SOP_BAD_DATA;
        }
        return write_stdout(blob);
    }
    RnpInput  in;
    RnpOutput out;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true) ||
        rnp_output_to_memory(&out.out, 0)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_dearmor(in.in, out.out)) {
        warn_msg("invalid ASCII armor");
        return SOP_BAD_DATA;
    }
    std::vector<uint8_t> bin;
    if (!output_get_bytes(out.out, bin)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (classify_sop_stream(bin) == SopStreamType::Invalid) {
        warn_msg("invalid OpenPGP data");
        return SOP_BAD_DATA;
    }
    return write_stdout(bin);
}

static int
cmd_inline_detach(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err = parse_sop_command(
      "inline-detach", cli::SOP_CMD_INLINE_DETACH, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    if (!positionals.empty()) {
        warn_msg("unexpected argument '%s'", positionals[0].c_str());
        return SOP_UNSUPPORTED_OPTION;
    }
    bool &       armor = opts.armor;
    bool &       has_sigout = opts.has_signatures_out;
    std::string &sigout = opts.signatures_out;
    if (!has_sigout) {
        warn_msg("inline-detach requires --signatures-out");
        return SOP_MISSING_ARG;
    }
    int err = check_output_target(sigout);
    if (err != SOP_OK) {
        return err;
    }
    std::vector<uint8_t> blob;
    err = read_stdin(blob);
    if (err != SOP_OK) {
        return err;
    }
    if (blob.empty()) {
        warn_msg("input is not an inline-signed message");
        return SOP_BAD_DATA;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    RnpInput  in;
    RnpOutput out;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true) ||
        rnp_output_to_memory(&out.out, 0)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    rnp_op_verify_t op = NULL;
    if (rnp_op_verify_create(&op, ffi.get(), in.in, out.out)) {
        warn_msg("input is not an inline-signed message");
        return SOP_BAD_DATA;
    }
    if (apply_resource_profile(op)) {
        rnp_op_verify_destroy(op);
        return SOP_UNSPECIFIED_FAILURE;
    }
    int ret = rnp_op_verify_execute(op);
    if (ret == RNP_ERROR_RESOURCE_LIMIT) {
        rnp_op_verify_destroy(op);
        warn_msg("verification resource limit exceeded");
        return SOP_RESOURCE_LIMIT_EXCEEDED;
    }
    size_t sigcount = 0;
    if (rnp_op_verify_get_signature_count(op, &sigcount)) {
        sigcount = 0;
    }
    if (!sigcount) {
        rnp_op_verify_destroy(op);
        warn_msg("input is not an inline-signed message");
        debug_msg("verification result: %s", rnp_result_to_string(ret));
        return SOP_BAD_DATA;
    }
    std::vector<uint8_t> sigs;
    for (size_t i = 0; i < sigcount; i++) {
        rnp_op_verify_signature_t vsig = NULL;
        if (rnp_op_verify_get_signature_at(op, i, &vsig)) {
            continue;
        }
        RnpSigHandle handle;
        if (rnp_op_verify_signature_get_handle(vsig, &handle.sig) || !handle.sig) {
            continue;
        }
        RnpOutput sigmem;
        if (rnp_output_to_memory(&sigmem.out, 0) ||
            rnp_signature_export(handle.sig, sigmem.out, 0)) {
            continue;
        }
        std::vector<uint8_t> sigbytes;
        if (!output_get_bytes(sigmem.out, sigbytes)) {
            rnp_op_verify_destroy(op);
            return SOP_UNSPECIFIED_FAILURE;
        }
        sigs.insert(sigs.end(), sigbytes.begin(), sigbytes.end());
    }
    rnp_op_verify_destroy(op);
    if (sigs.empty()) {
        warn_msg("no signatures found in the inline-signed message");
        return SOP_BAD_DATA;
    }
    std::vector<uint8_t> payload;
    if (!output_get_bytes(out.out, payload)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    std::vector<uint8_t> sigdata;
    if (armor) {
        RnpInput  sigin;
        RnpOutput sigmem;
        if (rnp_input_from_memory(&sigin.in, sigs.data(), sigs.size(), true) ||
            rnp_output_to_memory(&sigmem.out, 0) ||
            rnp_enarmor(sigin.in, sigmem.out, "signature")) {
            warn_msg("failed to armor the signature(s)");
            return SOP_UNSPECIFIED_FAILURE;
        }
        if (!output_get_bytes(sigmem.out, sigdata)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
    } else {
        sigdata = sigs;
    }
    std::string sigstr((const char *) sigdata.data(), sigdata.size());
    err = write_output(sigout, sigstr);
    if (err != SOP_OK) {
        return err;
    }
    return write_stdout(payload);
}

static int
cmd_sign(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err =
      parse_sop_command("sign", cli::SOP_CMD_SIGN, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    bool &                    armor = opts.armor;
    bool &                    has_micalg = opts.has_micalg_out;
    std::string &             micalg_out = opts.micalg_out;
    std::string &             as = opts.as;
    std::vector<std::string> &key_args = positionals;
    std::vector<std::string> &passwords = opts.key_passwords;
    std::vector<std::string> &receipt_key_args = opts.receipt_key_args;
    if (key_args.empty()) {
        warn_msg("sign requires at least one KEYS argument");
        return SOP_MISSING_ARG;
    }
    if (opts.has_receipt) {
        int err = check_output_target(opts.receipt);
        if (err != SOP_OK) {
            return err;
        }
    }
    if (has_micalg) {
        int err = check_output_target(micalg_out);
        if (err != SOP_OK) {
            return err;
        }
    }
    std::vector<uint8_t> data;
    int                  err = read_stdin(data);
    if (err != SOP_OK) {
        return err;
    }
    if ((as == "text") && !is_valid_utf8(data)) {
        warn_msg("input data is not valid UTF-8");
        return SOP_EXPECTED_TEXT;
    }
    if (has_micalg && !is_canonical_text(data)) {
        warn_msg("input data is not in canonical text form");
        return SOP_EXPECTED_TEXT;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    RnpInput in;
    err = input_from_bytes(in, data);
    if (err != SOP_OK) {
        return err;
    }
    RnpOutput out;
    if (rnp_output_to_stdout(&out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    rnp_op_sign_t op = NULL;
    if (rnp_op_sign_detached_create(&op, ffi.get(), in.in, out.out)) {
        warn_msg("failed to initialize the signing operation");
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_op_sign_set_armor(op, armor) || rnp_op_sign_set_hash(op, "SHA256") ||
        ((as == "text") && rnp_op_sign_set_text(op, true))) {
        rnp_op_sign_destroy(op);
        return SOP_UNSPECIFIED_FAILURE;
    }
    err = add_signatures_from_keys(op, ffi.get(), key_args, passwords);
    if (err != SOP_OK) {
        rnp_op_sign_destroy(op);
        return err;
    }
    rnp_result_t ret = rnp_op_sign_execute(op);
    std::string  receipt;
    if (opts.has_receipt && !ret) {
        err = get_sign_receipt(op, receipt);
    } else {
        err = SOP_OK;
    }
    rnp_op_sign_destroy(op);
    if (ret) {
        debug_msg("signing failed: %s", rnp_result_to_string(ret));
        if (ret == RNP_ERROR_BAD_PASSWORD) {
            return SOP_KEY_IS_PROTECTED;
        }
        if (ret == RNP_ERROR_NO_SUITABLE_KEY) {
            return SOP_KEY_CANNOT_SIGN;
        }
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (err != SOP_OK) {
        return err;
    }
    if (rnp_output_finish(out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (has_micalg) {
        err = write_output(micalg_out, "pgp-sha256");
        if (err != SOP_OK) {
            return err;
        }
    }
    if (opts.has_receipt) {
        const auto &rkeys = receipt_key_args.empty() ? key_args : receipt_key_args;
        err = write_receipt(ffi.get(), opts.receipt, receipt, rkeys, passwords);
        if (err != SOP_OK) {
            return err;
        }
    }
    return SOP_OK;
}

static int
cmd_inline_sign(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err = parse_sop_command(
      "inline-sign", cli::SOP_CMD_INLINE_SIGN, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    bool &                    armor = opts.armor;
    std::string &             as = opts.as;
    std::vector<std::string> &key_args = positionals;
    std::vector<std::string> &passwords = opts.key_passwords;
    std::vector<std::string> &receipt_key_args = opts.receipt_key_args;
    if (key_args.empty()) {
        warn_msg("inline-sign requires at least one KEYS argument");
        return SOP_MISSING_ARG;
    }
    if (opts.has_receipt) {
        int err = check_output_target(opts.receipt);
        if (err != SOP_OK) {
            return err;
        }
    }
    if (!armor && (as == "clearsigned")) {
        warn_msg("--no-armor cannot be used with --as=clearsigned");
        return SOP_INCOMPATIBLE_OPTIONS;
    }
    std::vector<uint8_t> data;
    int                  err = read_stdin(data);
    if (err != SOP_OK) {
        return err;
    }
    if (((as == "text") || (as == "clearsigned")) && !is_valid_utf8(data)) {
        warn_msg("input data is not valid UTF-8");
        return SOP_EXPECTED_TEXT;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    RnpInput in;
    err = input_from_bytes(in, data);
    if (err != SOP_OK) {
        return err;
    }
    RnpOutput out;
    if (rnp_output_to_stdout(&out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    rnp_op_sign_t op = NULL;
    rnp_result_t  cret = (as == "clearsigned") ?
                           rnp_op_sign_cleartext_create(&op, ffi.get(), in.in, out.out) :
                           rnp_op_sign_create(&op, ffi.get(), in.in, out.out);
    if (cret) {
        warn_msg("failed to initialize the signing operation");
        return SOP_UNSPECIFIED_FAILURE;
    }
    bool setres = false;
    if (as != "clearsigned") {
        setres = rnp_op_sign_set_armor(op, armor) ||
                 ((as == "text") && rnp_op_sign_set_text(op, true));
    }
    if (!setres) {
        setres = rnp_op_sign_set_hash(op, "SHA256") != 0;
    }
    if (setres) {
        rnp_op_sign_destroy(op);
        return SOP_UNSPECIFIED_FAILURE;
    }
    err = add_signatures_from_keys(op, ffi.get(), key_args, passwords);
    if (err != SOP_OK) {
        rnp_op_sign_destroy(op);
        return err;
    }
    rnp_result_t ret = rnp_op_sign_execute(op);
    std::string  receipt;
    if (opts.has_receipt && !ret) {
        err = get_sign_receipt(op, receipt);
    } else {
        err = SOP_OK;
    }
    rnp_op_sign_destroy(op);
    if (ret) {
        debug_msg("signing failed: %s", rnp_result_to_string(ret));
        if (ret == RNP_ERROR_BAD_PASSWORD) {
            return SOP_KEY_IS_PROTECTED;
        }
        if (ret == RNP_ERROR_NO_SUITABLE_KEY) {
            return SOP_KEY_CANNOT_SIGN;
        }
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (err != SOP_OK) {
        return err;
    }
    if (rnp_output_finish(out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (opts.has_receipt) {
        const auto &rkeys = receipt_key_args.empty() ? key_args : receipt_key_args;
        err = write_receipt(ffi.get(), opts.receipt, receipt, rkeys, passwords);
        if (err != SOP_OK) {
            return err;
        }
    }
    return SOP_OK;
}

static int
cmd_encrypt(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err =
      parse_sop_command("encrypt", cli::SOP_CMD_ENCRYPT, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    bool &                         armor = opts.armor;
    bool &                         has_password = opts.has_password;
    bool &                         has_profile = opts.has_profile;
    bool &                         has_session_key_out = opts.has_session_key_out;
    bool &                         has_for = opts.has_for;
    std::string &                  as = opts.as;
    std::string &                  profile = opts.profile;
    std::string &                  for_mode = opts.for_mode;
    std::string &                  session_key_out = opts.session_key_out;
    std::vector<std::string> &     skesk_passwords = opts.skesk_passwords;
    std::vector<std::string> &     key_passwords = opts.key_passwords;
    std::vector<std::string> &     receipt_key_args = opts.receipt_key_args;
    std::vector<std::string> &     sign_args = opts.sign_args;
    std::vector<std::string> &     with_key_args = opts.with_key_args;
    std::vector<std::string> &     cert_args = positionals;
    const rnp::BuiltinProfileSpec *encrypt_profile = NULL;
    if (has_profile) {
        encrypt_profile =
          rnp::find_builtin_profile_for(profile.c_str(), rnp::ProfileUsageEncrypt);
        if (!encrypt_profile) {
            warn_msg("unsupported profile '%s'", profile.c_str());
            return SOP_UNSUPPORTED_PROFILE;
        }
    }
    if (!has_for) {
        for_mode = "any";
    }
    if (has_session_key_out) {
        int err = check_output_target(session_key_out);
        if (err != SOP_OK) {
            return err;
        }
    }
    if (cert_args.empty() && with_key_args.empty() && !has_password) {
        warn_msg("encrypt requires CERTS, --with-password or --with-key");
        return SOP_MISSING_ARG;
    }
    if (opts.has_receipt) {
        if (sign_args.empty() && receipt_key_args.empty()) {
            warn_msg("encrypt receipt requires --sign-with or --receipt-key");
            return SOP_MISSING_ARG;
        }
        int err = check_output_target(opts.receipt);
        if (err != SOP_OK) {
            return err;
        }
    }

    std::vector<uint8_t> data;
    int                  err = read_stdin(data);
    if (err != SOP_OK) {
        return err;
    }
    if ((as == "text") && !is_valid_utf8(data)) {
        warn_msg("input data is not valid UTF-8");
        return SOP_EXPECTED_TEXT;
    }

    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (encrypt_profile && (apply_profile_rules(ffi.get(), *encrypt_profile) != SOP_OK)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    /* The default and compatibility encrypt profiles accept RSA key transport,
     * which the default library policy disables for new encryption. This keeps
     * the default generate-key output (RSA) usable with the default encrypt
     * profile as required by draft section 5.2.1. ElGamal stays available only
     * under the explicit compatibility profile. */
    const bool default_encrypt =
      !encrypt_profile || (encrypt_profile->id == rnp::BuiltinProfile::Default);
    const bool compat_encrypt =
      encrypt_profile && (encrypt_profile->id == rnp::BuiltinProfile::Rfc4880);
    if (default_encrypt || compat_encrypt) {
        size_t fips_enabled = 0;
        if (rnp_is_fips_mode_enabled(ffi.get(), &fips_enabled) ||
            rnp_add_security_rule(ffi.get(),
                                  RNP_FEATURE_PK_ALG,
                                  "RSA",
                                  RNP_SECURITY_OVERRIDE | RNP_SECURITY_ENCRYPT,
                                  0,
                                  RNP_SECURITY_DEFAULT)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        /* ElGamal remains disabled in FIPS builds even under the compatibility profile. */
        if (compat_encrypt && !fips_enabled &&
            rnp_add_security_rule(ffi.get(),
                                  RNP_FEATURE_PK_ALG,
                                  "ELGAMAL",
                                  RNP_SECURITY_OVERRIDE | RNP_SECURITY_ENCRYPT,
                                  0,
                                  RNP_SECURITY_DEFAULT)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
    }
    RnpInput in;
    err = input_from_bytes(in, data);
    if (err != SOP_OK) {
        return err;
    }
    RnpOutput out;
    if (rnp_output_to_memory(&out.out, 0)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    rnp_op_encrypt_t op = NULL;
    if (rnp_op_encrypt_create(&op, ffi.get(), in.in, out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_op_encrypt_set_armor(op, armor) || rnp_op_encrypt_set_hash(op, "SHA256") ||
        ((as == "text") && rnp_op_encrypt_set_text(op, true))) {
        rnp_op_encrypt_destroy(op);
        return SOP_UNSPECIFIED_FAILURE;
    }

    /* Import every CERTS input first so that Identity Equivalence Sets can be
     * detected across the supplied certificates (draft 17, section 5.4.3). */
    std::vector<std::vector<std::string>>   input_fprs;
    std::vector<std::unique_ptr<CertEntry>> certs;
    for (const auto &cert_arg : cert_args) {
        std::vector<uint8_t> blob;
        err = read_input(cert_arg, blob);
        if (err != SOP_OK) {
            rnp_op_encrypt_destroy(op);
            return err;
        }
        if (blob.empty()) {
            warn_msg("invalid CERTS input");
            rnp_op_encrypt_destroy(op);
            return SOP_BAD_DATA;
        }
        std::vector<std::string> fprs;
        err = import_certs_fprs(ffi.get(), blob, fprs, false);
        if (err != SOP_OK) {
            rnp_op_encrypt_destroy(op);
            return err;
        }
        for (const auto &fpr : fprs) {
            if (cert_index_for_fpr(certs, fpr) < certs.size()) {
                continue;
            }
            std::unique_ptr<CertEntry> entry(new CertEntry());
            entry->fpr = fpr;
            if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &entry->primary.key) ||
                !entry->primary.key) {
                rnp_op_encrypt_destroy(op);
                return SOP_UNSPECIFIED_FAILURE;
            }
            certs.push_back(std::move(entry));
        }
        input_fprs.push_back(std::move(fprs));
    }

    for (auto &entry : certs) {
        entry->choice = probe_recipient_key(ffi.get(), entry->primary.key, for_mode);
    }

    /* Group certificates into Identity Equivalence Sets using the transitive
     * closure of the pairwise equivalence bindings. */
    const size_t        cert_count = certs.size();
    std::vector<size_t> parent(cert_count);
    for (size_t i = 0; i < cert_count; i++) {
        parent[i] = i;
    }
    auto find_root = [&](size_t i) {
        size_t root = i;
        while (parent[root] != root) {
            root = parent[root];
        }
        while (parent[i] != i) {
            size_t next = parent[i];
            parent[i] = root;
            i = next;
        }
        return root;
    };
    for (size_t i = 0; i < cert_count; i++) {
        for (size_t j = i + 1; j < cert_count; j++) {
            bool equivalent = false;
            if (!rnp_key_is_identity_equivalent(
                  certs[i]->primary.key, certs[j]->primary.key, &equivalent) &&
                equivalent) {
                size_t ri = find_root(i);
                size_t rj = find_root(j);
                if (ri != rj) {
                    parent[ri] = rj;
                }
            }
        }
    }
    std::vector<std::vector<size_t>> groups;
    std::vector<long>                root_group(cert_count, -1);
    for (size_t i = 0; i < cert_count; i++) {
        size_t root = find_root(i);
        if (root_group[root] < 0) {
            root_group[root] = static_cast<long>(groups.size());
            groups.push_back(std::vector<size_t>());
        }
        groups[static_cast<size_t>(root_group[root])].push_back(i);
    }

    /* For each equivalence set encrypt to exactly one preferred certificate;
     * certificates outside any set are recipients as before. */
    for (const auto &group : groups) {
        std::vector<size_t> order = group_preference_order(group, certs);
        bool                have_chosen = false;
        size_t              chosen = 0;
        for (size_t gpos : order) {
            CertEntry &entry = *certs[gpos];
            if (!entry.choice.usable) {
                continue;
            }
            if (add_recipient_choice(op, entry.primary.key, entry.choice) == SOP_OK) {
                have_chosen = true;
                chosen = gpos;
                break;
            }
        }
        for (size_t gpos : group) {
            CertEntry &entry = *certs[gpos];
            if (have_chosen && (gpos == chosen)) {
                continue;
            }
            if (have_chosen && entry.choice.usable) {
                /* a usable but superseded member of an equivalence set */
                continue;
            }
            warn_recipient_failure(entry.choice, entry.fpr, for_mode);
        }
    }

    /* Every CERTS input must contain at least one certificate that can be
     * encrypted to; otherwise fail with the most specific reason. */
    for (const auto &fprs : input_fprs) {
        bool satisfied = false;
        bool saw_disallowed = false;
        bool saw_unsupported = false;
        bool saw_unexpected = false;
        for (const auto &fpr : fprs) {
            size_t idx = cert_index_for_fpr(certs, fpr);
            if (idx >= certs.size()) {
                continue;
            }
            const CertEntry &entry = *certs[idx];
            if (entry.choice.usable) {
                satisfied = true;
            }
            if (entry.choice.alg_disallowed) {
                saw_disallowed = true;
            }
            if (entry.choice.alg_unsupported) {
                saw_unsupported = true;
            }
            if (entry.choice.failure_code == SOP_UNSPECIFIED_FAILURE) {
                saw_unexpected = true;
            }
        }
        if (satisfied) {
            continue;
        }
        rnp_op_encrypt_destroy(op);
        if (saw_disallowed) {
            return SOP_CERT_CANNOT_ENCRYPT;
        }
        if (saw_unsupported) {
            return SOP_UNSUPPORTED_ASYMMETRIC_ALGO;
        }
        if (saw_unexpected) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        return SOP_CERT_CANNOT_ENCRYPT;
    }

    for (const auto &key_arg : with_key_args) {
        err = add_recipient_from_keys(op, ffi.get(), key_arg, for_mode, key_passwords);
        if (err != SOP_OK) {
            rnp_op_encrypt_destroy(op);
            return err;
        }
    }

    if (!sign_args.empty()) {
        err = add_encrypt_signatures_from_keys(op, ffi.get(), sign_args, key_passwords);
        if (err != SOP_OK) {
            rnp_op_encrypt_destroy(op);
            return err;
        }
    }

    for (const auto &pw : skesk_passwords) {
        if (rnp_op_encrypt_add_password(op, pw.c_str(), NULL, 0x3e00000, NULL)) {
            warn_msg("failed to add encryption password");
            rnp_op_encrypt_destroy(op);
            return SOP_UNSPECIFIED_FAILURE;
        }
    }

#if defined(RNP_CRYPTO_REFRESH)
    /* The default profile selects SEIPDv2 when all recipient certificates support it.
     * With passwords present we keep SEIPDv1 / SKESKv4 for broadest SKESK compatibility. */
    if ((!cert_args.empty() || !with_key_args.empty()) && skesk_passwords.empty()) {
        if (rnp_op_encrypt_enable_pkesk_v6(op)) {
            rnp_op_encrypt_destroy(op);
            return SOP_UNSPECIFIED_FAILURE;
        }
    }
#endif

    rnp_result_t ret = rnp_op_encrypt_execute(op);
    if (ret) {
        debug_msg("encryption failed: %s", rnp_result_to_string(ret));
        rnp_op_encrypt_destroy(op);
        if (ret == RNP_ERROR_BAD_PASSWORD) {
            return SOP_KEY_IS_PROTECTED;
        }
        if (ret == RNP_ERROR_DEPRECATED_ALGORITHM) {
            warn_msg("encryption requires an algorithm disabled by the active profile");
            return SOP_CERT_CANNOT_ENCRYPT;
        }
        if (ret == RNP_ERROR_NO_SUITABLE_KEY) {
            return SOP_KEY_CANNOT_SIGN;
        }
        if ((ret == RNP_ERROR_NOT_SUPPORTED) || (ret == RNP_ERROR_NOT_IMPLEMENTED)) {
            return SOP_UNSUPPORTED_ASYMMETRIC_ALGO;
        }
        return SOP_UNSPECIFIED_FAILURE;
    }

    std::string receipt;
    if (opts.has_receipt) {
        err = get_encrypt_receipt(op, receipt);
        if (err != SOP_OK) {
            rnp_op_encrypt_destroy(op);
            return err;
        }
    }

    std::vector<uint8_t> ciphertext;
    if (!output_get_bytes(out.out, ciphertext)) {
        rnp_op_encrypt_destroy(op);
        return SOP_UNSPECIFIED_FAILURE;
    }

    std::string session_key_text;
    if (has_session_key_out) {
        char *       cipher = NULL;
        uint8_t *    skey = NULL;
        size_t       skeylen = 0;
        rnp_result_t sret = rnp_op_encrypt_get_session_key(op, &cipher, &skey, &skeylen);
        if (sret) {
            rnp_op_encrypt_destroy(op);
            return SOP_UNSPECIFIED_FAILURE;
        }
        int ferr = format_session_key(cipher ? cipher : "", skey, skeylen, session_key_text);
        if (skey) {
            rnp_buffer_clear(skey, skeylen);
        }
        rnp_buffer_destroy(skey);
        rnp_buffer_destroy(cipher);
        if (ferr != SOP_OK) {
            rnp_op_encrypt_destroy(op);
            return ferr;
        }
    }
    rnp_op_encrypt_destroy(op);

    if (has_session_key_out) {
        err = write_output(session_key_out, session_key_text);
        if (err != SOP_OK) {
            return err;
        }
    }
    if (opts.has_receipt) {
        const auto &rkeys = receipt_key_args.empty() ? sign_args : receipt_key_args;
        err = write_receipt(ffi.get(), opts.receipt, receipt, rkeys, key_passwords);
        if (err != SOP_OK) {
            return err;
        }
    }
    return write_stdout(ciphertext);
}

static int
cmd_decrypt(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err =
      parse_sop_command("decrypt", cli::SOP_CMD_DECRYPT, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    bool &                    has_session_key_out = opts.has_session_key_out;
    bool &                    has_verifications_out = opts.has_verifications_out;
    bool &                    has_verify_not_before = opts.has_verify_not_before;
    bool &                    has_verify_not_after = opts.has_verify_not_after;
    bool &                    given_verify_not_before = opts.given_verify_not_before;
    bool &                    given_verify_not_after = opts.given_verify_not_after;
    std::string &             session_key_out = opts.session_key_out;
    std::string &             verifications_out = opts.verifications_out;
    uint64_t &                verify_not_before = opts.verify_not_before;
    uint64_t &                verify_not_after = opts.verify_not_after;
    std::vector<std::string> &session_key_args = opts.session_key_args;
    std::vector<std::string> &skesk_passwords = opts.skesk_passwords;
    std::vector<std::string> &key_passwords = opts.key_passwords;
    std::vector<std::string> &verify_args = opts.verify_args;
    std::vector<std::string> &receipt_key_args = opts.receipt_key_args;
    std::vector<std::string> &key_args = positionals;

    bool want_verify = has_verifications_out || !verify_args.empty() ||
                       given_verify_not_before || given_verify_not_after;
    if (want_verify && (!has_verifications_out || verify_args.empty())) {
        warn_msg("signature verification requires both --verifications-out and "
                 "--verify-with");
        return SOP_INCOMPLETE_VERIFICATION;
    }
    if (opts.has_receipt) {
        if (receipt_key_args.empty()) {
            warn_msg("decrypt receipt requires --receipt-key");
            return SOP_MISSING_ARG;
        }
        int err = check_output_target(opts.receipt);
        if (err != SOP_OK) {
            return err;
        }
    }
    if (has_verifications_out) {
        int err = check_output_target(verifications_out);
        if (err != SOP_OK) {
            return err;
        }
    }
    if (has_session_key_out) {
        int err = check_output_target(session_key_out);
        if (err != SOP_OK) {
            return err;
        }
    }
    if (key_args.empty() && skesk_passwords.empty() && session_key_args.empty()) {
        warn_msg("decrypt requires KEYS, --with-password or --with-session-key");
        return SOP_MISSING_ARG;
    }

    std::vector<uint8_t> ciphertext;
    int                  err = read_stdin(ciphertext);
    if (err != SOP_OK) {
        return err;
    }
    if (ciphertext.empty()) {
        warn_msg("invalid CIPHERTEXT input");
        return SOP_BAD_DATA;
    }
    if (classify_sop_stream(ciphertext) != SopStreamType::Ciphertext) {
        warn_msg("input is not a CIPHERTEXT message");
        return SOP_BAD_DATA;
    }

    struct SessionKey {
        std::string          cipher;
        std::vector<uint8_t> key;
    };
    std::vector<SessionKey> session_keys;
    for (const auto &arg : session_key_args) {
        std::string value;
        err = read_indirect_value(arg, value);
        if (err != SOP_OK) {
            return err;
        }
        SessionKey sk;
        if (parse_session_key(value, sk.cipher, sk.key) != SOP_OK) {
            warn_msg("invalid SESSIONKEY input");
            return SOP_BAD_DATA;
        }
        session_keys.push_back(std::move(sk));
    }

    if (want_verify && !given_verify_not_after) {
        bool is_none = false;
        if (!parse_sop_date("now", is_none, verify_not_after)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        has_verify_not_after = true;
    }

    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    std::vector<std::string> locked_keyids;
    for (const auto &arg : key_args) {
        std::vector<uint8_t> blob;
        err = read_input(arg, blob);
        if (err != SOP_OK) {
            return err;
        }
        if (blob.empty()) {
            warn_msg("invalid KEYS input");
            return SOP_BAD_DATA;
        }
        std::vector<std::string> fprs;
        err = import_keys(ffi.get(), blob, fprs);
        if (err != SOP_OK) {
            return err;
        }
        for (const auto &fpr : fprs) {
            RnpKey primary;
            if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &primary.key) ||
                !primary.key) {
                return SOP_UNSPECIFIED_FAILURE;
            }
            bool have_secret = false;
            if (rnp_key_have_secret(primary.key, &have_secret) || !have_secret) {
                warn_msg("no secret key material found in KEYS input");
                return SOP_BAD_DATA;
            }
            unlock_decryption_keys(primary.key, key_passwords, locked_keyids);
        }
    }

    std::vector<std::vector<uint8_t>>    verify_blobs;
    std::vector<std::unique_ptr<RnpFfi>> verify_ffis;
    if (want_verify) {
        verify_ffis.resize(verify_args.size());
        err = setup_cert_ffi(verify_args, ffi, verify_blobs, verify_ffis);
        if (err != SOP_OK) {
            return err;
        }
    }

    SeskPasswordProvider pwdprov(skesk_passwords);
    if (rnp_ffi_set_pass_provider(ffi.get(), sop_password_cb, &pwdprov)) {
        return SOP_UNSPECIFIED_FAILURE;
    }

    std::vector<uint8_t>      plaintext;
    std::vector<Verification> verifications;
    std::string               session_key_text;
    std::string               receipt;
    rnp_result_t              last_res = RNP_SUCCESS;
    bool                      decrypted = false;
    size_t                    skey_index = 0;
    bool                      last_locked_recipient = false;

    while (true) {
        RnpInput in;
        err = input_from_bytes(in, ciphertext);
        if (err != SOP_OK) {
            return err;
        }
        RnpOutput out;
        if (rnp_output_to_memory(&out.out, 0)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        rnp_op_verify_t op = NULL;
        if (rnp_op_verify_create(&op, ffi.get(), in.in, out.out)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        if (rnp_op_verify_set_flags(
              op,
              RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT |
                (opts.authenticated_output ? RNP_VERIFY_AUTHENTICATED_OUTPUT : 0))) {
            rnp_op_verify_destroy(op);
            return SOP_UNSPECIFIED_FAILURE;
        }
        if (apply_resource_profile(op)) {
            rnp_op_verify_destroy(op);
            return SOP_UNSPECIFIED_FAILURE;
        }
        if (opts.has_receipt && rnp_op_verify_set_receipt_operation(op, "decrypt")) {
            rnp_op_verify_destroy(op);
            return SOP_UNSPECIFIED_FAILURE;
        }
        bool used_session_key = false;
        if (skey_index < session_keys.size()) {
            const auto &sk = session_keys[skey_index];
            if (rnp_op_verify_add_session_key(
                  op, sk.cipher.c_str(), sk.key.data(), sk.key.size())) {
                rnp_op_verify_destroy(op);
                warn_msg("failed to add session key");
                return SOP_BAD_DATA;
            }
            used_session_key = true;
        }

        size_t before_index = pwdprov.index;
        last_res = rnp_op_verify_execute(op);
        if (last_res == RNP_ERROR_RESOURCE_LIMIT) {
            rnp_op_verify_destroy(op);
            warn_msg("verification resource limit exceeded");
            return SOP_RESOURCE_LIMIT_EXCEEDED;
        }
        if (last_res == RNP_SUCCESS) {
            if (opts.has_receipt) {
                err = get_verify_receipt(op, receipt);
                if (err != SOP_OK) {
                    rnp_op_verify_destroy(op);
                    return err;
                }
            }
            char *mode = NULL;
            char *cipher = NULL;
            bool  valid = false;
            if (rnp_op_verify_get_protection_info(op, &mode, &cipher, &valid)) {
                rnp_op_verify_destroy(op);
                return SOP_UNSPECIFIED_FAILURE;
            }
            bool is_encrypted = mode && (strcmp(mode, "none") != 0);
            rnp_buffer_destroy(mode);
            rnp_buffer_destroy(cipher);
            if (!is_encrypted || !valid) {
                rnp_op_verify_destroy(op);
                warn_msg("input is not a valid encrypted OpenPGP message");
                return SOP_BAD_DATA;
            }
            if (want_verify) {
                collect_verifications(op,
                                      ffi.get(),
                                      verify_not_before,
                                      has_verify_not_before,
                                      verify_not_after,
                                      has_verify_not_after,
                                      verifications);
            }
            if (has_session_key_out) {
                char *       scipher = NULL;
                uint8_t *    skey = NULL;
                size_t       skeylen = 0;
                rnp_result_t sret =
                  rnp_op_verify_get_session_key(op, &scipher, &skey, &skeylen);
                if (sret) {
                    rnp_op_verify_destroy(op);
                    return SOP_UNSPECIFIED_FAILURE;
                }
                int ferr =
                  format_session_key(scipher ? scipher : "", skey, skeylen, session_key_text);
                if (skey) {
                    rnp_buffer_clear(skey, skeylen);
                }
                rnp_buffer_destroy(skey);
                rnp_buffer_destroy(scipher);
                if (ferr != SOP_OK) {
                    rnp_op_verify_destroy(op);
                    return ferr;
                }
            }
            uint8_t *buf = NULL;
            size_t   len = 0;
            if (rnp_output_memory_get_buf(out.out, &buf, &len, false)) {
                rnp_op_verify_destroy(op);
                return SOP_UNSPECIFIED_FAILURE;
            }
            try {
                if (len) {
                    plaintext.assign(buf, buf + len);
                } else {
                    plaintext.clear();
                }
            } catch (const std::exception &e) {
                warn_msg("failed to buffer output: %s", e.what());
                rnp_op_verify_destroy(op);
                return SOP_UNSPECIFIED_FAILURE;
            }
            rnp_op_verify_destroy(op);
            decrypted = true;
            break;
        }
        bool   locked_recipient = false;
        size_t rcount = 0;
        if (!locked_keyids.empty() && !rnp_op_verify_get_recipient_count(op, &rcount)) {
            for (size_t i = 0; (i < rcount) && !locked_recipient; i++) {
                rnp_recipient_handle_t rec = NULL;
                if (rnp_op_verify_get_recipient_at(op, i, &rec) || !rec) {
                    continue;
                }
                char *keyid = NULL;
                if (rnp_recipient_get_keyid(rec, &keyid) || !keyid) {
                    if (keyid) {
                        rnp_buffer_destroy(keyid);
                    }
                    continue;
                }
                std::string keyidstr(keyid);
                rnp_buffer_destroy(keyid);
                for (const auto &lk : locked_keyids) {
                    if (lk.empty() || (keyidstr == "0000000000000000") ||
                        rnp::str_case_eq(lk.c_str(), keyidstr.c_str())) {
                        locked_recipient = true;
                        break;
                    }
                }
            }
        }
        last_locked_recipient = locked_recipient;
        rnp_op_verify_destroy(op);
        if (used_session_key) {
            skey_index++;
            continue;
        }
        if ((pwdprov.index != before_index) && pwdprov.has_remaining()) {
            continue;
        }
        break;
    }

    if (!decrypted) {
        debug_msg("decryption failed: %s", rnp_result_to_string(last_res));
        if ((last_res == RNP_ERROR_BAD_FORMAT) || (last_res == RNP_ERROR_READ)) {
            return SOP_BAD_DATA;
        }
        if (((last_res == RNP_ERROR_BAD_PASSWORD) || (last_res == RNP_ERROR_NOT_SUPPORTED)) &&
            last_locked_recipient) {
            return SOP_KEY_IS_PROTECTED;
        }
        return SOP_CANNOT_DECRYPT;
    }

    if (want_verify) {
        std::vector<Verification> accepted;
        for (const auto &ver : verifications) {
            bool ok = false;
            for (size_t i = 0; i < verify_ffis.size(); i++) {
                if (!verify_ffis[i] || !verify_ffis[i]->ok()) {
                    continue;
                }
                RnpKey key;
                if (!rnp_locate_key(verify_ffis[i]->get(),
                                    "fingerprint",
                                    ver.primary_fpr.c_str(),
                                    &key.key) &&
                    key.key) {
                    ok = true;
                    break;
                }
                RnpKey ckey;
                if (!rnp_locate_key(
                      verify_ffis[i]->get(), "fingerprint", ver.key_fpr.c_str(), &ckey.key) &&
                    ckey.key) {
                    ok = true;
                    break;
                }
            }
            if (ok) {
                accepted.push_back(ver);
            }
        }
        std::string text;
        for (const auto &ver : accepted) {
            text += verification_line(ver, verify_args, verify_ffis);
            text += "\n";
        }
        err = write_output(verifications_out, text);
        if (err != SOP_OK) {
            return err;
        }
        if (accepted.empty()) {
            report_no_signature();
        }
    }
    if (has_session_key_out) {
        err = write_output(session_key_out, session_key_text);
        if (err != SOP_OK) {
            return err;
        }
    }
    if (opts.has_receipt) {
        err = write_receipt(ffi.get(), opts.receipt, receipt, receipt_key_args, key_passwords);
        if (err != SOP_OK) {
            return err;
        }
    }
    return write_stdout(plaintext);
}

static int
generate_profile_key(rnp_ffi_t                       ffi,
                     const rnp::BuiltinProfileSpec & profile,
                     const std::vector<std::string> &userids,
                     bool                            has_password,
                     const std::string &             password,
                     bool                            signing_only,
                     RnpKey &                        primary)
{
#if defined(RNPSOP_HAVE_CRYPTO_REFRESH)
    const char *primary_alg = profile.generate_primary;
    const char *subkey_alg = profile.generate_subkey;
    const char *sig_hash = profile.generate_hash;
    uint32_t    expiration =
      rnp::builtin_profile_generate_expiration(profile, static_cast<uint64_t>(time(NULL)));
    rnp_op_generate_t op = NULL;
    rnp_op_generate_t subop = NULL;
    int               err = SOP_UNSPECIFIED_FAILURE;

    if (rnp_op_generate_create(&op, ffi, primary_alg) ||
        (profile.generate_primary_bits &&
         rnp_op_generate_set_bits(op, profile.generate_primary_bits)) ||
        (profile.generate_v6 && rnp_op_generate_set_v6_key(op)) ||
        rnp_op_generate_set_profile(op, profile.name) ||
        (!userids.empty() && rnp_op_generate_set_userid(op, userids[0].c_str())) ||
        rnp_op_generate_add_usage(op, "certify") || rnp_op_generate_add_usage(op, "sign")) {
        warn_msg("failed to initialize primary key generation");
        goto done;
    }
    if (rnp_op_generate_execute(op) || rnp_op_generate_get_key(op, &primary.key) ||
        !primary.key) {
        warn_msg("primary key generation failed");
        goto done;
    }
    if (!signing_only && subkey_alg) {
        if (rnp_op_generate_subkey_create(&subop, ffi, primary.key, subkey_alg) ||
            (profile.generate_subkey_bits &&
             rnp_op_generate_set_bits(subop, profile.generate_subkey_bits)) ||
            rnp_op_generate_set_profile(subop, profile.name) ||
            rnp_op_generate_add_usage(subop, "encrypt")) {
            warn_msg("failed to initialize subkey generation");
            goto done;
        }
        if (has_password && rnp_op_generate_set_protection_password(subop, password.c_str())) {
            warn_msg("failed to set subkey protection password");
            goto done;
        }
        if (rnp_op_generate_execute(subop)) {
            warn_msg("subkey generation failed");
            goto done;
        }
    }
    if (!signing_only && profile.generate_extra_subkey) {
        rnp_op_generate_t extraop = NULL;
        if (rnp_op_generate_subkey_create(
              &extraop, ffi, primary.key, profile.generate_extra_subkey) ||
            (sig_hash && rnp_op_generate_set_hash(extraop, sig_hash)) ||
            (expiration && rnp_op_generate_set_expiration(extraop, expiration)) ||
            rnp_op_generate_add_usage(extraop, "encrypt")) {
            warn_msg("failed to initialize extra subkey generation");
            rnp_op_generate_destroy(extraop);
            goto done;
        }
        if (has_password &&
            rnp_op_generate_set_protection_password(extraop, password.c_str())) {
            warn_msg("failed to set extra subkey protection password");
            rnp_op_generate_destroy(extraop);
            goto done;
        }
        if (rnp_op_generate_execute(extraop)) {
            warn_msg("extra subkey generation failed");
            rnp_op_generate_destroy(extraop);
            goto done;
        }
        rnp_op_generate_destroy(extraop);
    }
    for (size_t i = 1; i < userids.size(); i++) {
        if (rnp_key_add_uid(primary.key,
                            userids[i].c_str(),
                            sig_hash,
                            expiration,
                            RNP_KEY_USAGE_CERTIFY | RNP_KEY_USAGE_SIGN,
                            false)) {
            warn_msg("failed to add userid '%s'", userids[i].c_str());
            err = SOP_BAD_DATA;
            goto done;
        }
    }
    if (has_password && rnp_key_protect(primary.key, password.c_str(), NULL, NULL, NULL, 0)) {
        warn_msg("failed to protect the generated key");
        goto done;
    }
    err = SOP_OK;
done:
    if ((err != SOP_OK) && primary.key) {
        rnp_key_remove(primary.key, RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET);
    }
    rnp_op_generate_destroy(op);
    rnp_op_generate_destroy(subop);
    return err;
#else
    (void) ffi;
    (void) profile;
    (void) userids;
    (void) has_password;
    (void) password;
    (void) signing_only;
    (void) primary;
    return SOP_UNSUPPORTED_PROFILE;
#endif
}

/*
 * Legacy (version 4, non-generate-profile) key generation without USERIDs.
 * The library supplies its default User ID for version 4 primary keys, so the
 * generated key still carries the self-certification needed by RNP.
 */
static int
generate_v4_key_without_userid(rnp_ffi_t                      ffi,
                               const rnp::BuiltinProfileSpec &profile,
                               bool                           signing_only,
                               bool                           has_password,
                               const std::string &            password,
                               RnpKey &                       primary)
{
    rnp_op_generate_t op = NULL;
    rnp_op_generate_t subop = NULL;
    int               err = SOP_UNSPECIFIED_FAILURE;
    if (rnp_op_generate_create(&op, ffi, profile.generate_primary) ||
        (profile.generate_primary_bits &&
         rnp_op_generate_set_bits(op, profile.generate_primary_bits)) ||
        rnp_op_generate_add_usage(op, "sign") || rnp_op_generate_add_usage(op, "certify") ||
        rnp_op_generate_execute(op) || rnp_op_generate_get_key(op, &primary.key) ||
        !primary.key) {
        warn_msg("key generation failed");
        goto done;
    }
    if (!signing_only && profile.generate_subkey) {
        if (rnp_op_generate_subkey_create(&subop, ffi, primary.key, profile.generate_subkey) ||
            (profile.generate_subkey_bits &&
             rnp_op_generate_set_bits(subop, profile.generate_subkey_bits)) ||
            (has_password &&
             rnp_op_generate_set_protection_password(subop, password.c_str())) ||
            rnp_op_generate_add_usage(subop, "encrypt") || rnp_op_generate_execute(subop)) {
            warn_msg("key generation failed");
            goto done;
        }
    }
    if (has_password && rnp_key_protect(primary.key, password.c_str(), NULL, NULL, NULL, 0)) {
        warn_msg("failed to protect the generated key");
        goto done;
    }
    err = SOP_OK;
done:
    if ((err != SOP_OK) && primary.key) {
        rnp_key_remove(primary.key, RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET);
    }
    rnp_op_generate_destroy(op);
    rnp_op_generate_destroy(subop);
    return err;
}

static int
cmd_generate_key(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err = parse_sop_command(
      "generate-key", cli::SOP_CMD_GENERATE_KEY, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    bool &                         armor = opts.armor;
    bool &                         signing_only = opts.signing_only;
    bool &                         has_password = opts.has_password;
    bool &                         has_profile = opts.has_profile;
    std::string &                  password = opts.generated_password;
    std::string &                  profile = opts.profile;
    std::vector<std::string> &     userids = positionals;
    const rnp::BuiltinProfileSpec *gen_profile =
      rnp::find_builtin_profile_for("rfc4880", rnp::ProfileUsageGenerateKey);
    if (!gen_profile) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (has_profile && !parse_generate_profile(profile, gen_profile)) {
        warn_msg("unsupported profile '%s'", profile.c_str());
        return SOP_UNSUPPORTED_PROFILE;
    }
    for (const auto &uid : userids) {
        std::vector<uint8_t> udata(uid.begin(), uid.end());
        if (!is_valid_utf8(udata)) {
            warn_msg("userid is not valid UTF-8");
            return SOP_EXPECTED_TEXT;
        }
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (apply_profile_rules(ffi.get(), *gen_profile) != SOP_OK) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    RnpKey primary;
    if (!gen_profile->generate_v6 && !gen_profile->generate_extra_subkey) {
        if (userids.empty()) {
            int gen_err = generate_v4_key_without_userid(
              ffi.get(), *gen_profile, signing_only, has_password, password, primary);
            if (gen_err != SOP_OK) {
                return gen_err;
            }
        } else {
            rnp_result_t ret =
              rnp_generate_key_ex(ffi.get(),
                                  gen_profile->generate_primary,
                                  signing_only ? NULL : gen_profile->generate_subkey,
                                  gen_profile->generate_primary_bits,
                                  gen_profile->generate_subkey_bits,
                                  NULL,
                                  NULL,
                                  userids[0].c_str(),
                                  has_password ? password.c_str() : NULL,
                                  &primary.key);
            if (ret || !primary.key) {
                warn_msg("key generation failed: %s", rnp_result_to_string(ret));
                return SOP_UNSPECIFIED_FAILURE;
            }
            if (userids.size() > 1) {
                if (has_password && rnp_key_unlock(primary.key, password.c_str())) {
                    warn_msg("failed to unlock the generated key");
                    return SOP_UNSPECIFIED_FAILURE;
                }
                for (size_t i = 1; i < userids.size(); i++) {
                    if (rnp_key_add_uid(primary.key,
                                        userids[i].c_str(),
                                        NULL,
                                        0,
                                        RNP_KEY_USAGE_CERTIFY | RNP_KEY_USAGE_SIGN,
                                        false)) {
                        warn_msg("failed to add userid '%s'", userids[i].c_str());
                        return SOP_BAD_DATA;
                    }
                }
            }
        }
    } else {
        int err = generate_profile_key(
          ffi.get(), *gen_profile, userids, has_password, password, signing_only, primary);
        if (err != SOP_OK) {
            return err;
        }
    }
    RnpOutput out;
    if (rnp_output_to_stdout(&out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    uint32_t flags = RNP_KEY_EXPORT_SECRET;
    if (armor) {
        flags |= RNP_KEY_EXPORT_ARMORED;
    }
    if (!signing_only) {
        flags |= RNP_KEY_EXPORT_SUBKEYS;
    }
    if (rnp_key_export(primary.key, out.out, flags)) {
        warn_msg("failed to export the generated key");
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_output_finish(out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static int
cmd_revoke_key(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err =
      parse_sop_command("revoke-key", cli::SOP_CMD_REVOKE_KEY, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    if (!positionals.empty()) {
        warn_msg("unexpected argument '%s'", positionals[0].c_str());
        return SOP_UNSUPPORTED_OPTION;
    }
    bool &                    armor = opts.armor;
    std::vector<std::string> &passwords = opts.key_passwords;
    std::vector<uint8_t>      blob;
    int                       err = read_stdin(blob);
    if (err != SOP_OK) {
        return err;
    }
    if (blob.empty()) {
        warn_msg("invalid KEYS input");
        return SOP_BAD_DATA;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    std::vector<std::string> fprs;
    err = import_keys(ffi.get(), blob, fprs);
    if (err != SOP_OK) {
        return err;
    }
    RnpOutput out;
    if (rnp_output_to_stdout(&out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    for (const auto &fpr : fprs) {
        RnpKey primary;
        if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &primary.key) ||
            !primary.key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        unlock_signing_keys(primary.key, passwords);
        bool locked = false;
        if (!rnp_key_is_locked(primary.key, &locked) && locked) {
            warn_msg("key %s is password-protected", fpr.c_str());
            return SOP_KEY_IS_PROTECTED;
        }
        uint32_t     flags = armor ? RNP_KEY_EXPORT_ARMORED : 0;
        rnp_result_t ret =
          rnp_key_export_revocation(primary.key, out.out, flags, NULL, NULL, NULL);
        if (ret) {
            debug_msg("revocation export failed: %s", rnp_result_to_string(ret));
            if (ret == RNP_ERROR_BAD_PASSWORD) {
                return SOP_KEY_IS_PROTECTED;
            }
            return SOP_UNSPECIFIED_FAILURE;
        }
    }
    if (rnp_output_finish(out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static bool
uid_has_valid_selfsig(const std::string &target_fpr, rnp_uid_handle_t uid)
{
    bool revoked = false;
    if (!rnp_uid_is_revoked(uid, &revoked) && revoked) {
        return false;
    }
    size_t sigcount = 0;
    if (rnp_uid_get_signature_count(uid, &sigcount)) {
        return false;
    }
    for (size_t i = 0; i < sigcount; i++) {
        RnpSigHandle sig;
        if (rnp_uid_get_signature_at(uid, i, &sig.sig) || !sig.sig) {
            continue;
        }
        char *type = NULL;
        if (rnp_signature_get_type(sig.sig, &type)) {
            continue;
        }
        bool is_cert = is_certification_type(type);
        rnp_buffer_destroy(type);
        if (!is_cert) {
            continue;
        }
        RnpKey signer;
        if (rnp_signature_get_signer(sig.sig, &signer.key) || !signer.key) {
            continue;
        }
        char *fpr = NULL;
        if (rnp_key_get_fprint(signer.key, &fpr) || !fpr) {
            continue;
        }
        bool is_self = rnp::str_case_eq(fpr, target_fpr.c_str());
        rnp_buffer_destroy(fpr);
        if (!is_self) {
            continue;
        }
        if (rnp_signature_is_valid(sig.sig, RNP_SIGNATURE_REVALIDATE) == RNP_SUCCESS) {
            return true;
        }
    }
    return false;
}

static bool
certkey_is_target_owner(rnp_key_handle_t certkey, const std::string &target_fpr)
{
    bool is_sub = false;
    if (!certkey || rnp_key_is_sub(certkey, &is_sub)) {
        return false;
    }
    char *       fpr = NULL;
    rnp_result_t ret =
      is_sub ? rnp_key_get_primary_fprint(certkey, &fpr) : rnp_key_get_fprint(certkey, &fpr);
    if (ret || !fpr) {
        rnp_buffer_destroy(fpr);
        return false;
    }
    bool self = rnp::str_case_eq(fpr, target_fpr.c_str());
    rnp_buffer_destroy(fpr);
    return self;
}

/* Locate the handle of an existing User ID packet on the target key. The handle
 * is NULL when the certificate has no matching User ID. */
static int
find_target_uid(rnp_key_handle_t target, const std::string &userid, rnp_uid_handle_t &uid)
{
    uid = NULL;
    size_t count = 0;
    if (rnp_key_get_uid_count(target, &count)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_uid_handle_t cur = NULL;
        if (rnp_key_get_uid_handle_at(target, idx, &cur) || !cur) {
            continue;
        }
        uint32_t type = 0;
        if (rnp_uid_get_type(cur, &type) || (type != RNP_USER_ID)) {
            rnp_uid_handle_destroy(cur);
            continue;
        }
        void * data = NULL;
        size_t size = 0;
        if (rnp_uid_get_data(cur, &data, &size) || !data) {
            rnp_uid_handle_destroy(cur);
            continue;
        }
        bool match = (size == userid.size()) && !memcmp(data, userid.data(), size);
        rnp_buffer_destroy(data);
        if (!match) {
            rnp_uid_handle_destroy(cur);
            continue;
        }
        uid = cur;
        break;
    }
    return SOP_OK;
}

static int
certify_target_uid(rnp_key_handle_t certkey, rnp_uid_handle_t uid)
{
    RnpSigHandle sig;
    if (rnp_key_certification_create(certkey, uid, NULL, &sig.sig) || !sig.sig) {
        return SOP_KEY_CANNOT_CERTIFY;
    }
    rnp_result_t ret = rnp_key_signature_sign(sig.sig);
    if (ret) {
        debug_msg("failed to sign certification: %s", rnp_result_to_string(ret));
        if (ret == RNP_ERROR_BAD_PASSWORD) {
            return SOP_KEY_IS_PROTECTED;
        }
        return SOP_KEY_CANNOT_CERTIFY;
    }
    return SOP_OK;
}

static int
add_target_uid(rnp_key_handle_t target, const std::string &userid)
{
    rnp_result_t ret = rnp_key_add_uid_packet(target, userid.c_str());
    if (ret) {
        warn_msg("failed to add user id to certificate: %s", rnp_result_to_string(ret));
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static int
cmd_certify_userid(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err = parse_sop_command(
      "certify-userid", cli::SOP_CMD_CERTIFY_USERID, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    bool &                    armor = opts.armor;
    bool                      require_self_sig = !opts.no_require_self_sig;
    std::vector<std::string> &userids = opts.userids;
    std::vector<std::string> &key_args = positionals;
    std::vector<std::string> &passwords = opts.key_passwords;
    if (userids.empty()) {
        warn_msg("certify-userid requires at least one --userid option");
        return SOP_MISSING_ARG;
    }
    if (key_args.empty()) {
        warn_msg("certify-userid requires at least one KEYS argument");
        return SOP_MISSING_ARG;
    }
    std::vector<uint8_t> cert_blob;
    int                  err = read_stdin(cert_blob);
    if (err != SOP_OK) {
        return err;
    }
    if (cert_blob.empty()) {
        warn_msg("invalid CERTS input");
        return SOP_BAD_DATA;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    std::vector<std::string> target_fprs;
    err = import_certs_fprs(ffi.get(), cert_blob, target_fprs, false);
    if (err != SOP_OK) {
        return err;
    }
    std::vector<std::unique_ptr<RnpKey>> certkeys;
    for (const auto &arg : key_args) {
        std::vector<uint8_t> blob;
        err = read_input(arg, blob);
        if (err != SOP_OK) {
            return err;
        }
        if (blob.empty()) {
            warn_msg("invalid KEYS input");
            return SOP_BAD_DATA;
        }
        std::vector<std::string> fprs;
        err = import_keys(ffi.get(), blob, fprs);
        if (err != SOP_OK) {
            return err;
        }
        for (const auto &fpr : fprs) {
            RnpKey primary;
            if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &primary.key) ||
                !primary.key) {
                return SOP_UNSPECIFIED_FAILURE;
            }
            std::unique_ptr<RnpKey> certkey(new RnpKey());
            if (rnp_key_get_default_key(primary.key, "certify", 0, &certkey->key) ||
                !certkey->key) {
                warn_msg("key %s cannot be used for certification", fpr.c_str());
                return SOP_KEY_CANNOT_CERTIFY;
            }
            unlock_key_with_passwords(certkey->key, passwords);
            bool locked = false;
            if (!rnp_key_is_locked(certkey->key, &locked) && locked) {
                warn_msg("certification key %s is password-protected", fpr.c_str());
                return SOP_KEY_IS_PROTECTED;
            }
            certkeys.push_back(std::move(certkey));
        }
    }
    for (const auto &target_fpr : target_fprs) {
        RnpKey target;
        if (rnp_locate_key(ffi.get(), "fingerprint", target_fpr.c_str(), &target.key) ||
            !target.key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        bool target_owner_certifies = false;
        for (const auto &certkey : certkeys) {
            if (certkey_is_target_owner(certkey->key, target_fpr)) {
                target_owner_certifies = true;
                break;
            }
        }
        for (const auto &userid : userids) {
            rnp_uid_handle_t uid = NULL;
            err = find_target_uid(target.key, userid, uid);
            if (err != SOP_OK) {
                return err;
            }
            if (uid) {
                if (require_self_sig && !uid_has_valid_selfsig(target_fpr, uid)) {
                    rnp_uid_handle_destroy(uid);
                    warn_msg("certificate %s has no matching user id", target_fpr.c_str());
                    return SOP_CERT_USERID_NO_MATCH;
                }
            } else {
                /* Draft 17, section 5.3.1: a missing User ID may be added when
                 * the keyholder self-certifies its own certificate (even
                 * without --no-require-self-sig), or when --no-require-self-sig
                 * permits a certification without a self-signature. */
                if (require_self_sig && !target_owner_certifies) {
                    warn_msg("certificate %s has no matching user id", target_fpr.c_str());
                    return SOP_CERT_USERID_NO_MATCH;
                }
                err = add_target_uid(target.key, userid);
                if (err != SOP_OK) {
                    return err;
                }
                err = find_target_uid(target.key, userid, uid);
                if ((err != SOP_OK) || !uid) {
                    return SOP_UNSPECIFIED_FAILURE;
                }
            }
            for (const auto &certkey : certkeys) {
                err = certify_target_uid(certkey->key, uid);
                if (err != SOP_OK) {
                    rnp_uid_handle_destroy(uid);
                    return err;
                }
            }
            rnp_uid_handle_destroy(uid);
        }
    }
    RnpOutput out;
    if (rnp_output_to_stdout(&out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    for (const auto &target_fpr : target_fprs) {
        RnpKey target;
        if (rnp_locate_key(ffi.get(), "fingerprint", target_fpr.c_str(), &target.key) ||
            !target.key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        uint32_t flags = RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS;
        if (armor) {
            flags |= RNP_KEY_EXPORT_ARMORED;
        }
        if (rnp_key_export(target.key, out.out, flags)) {
            warn_msg("failed to export certificate %s", target_fpr.c_str());
            return SOP_UNSPECIFIED_FAILURE;
        }
    }
    if (rnp_output_finish(out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static int
change_key_password_component(rnp_key_handle_t                key,
                              const std::vector<std::string> &old_passwords,
                              bool                            has_new,
                              const std::string &             new_password)
{
    bool have_secret = false;
    if (rnp_key_have_secret(key, &have_secret) || !have_secret) {
        return SOP_OK;
    }
    if (!unprotect_key_with_passwords(key, old_passwords)) {
        return SOP_KEY_IS_PROTECTED;
    }
    if (has_new && rnp_key_protect(key, new_password.c_str(), NULL, NULL, NULL, 0)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static int
cmd_change_key_password(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err = parse_sop_command(
      "change-key-password", cli::SOP_CMD_CHANGE_KEY_PASSWORD, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    if (!positionals.empty()) {
        warn_msg("unexpected argument '%s'", positionals[0].c_str());
        return SOP_UNSUPPORTED_OPTION;
    }
    bool &                    armor = opts.armor;
    bool &                    has_new = opts.has_new_password;
    std::string &             new_password = opts.new_password;
    std::vector<std::string> &old_passwords = opts.old_passwords;
    std::vector<uint8_t>      blob;
    int                       err = read_stdin(blob);
    if (err != SOP_OK) {
        return err;
    }
    if (blob.empty()) {
        warn_msg("invalid KEYS input");
        return SOP_BAD_DATA;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    std::vector<std::string> fprs;
    err = import_keys(ffi.get(), blob, fprs);
    if (err != SOP_OK) {
        return err;
    }
    RnpOutput out;
    if (rnp_output_to_stdout(&out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    for (const auto &fpr : fprs) {
        RnpKey primary;
        if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &primary.key) ||
            !primary.key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        err = change_key_password_component(primary.key, old_passwords, has_new, new_password);
        if (err != SOP_OK) {
            debug_msg("failed to change password for key %s", fpr.c_str());
            return err;
        }
        size_t count = 0;
        if (!rnp_key_get_subkey_count(primary.key, &count)) {
            for (size_t i = 0; i < count; i++) {
                RnpKey sub;
                if (rnp_key_get_subkey_at(primary.key, i, &sub.key) || !sub.key) {
                    continue;
                }
                err =
                  change_key_password_component(sub.key, old_passwords, has_new, new_password);
                if (err != SOP_OK) {
                    debug_msg("failed to change password for subkey of %s", fpr.c_str());
                    return err;
                }
            }
        }
        uint32_t flags = RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS;
        if (armor) {
            flags |= RNP_KEY_EXPORT_ARMORED;
        }
        if (rnp_key_export(primary.key, out.out, flags)) {
            warn_msg("failed to export key %s", fpr.c_str());
            return SOP_UNSPECIFIED_FAILURE;
        }
    }
    if (rnp_output_finish(out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static int
cmd_update_key(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err =
      parse_sop_command("update-key", cli::SOP_CMD_UPDATE_KEY, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    if (!positionals.empty()) {
        warn_msg("unexpected argument '%s'", positionals[0].c_str());
        return SOP_UNSUPPORTED_OPTION;
    }
    bool &                    armor = opts.armor;
    bool &                    signing_only = opts.signing_only;
    bool &                    has_profile = opts.has_profile;
    std::string &             profile = opts.profile;
    std::vector<std::string> &key_passwords = opts.key_passwords;
    std::vector<std::string> &merge_certs = opts.merge_certs;

    const rnp::BuiltinProfileSpec *update_profile =
      rnp::find_builtin_profile_for("default", rnp::ProfileUsageUpdateKey);
    if (!update_profile) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (has_profile) {
        update_profile =
          rnp::find_builtin_profile_for(profile.c_str(), rnp::ProfileUsageUpdateKey);
        if (!update_profile) {
            warn_msg("unsupported profile '%s'", profile.c_str());
            return SOP_UNSUPPORTED_PROFILE;
        }
    }

    std::vector<uint8_t> blob;
    int                  err = read_stdin(blob);
    if (err != SOP_OK) {
        return err;
    }
    if (blob.empty()) {
        warn_msg("invalid KEYS input");
        return SOP_BAD_DATA;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (apply_profile_rules(ffi.get(), *update_profile) != SOP_OK) {
        return SOP_UNSPECIFIED_FAILURE;
    }

    std::vector<std::string> primary_fprs;
    err = import_keys(ffi.get(), blob, primary_fprs);
    if (err != SOP_OK) {
        return err;
    }
    for (size_t i = 0; (i < merge_certs.size()) && (err == SOP_OK); i++) {
        std::vector<uint8_t> certblob;
        err = read_input(merge_certs[i], certblob);
        if ((err == SOP_OK) && certblob.empty()) {
            warn_msg("invalid CERTS input");
            err = SOP_BAD_DATA;
        }
        if (err == SOP_OK) {
            err = import_certs(ffi.get(), certblob);
        }
    }
    if (err != SOP_OK) {
        return err;
    }

    RnpOutput out;
    if (rnp_output_to_memory(&out.out, 0)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    for (const auto &fpr : primary_fprs) {
        RnpKey primary;
        if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &primary.key) ||
            !primary.key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        bool have_secret = false;
        if (rnp_key_have_secret(primary.key, &have_secret) || !have_secret) {
            warn_msg("no secret key material found in KEYS input");
            return SOP_BAD_DATA;
        }
        int check = check_update_primary(primary.key);
        if (check != SOP_OK) {
            return check;
        }

        std::vector<std::unique_ptr<RnpKey>> subkeys;
        size_t                               subcount = 0;
        if (!rnp_key_get_subkey_count(primary.key, &subcount)) {
            for (size_t i = 0; i < subcount; i++) {
                std::unique_ptr<RnpKey> sub(new RnpKey());
                if (!rnp_key_get_subkey_at(primary.key, i, &sub->key) && sub->key) {
                    subkeys.push_back(std::move(sub));
                }
            }
        }

        bool primary_weak = key_sigs_have_weak_hash(primary.key, false, fpr) ||
                            uid_selfsigs_have_weak_hash(primary.key, fpr);
        bool primary_caps = key_sigs_need_capability_cleanup(primary.key, false, fpr) ||
                            uid_selfsigs_need_capability_cleanup(primary.key, fpr);
        uint32_t primary_new_exp = 0;
        bool     primary_exp = key_expiration_needs_renewal(primary.key, primary_new_exp);
        std::vector<bool>     sub_exp(subkeys.size(), false);
        std::vector<uint32_t> sub_new_exp(subkeys.size(), 0);
        std::vector<bool>     sub_weak(subkeys.size(), false);
        std::vector<bool>     sub_caps(subkeys.size(), false);
        bool                  any = primary_weak || primary_caps || primary_exp;
        for (size_t i = 0; i < subkeys.size(); i++) {
            sub_exp[i] = key_expiration_needs_renewal(subkeys[i]->key, sub_new_exp[i]);
            sub_weak[i] = key_sigs_have_weak_hash(subkeys[i]->key, true, fpr);
            sub_caps[i] = key_sigs_need_capability_cleanup(subkeys[i]->key, true, fpr);
            any = any || sub_exp[i] || sub_weak[i] || sub_caps[i];
        }

        if (any) {
            unlock_key_with_passwords(primary.key, key_passwords);
            for (const auto &sub : subkeys) {
                unlock_key_with_passwords(sub->key, key_passwords);
            }
            bool locked = false;
            if (!rnp_key_is_locked(primary.key, &locked) && locked) {
                warn_msg("key %s is password-protected", fpr.c_str());
                return SOP_KEY_IS_PROTECTED;
            }
            for (size_t i = 0; i < subkeys.size(); i++) {
                if (!sub_exp[i] && !sub_weak[i] && !sub_caps[i]) {
                    continue;
                }
                bool sub_locked = false;
                if (!rnp_key_is_locked(subkeys[i]->key, &sub_locked) && sub_locked) {
                    bool can_sign = false;
                    if (rnp_key_allows_usage(subkeys[i]->key, "sign", &can_sign)) {
                        can_sign = true;
                    }
                    if (can_sign) {
                        warn_msg("key %s is password-protected", fpr.c_str());
                        return SOP_KEY_IS_PROTECTED;
                    }
                }
            }
            if (primary_exp || primary_weak || primary_caps) {
                uint32_t val =
                  primary_exp ? primary_new_exp : key_current_expiration(primary.key);
                rnp_result_t ret = rnp_key_set_expiration(primary.key, val);
                if (ret) {
                    debug_msg(
                      "failed to update key %s: %s", fpr.c_str(), rnp_result_to_string(ret));
                    if (ret == RNP_ERROR_BAD_PASSWORD) {
                        return SOP_KEY_IS_PROTECTED;
                    }
                    return SOP_PRIMARY_KEY_BAD;
                }
            }
            for (size_t i = 0; i < subkeys.size(); i++) {
                if (!sub_exp[i] && !sub_weak[i] && !sub_caps[i]) {
                    continue;
                }
                uint32_t val =
                  sub_exp[i] ? sub_new_exp[i] : key_current_expiration(subkeys[i]->key);
                rnp_result_t ret = rnp_key_set_expiration(subkeys[i]->key, val);
                if (ret) {
                    debug_msg("failed to update subkey of %s: %s",
                              fpr.c_str(),
                              rnp_result_to_string(ret));
                    if (ret == RNP_ERROR_BAD_PASSWORD) {
                        return SOP_KEY_IS_PROTECTED;
                    }
                    return SOP_PRIMARY_KEY_BAD;
                }
            }
        }

        RnpKey signkey;
        if (rnp_key_get_default_key(primary.key, "sign", 0, &signkey.key) || !signkey.key) {
            warn_msg("key %s cannot be used for signing", fpr.c_str());
            return SOP_PRIMARY_KEY_BAD;
        }
        if (!signing_only && !certificate_has_encryption_usage(primary.key)) {
            warn_msg("key %s cannot be used for encryption", fpr.c_str());
            return SOP_PRIMARY_KEY_BAD;
        }

        uint32_t flags = RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS;
        if (armor) {
            flags |= RNP_KEY_EXPORT_ARMORED;
        }
        if (rnp_key_export(primary.key, out.out, flags)) {
            warn_msg("failed to export key %s", fpr.c_str());
            return SOP_UNSPECIFIED_FAILURE;
        }
    }
    std::vector<uint8_t> updated;
    if (!output_get_bytes(out.out, updated)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return write_stdout(updated);
}

static void
append_unique_fpr(std::vector<std::string> &fprs, const std::string &fpr)
{
    for (const auto &existing : fprs) {
        if (existing == fpr) {
            return;
        }
    }
    fprs.push_back(fpr);
}

static int
cmd_merge_certs(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err = parse_sop_command(
      "merge-certs", cli::SOP_CMD_MERGE_CERTS, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    bool &                    armor = opts.armor;
    std::vector<std::string> &cert_args = positionals;
    std::vector<uint8_t>      stdin_blob;
    int                       err = read_stdin(stdin_blob);
    if (err != SOP_OK) {
        return err;
    }
    if (stdin_blob.empty()) {
        warn_msg("invalid CERTS input");
        return SOP_BAD_DATA;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    std::vector<std::string> input_fprs;
    err = import_certs_fprs(ffi.get(), stdin_blob, input_fprs, false);
    if (err != SOP_OK) {
        return err;
    }
    std::vector<std::string> observed_fprs = input_fprs;
    for (const auto &arg : cert_args) {
        std::vector<uint8_t> blob;
        err = read_input(arg, blob);
        if (err != SOP_OK) {
            return err;
        }
        if (blob.empty()) {
            warn_msg("invalid CERTS input");
            return SOP_BAD_DATA;
        }
        std::vector<std::string> fprs;
        err = import_certs_fprs(ffi.get(), blob, fprs, false);
        if (err != SOP_OK) {
            return err;
        }
        for (const auto &fpr : fprs) {
            append_unique_fpr(observed_fprs, fpr);
        }
    }
    /* Draft 17, section 5.2.6: certificates forming an Identity Equivalence Set
     * with a standard input certificate are included on standard output. The
     * pairwise bindings are closed transitively over all observed certificates. */
    const size_t                         observed_count = observed_fprs.size();
    std::vector<std::unique_ptr<RnpKey>> observed_keys(observed_count);
    for (size_t i = 0; i < observed_count; i++) {
        observed_keys[i].reset(new RnpKey());
        if (rnp_locate_key(
              ffi.get(), "fingerprint", observed_fprs[i].c_str(), &observed_keys[i]->key) ||
            !observed_keys[i]->key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
    }
    std::vector<size_t> parent(observed_count);
    for (size_t i = 0; i < observed_count; i++) {
        parent[i] = i;
    }
    auto find_root = [&](size_t i) {
        size_t root = i;
        while (parent[root] != root) {
            root = parent[root];
        }
        while (parent[i] != i) {
            size_t next = parent[i];
            parent[i] = root;
            i = next;
        }
        return root;
    };
    for (size_t i = 0; i < observed_count; i++) {
        for (size_t j = i + 1; j < observed_count; j++) {
            bool equivalent = false;
            if (!rnp_key_is_identity_equivalent(
                  observed_keys[i]->key, observed_keys[j]->key, &equivalent) &&
                equivalent) {
                size_t ri = find_root(i);
                size_t rj = find_root(j);
                if (ri != rj) {
                    parent[ri] = rj;
                }
            }
        }
    }
    std::vector<bool> root_from_stdin(observed_count, false);
    for (size_t i = 0; i < input_fprs.size(); i++) {
        root_from_stdin[find_root(i)] = true;
    }
    RnpOutput out;
    if (rnp_output_to_stdout(&out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    for (size_t i = 0; i < observed_count; i++) {
        if (!root_from_stdin[find_root(i)]) {
            continue;
        }
        uint32_t flags = RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS;
        if (armor) {
            flags |= RNP_KEY_EXPORT_ARMORED;
        }
        if (rnp_key_export(observed_keys[i]->key, out.out, flags)) {
            warn_msg("failed to export certificate %s", observed_fprs[i].c_str());
            return SOP_UNSPECIFIED_FAILURE;
        }
    }
    if (rnp_output_finish(out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static int
cmd_verify(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err =
      parse_sop_command("verify", cli::SOP_CMD_VERIFY, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    uint64_t &                not_before = opts.not_before;
    uint64_t &                not_after = opts.not_after;
    bool &                    has_not_before = opts.has_not_before;
    bool &                    has_not_after = opts.has_not_after;
    bool &                    given_not_after = opts.given_not_after;
    std::vector<std::string> &receipt_key_args = opts.receipt_key_args;
    std::vector<std::string> &positional = positionals;
    /* SIGNATURES CERTS [CERTS...] */
    if (positional.empty()) {
        warn_msg("verify requires a SIGNATURES argument");
        return SOP_MISSING_ARG;
    }
    if (positional.size() < 2) {
        warn_msg("verify requires at least one CERTS argument");
        return SOP_MISSING_ARG;
    }
    if (opts.has_receipt) {
        if (receipt_key_args.empty()) {
            warn_msg("verify receipt requires --receipt-key");
            return SOP_MISSING_ARG;
        }
        int err = check_output_target(opts.receipt);
        if (err != SOP_OK) {
            return err;
        }
    }
    /* --not-after defaults to the current time */
    if (!given_not_after) {
        bool none = false;
        if (!parse_sop_date("now", none, not_after)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        has_not_after = true;
    }
    std::vector<std::string> cert_args(positional.begin() + 1, positional.end());
    std::vector<uint8_t>     sig_blob;
    int                      err = read_input(positional[0], sig_blob);
    if (err != SOP_OK) {
        return err;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    std::vector<std::vector<uint8_t>>    blobs;
    std::vector<std::unique_ptr<RnpFfi>> cert_ffis(cert_args.size());
    err = setup_cert_ffi(cert_args, ffi, blobs, cert_ffis);
    if (err != SOP_OK) {
        return err;
    }
    RnpInput data_in;
    RnpInput sig_in;
    if (sig_blob.empty()) {
        warn_msg("invalid SIGNATURES input");
        return SOP_BAD_DATA;
    }
    /* the DATA is read from standard input, and may be empty */
    if (rnp_input_from_stdin(&data_in.in) ||
        rnp_input_from_memory(&sig_in.in, sig_blob.data(), sig_blob.size(), true)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    rnp_op_verify_t op = NULL;
    if (rnp_op_verify_detached_create(&op, ffi.get(), data_in.in, sig_in.in)) {
        warn_msg("failed to initialize the verification operation");
        return SOP_BAD_DATA;
    }
    if (apply_resource_profile(op)) {
        rnp_op_verify_destroy(op);
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (opts.has_receipt && rnp_op_verify_set_receipt_operation(op, "verify")) {
        rnp_op_verify_destroy(op);
        return SOP_UNSPECIFIED_FAILURE;
    }
    int ret = rnp_op_verify_execute(op);
    if (ret == RNP_ERROR_RESOURCE_LIMIT) {
        rnp_op_verify_destroy(op);
        warn_msg("verification resource limit exceeded");
        return SOP_RESOURCE_LIMIT_EXCEEDED;
    }
    std::string receipt;
    if (opts.has_receipt) {
        err = get_verify_receipt(op, receipt);
    }
    std::vector<Verification> verifications;
    collect_verifications(
      op, ffi.get(), not_before, has_not_before, not_after, has_not_after, verifications);
    rnp_op_verify_destroy(op);
    if (opts.has_receipt && (err != SOP_OK)) {
        return err;
    }
    int receipt_err = SOP_OK;
    if (opts.has_receipt) {
        receipt_err = write_receipt(
          ffi.get(), opts.receipt, receipt, receipt_key_args, opts.key_passwords);
    }
    if (verifications.empty()) {
        report_no_signature();
        debug_msg("verification result: %s", rnp_result_to_string(ret));
        if (receipt_err != SOP_OK) {
            return receipt_err;
        }
        if ((ret != RNP_SUCCESS) && (ret != RNP_ERROR_SIGNATURE_INVALID)) {
            /* the input was not a verifiable signed message at all */
            return SOP_BAD_DATA;
        }
        return SOP_NO_SIGNATURE;
    }
    if (receipt_err != SOP_OK) {
        return receipt_err;
    }
    emit_verifications(verifications, cert_args, cert_ffis);
    return SOP_OK;
}

static int
cmd_inline_verify(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err = parse_sop_command(
      "inline-verify", cli::SOP_CMD_INLINE_VERIFY, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    uint64_t &                not_before = opts.not_before;
    uint64_t &                not_after = opts.not_after;
    bool &                    has_not_before = opts.has_not_before;
    bool &                    has_not_after = opts.has_not_after;
    bool &                    given_not_after = opts.given_not_after;
    std::string &             verifications_out = opts.verifications_out;
    bool &                    has_verifications_out = opts.has_verifications_out;
    std::vector<std::string> &receipt_key_args = opts.receipt_key_args;
    std::vector<std::string> &positional = positionals;
    if (positional.empty()) {
        warn_msg("inline-verify requires at least one CERTS argument");
        return SOP_MISSING_ARG;
    }
    if (has_verifications_out) {
        int err = check_output_target(verifications_out);
        if (err != SOP_OK) {
            return err;
        }
    }
    if (opts.has_receipt) {
        if (receipt_key_args.empty()) {
            warn_msg("inline-verify receipt requires --receipt-key");
            return SOP_MISSING_ARG;
        }
        int err = check_output_target(opts.receipt);
        if (err != SOP_OK) {
            return err;
        }
    }
    /* --not-after defaults to the current time */
    if (!given_not_after) {
        bool none = false;
        if (!parse_sop_date("now", none, not_after)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        has_not_after = true;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    std::vector<std::vector<uint8_t>>    blobs;
    std::vector<std::unique_ptr<RnpFfi>> cert_ffis(positional.size());
    int err = setup_cert_ffi(positional, ffi, blobs, cert_ffis);
    if (err != SOP_OK) {
        return err;
    }
    /* the INLINESIGNED message is streamed from standard input */
    RnpInput msg_in;
    if (rnp_input_from_stdin(&msg_in.in)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    RnpOutput out;
    if (rnp_output_to_memory(&out.out, 0)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    rnp_op_verify_t op = NULL;
    if (rnp_op_verify_create(&op, ffi.get(), msg_in.in, out.out)) {
        warn_msg("failed to initialize the verification operation");
        return SOP_BAD_DATA;
    }
    if (apply_resource_profile(op)) {
        rnp_op_verify_destroy(op);
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (opts.has_receipt && rnp_op_verify_set_receipt_operation(op, "verify")) {
        rnp_op_verify_destroy(op);
        return SOP_UNSPECIFIED_FAILURE;
    }
    int ret = rnp_op_verify_execute(op);
    if (ret == RNP_ERROR_RESOURCE_LIMIT) {
        rnp_op_verify_destroy(op);
        warn_msg("verification resource limit exceeded");
        return SOP_RESOURCE_LIMIT_EXCEEDED;
    }
    std::string receipt;
    if (opts.has_receipt) {
        err = get_verify_receipt(op, receipt);
    }
    std::vector<Verification> verifications;
    collect_verifications(
      op, ffi.get(), not_before, has_not_before, not_after, has_not_after, verifications);
    rnp_op_verify_destroy(op);
    if (opts.has_receipt && (err != SOP_OK)) {
        return err;
    }
    int receipt_err = SOP_OK;
    if (opts.has_receipt) {
        receipt_err = write_receipt(
          ffi.get(), opts.receipt, receipt, receipt_key_args, opts.key_passwords);
    }
    if (verifications.empty()) {
        report_no_signature();
        debug_msg("verification result: %s", rnp_result_to_string(ret));
        if (receipt_err != SOP_OK) {
            return receipt_err;
        }
        if ((ret != RNP_SUCCESS) && (ret != RNP_ERROR_SIGNATURE_INVALID)) {
            /* the input was not a verifiable inline-signed message at all */
            return SOP_BAD_DATA;
        }
        return SOP_NO_SIGNATURE;
    }
    if (receipt_err != SOP_OK) {
        return receipt_err;
    }
    if (has_verifications_out) {
        std::string text;
        for (const auto &ver : verifications) {
            text += verification_line(ver, positional, cert_ffis);
            text += "\n";
        }
        err = write_output(verifications_out, text);
        if (err != SOP_OK) {
            return err;
        }
    }
    /* emit the message body on standard output */
    uint8_t *body = NULL;
    size_t   body_len = 0;
    if (rnp_output_memory_get_buf(out.out, &body, &body_len, false)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (body_len && (fwrite(body, 1, body_len, stdout) != body_len)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    fflush(stdout);
    return SOP_OK;
}

static bool
key_is_persistent_symmetric(rnp_key_handle_t key)
{
    char *alg = NULL;
    if (rnp_key_get_alg(key, &alg) || !alg) {
        rnp_buffer_destroy(alg);
        return false;
    }
    bool is_psk = rnp::str_case_eq(alg, RNP_ALGNAME_PERSISTENT_SYMMETRIC);
    rnp_buffer_destroy(alg);
    return is_psk;
}

/* Validate the protection state of one secret key component for extract-cert.
 * With confirm enabled, the component must be password-protected and unlocked by
 * one of the supplied passwords; without it, report whether it is protected. */
static int
extract_cert_check_component(rnp_key_handle_t                key,
                             const std::string &             fpr,
                             const std::vector<std::string> &confirm_passwords,
                             bool &                          protected_key)
{
    protected_key = false;
    bool have_secret = false;
    if (rnp_key_have_secret(key, &have_secret) || !have_secret) {
        return SOP_OK;
    }
    if (rnp_key_is_protected(key, &protected_key)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (confirm_passwords.empty()) {
        return SOP_OK;
    }
    if (!protected_key) {
        warn_msg("secret key material for %s is not password-protected", fpr.c_str());
        return SOP_KEY_IS_NOT_PROTECTED;
    }
    if (!unlock_key_with_passwords(key, confirm_passwords)) {
        warn_msg("failed to unlock key %s with any supplied password", fpr.c_str());
        return SOP_KEY_IS_PROTECTED;
    }
    bool valid = false;
    if (rnp_key_validate_material(key, &valid) || !valid) {
        warn_msg("key material for %s is invalid or does not match its public key",
                 fpr.c_str());
        return SOP_BAD_DATA;
    }
    return SOP_OK;
}

static int
cmd_extract_cert(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err = parse_sop_command(
      "extract-cert", cli::SOP_CMD_EXTRACT_CERT, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    bool &                            armor = opts.armor;
    std::vector<std::string> &        confirm_passwords = opts.confirm_key_passwords;
    std::vector<std::string> &        positional = positionals;
    std::vector<std::vector<uint8_t>> blobs(positional.size());
    if (positional.empty()) {
        /* KEYS may be supplied on standard input */
        blobs.resize(1);
        if (!read_all(stdin, blobs[0])) {
            warn_msg("failed to read KEYS from standard input");
            return SOP_UNSPECIFIED_FAILURE;
        }
    } else {
        for (size_t i = 0; i < positional.size(); i++) {
            int err = read_input(positional[i], blobs[i]);
            if (err != SOP_OK) {
                return err;
            }
        }
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    RnpOutput out;
    if (rnp_output_to_memory(&out.out, 0)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    bool have_asymmetric_tsk = false;
    for (size_t i = 0; i < blobs.size(); i++) {
        if (blobs[i].empty()) {
            warn_msg("invalid KEYS input");
            return SOP_BAD_DATA;
        }
        std::vector<std::string> primary_fprs;
        int                      err = import_keys(ffi.get(), blobs[i], primary_fprs);
        if (err != SOP_OK) {
            return err;
        }
        for (const auto &fpr : primary_fprs) {
            RnpKey key;
            if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &key.key) || !key.key) {
                return SOP_UNSPECIFIED_FAILURE;
            }
            if (key_is_persistent_symmetric(key.key)) {
                /* Draft 17, section 5.2.4: no certificate is emitted for a
                 * Persistent Symmetric Key, but --confirm-key-password still
                 * applies to its secret-key packet. */
                if (!confirm_passwords.empty()) {
                    bool component_protected = false;
                    err = extract_cert_check_component(
                      key.key, fpr, confirm_passwords, component_protected);
                    if (err != SOP_OK) {
                        return err;
                    }
                }
                continue;
            }
            bool locked = false;
            bool component_protected = false;
            err = extract_cert_check_component(
              key.key, fpr, confirm_passwords, component_protected);
            if (err != SOP_OK) {
                return err;
            }
            locked = locked || component_protected;
            size_t subcount = 0;
            if (!rnp_key_get_subkey_count(key.key, &subcount)) {
                for (size_t j = 0; j < subcount; j++) {
                    RnpKey sub;
                    if (rnp_key_get_subkey_at(key.key, j, &sub.key) || !sub.key) {
                        continue;
                    }
                    err = extract_cert_check_component(
                      sub.key, fpr, confirm_passwords, component_protected);
                    if (err != SOP_OK) {
                        return err;
                    }
                    locked = locked || component_protected;
                }
            }
            if (confirm_passwords.empty() && locked) {
                warn_msg("key %s is locked; public key material was not verified with a "
                         "password",
                         fpr.c_str());
            }
            uint32_t flags = RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS;
            if (armor) {
                flags |= RNP_KEY_EXPORT_ARMORED;
            }
            if (rnp_key_export(key.key, out.out, flags)) {
                warn_msg("failed to export certificate for key %s", fpr.c_str());
                return SOP_UNSPECIFIED_FAILURE;
            }
            bool have_secret = false;
            if (!rnp_key_have_secret(key.key, &have_secret) && have_secret) {
                have_asymmetric_tsk = true;
            }
        }
    }
    if (!have_asymmetric_tsk) {
        /* Every Transferable Secret Key in KEYS is a Persistent Symmetric Key,
         * or KEYS held no secret key material (draft 17, section 5.2.4). */
        warn_msg("no asymmetric secret key material found in KEYS input");
        return SOP_BAD_DATA;
    }
    std::vector<uint8_t> exported;
    if (!output_get_bytes(out.out, exported)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return write_stdout(exported);
}

static int
cmd_validate_userid(int argc, char **argv)
{
    cli::SopOptions          opts;
    std::vector<std::string> positionals;
    int                      parse_err = parse_sop_command(
      "validate-userid", cli::SOP_CMD_VALIDATE_USERID, argc, argv, opts, positionals);
    if (parse_err != SOP_OK) {
        return parse_err;
    }
    bool &                    addr_spec_only = opts.addr_spec_only;
    bool &                    has_validate_at = opts.has_validate_at;
    bool &                    validate_at_none = opts.validate_at_none;
    uint64_t &                validate_at = opts.validate_at;
    std::vector<std::string> &positional = positionals;
    /* USERID CERTS [CERTS...] */
    if (positional.empty()) {
        warn_msg("validate-userid requires a USERID argument");
        return SOP_MISSING_ARG;
    }
    if (positional.size() < 2) {
        warn_msg("validate-userid requires at least one CERTS argument");
        return SOP_MISSING_ARG;
    }
    if (has_validate_at && validate_at_none) {
        warn_msg("invalid --validate-at value '-'");
        return SOP_BAD_DATA;
    }
    if (!has_validate_at) {
        bool none = false;
        if (!parse_sop_date("now", none, validate_at)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
    }

    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_set_timestamp(ffi.get(), validate_at)) {
        return SOP_UNSPECIFIED_FAILURE;
    }

    std::vector<std::string> authority_fprs;
    for (size_t i = 1; i < positional.size(); i++) {
        std::vector<uint8_t> blob;
        int                  err = read_input(positional[i], blob);
        if (err != SOP_OK) {
            return err;
        }
        std::vector<std::string> fprs;
        err = import_certs_fprs(ffi.get(), blob, fprs, true);
        if (err != SOP_OK) {
            return err;
        }
        for (const auto &fpr : fprs) {
            bool known = false;
            for (const auto &existing : authority_fprs) {
                if (existing == fpr) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                authority_fprs.push_back(fpr);
            }
        }
    }

    /* the certificates to validate are read from standard input */
    std::vector<uint8_t> stdin_blob;
    if (!read_all(stdin, stdin_blob)) {
        warn_msg("failed to read CERTS from standard input");
        return SOP_UNSPECIFIED_FAILURE;
    }
    std::vector<std::string> target_fprs;
    int err = import_certs_fprs(ffi.get(), stdin_blob, target_fprs, false);
    if (err != SOP_OK) {
        return err;
    }

    const std::string &                  userid = positional[0];
    std::vector<std::unique_ptr<RnpKey>> target_keys;
    std::vector<bool>                    matched;
    for (const auto &fpr : target_fprs) {
        auto key = std::unique_ptr<RnpKey>(new RnpKey());
        if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &key->key) || !key->key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        bool key_valid = false;
        bool uid_matched = false;
        if (!rnp_key_is_valid(key->key, &key_valid) && key_valid) {
            size_t uid_count = 0;
            if (rnp_key_get_uid_count(key->key, &uid_count)) {
                return SOP_UNSPECIFIED_FAILURE;
            }
            for (size_t ui = 0; (ui < uid_count) && !uid_matched; ui++) {
                rnp_uid_handle_t uid = NULL;
                if (rnp_key_get_uid_handle_at(key->key, ui, &uid) || !uid) {
                    continue;
                }
                uint32_t type = 0;
                if (!rnp_uid_get_type(uid, &type) && (type == RNP_USER_ID)) {
                    bool revoked = false;
                    bool uid_valid = false;
                    if ((!rnp_uid_is_revoked(uid, &revoked) && revoked) ||
                        rnp_uid_is_valid(uid, &uid_valid) || !uid_valid) {
                        rnp_uid_handle_destroy(uid);
                        continue;
                    }
                    void * data = NULL;
                    size_t size = 0;
                    if (!rnp_uid_get_data(uid, &data, &size)) {
                        std::string uid_str;
                        if (size && data) {
                            uid_str.assign((const char *) data, size);
                        }
                        bool uid_match = false;
                        if (!addr_spec_only) {
                            uid_match = (uid_str == userid);
                        } else {
                            std::string addr;
                            if (uid_addr_spec(uid_str, addr)) {
                                uid_match = (addr == userid);
                            }
                        }
                        size_t sig_count = 0;
                        if (uid_match && !rnp_uid_get_signature_count(uid, &sig_count)) {
                            for (size_t si = 0; (si < sig_count) && !uid_matched; si++) {
                                RnpSigHandle sig;
                                if (rnp_uid_get_signature_at(uid, si, &sig.sig)) {
                                    continue;
                                }
                                char *sigtype = NULL;
                                if (rnp_signature_get_type(sig.sig, &sigtype)) {
                                    continue;
                                }
                                bool is_cert = is_certification_type(sigtype);
                                rnp_buffer_destroy(sigtype);
                                if (!is_cert) {
                                    continue;
                                }
                                if (rnp_signature_is_valid(
                                      sig.sig, RNP_SIGNATURE_REVALIDATE) != RNP_SUCCESS) {
                                    continue;
                                }
                                if (signer_in_authorities(sig.sig, authority_fprs)) {
                                    uid_matched = true;
                                }
                            }
                        }
                    }
                    rnp_buffer_destroy(data);
                }
                rnp_uid_handle_destroy(uid);
            }
        }
        target_keys.push_back(std::move(key));
        matched.push_back(uid_matched);
    }
    const size_t        target_count = target_keys.size();
    std::vector<size_t> parent(target_count);
    for (size_t i = 0; i < target_count; i++) {
        parent[i] = i;
    }
    auto find_root = [&](size_t i) {
        size_t root = i;
        while (parent[root] != root) {
            root = parent[root];
        }
        while (parent[i] != i) {
            size_t next = parent[i];
            parent[i] = root;
            i = next;
        }
        return root;
    };
    for (size_t i = 0; i < target_count; i++) {
        for (size_t j = i + 1; j < target_count; j++) {
            bool equivalent = false;
            if (!rnp_key_is_identity_equivalent(
                  target_keys[i]->key, target_keys[j]->key, &equivalent) &&
                equivalent) {
                size_t ri = find_root(i);
                size_t rj = find_root(j);
                if (ri != rj) {
                    parent[ri] = rj;
                }
            }
        }
    }
    std::vector<bool> satisfied(target_count, false);
    for (size_t i = 0; i < target_count; i++) {
        if (!matched[i]) {
            continue;
        }
        size_t root = find_root(i);
        for (size_t j = 0; j < target_count; j++) {
            if (find_root(j) == root) {
                satisfied[j] = true;
            }
        }
    }
    for (size_t i = 0; i < target_count; i++) {
        if (!satisfied[i]) {
            warn_msg("certificate %s has no matching valid user id", target_fprs[i].c_str());
            return SOP_CERT_USERID_NO_MATCH;
        }
    }
    return SOP_OK;
}

/* ---------- main ---------- */

} // namespace rnpsop

static int
rnpsop_main(int argc, char **argv)
{
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stdin), _O_BINARY);
#endif
    using namespace rnpsop;
    if (argc < 2) {
        print_usage(stderr);
        return cli::map_exit_code(cli::App::Rnpsop, cli::CliStatus::NoArguments);
    }
    /* --debug is a universal option and may precede the subcommand. Move any
     * leading occurrences after the subcommand so the shared parser sees
     * them as options of that subcommand. */
    std::vector<char *> args;
    args.reserve(static_cast<size_t>(argc) + 1);
    int first = 1;
    while ((first < argc) && (strcmp(argv[first], "--debug") == 0)) {
        first++;
    }
    if (first >= argc) {
        print_usage(stderr);
        return cli::map_exit_code(cli::App::Rnpsop, cli::CliStatus::NoArguments);
    }
    if (first > 1) {
        args.push_back(argv[0]);
        args.push_back(argv[first]);
        for (int i = 1; i < first; i++) {
            args.push_back(argv[i]);
        }
        for (int i = first + 1; i < argc; i++) {
            args.push_back(argv[i]);
        }
        args.push_back(NULL);
        argc = static_cast<int>(args.size()) - 1;
        argv = args.data();
    }
    std::string sub = argv[1];
    if ((sub == "help") || (sub == "--help") || (sub == "-h")) {
        print_usage(stdout);
        return SOP_OK;
    }
    int res = cli::map_exit_code(cli::App::Rnpsop, cli::CliStatus::UnsupportedCommand);
    const cli::CommandSpec *cmd = cli::find_sop_command(sub);
    if (cmd) {
        switch (cmd->bit) {
        case cli::SOP_CMD_VERSION:
            res = cmd_version(argc, argv);
            break;
        case cli::SOP_CMD_LIST_PROFILES:
            res = cmd_list_profiles(argc, argv);
            break;
        case cli::SOP_CMD_VERIFY:
            res = cmd_verify(argc, argv);
            break;
        case cli::SOP_CMD_INLINE_VERIFY:
            res = cmd_inline_verify(argc, argv);
            break;
        case cli::SOP_CMD_VALIDATE_USERID:
            res = cmd_validate_userid(argc, argv);
            break;
        case cli::SOP_CMD_EXTRACT_CERT:
            res = cmd_extract_cert(argc, argv);
            break;
        case cli::SOP_CMD_ARMOR:
            res = cmd_armor(argc, argv);
            break;
        case cli::SOP_CMD_DEARMOR:
            res = cmd_dearmor(argc, argv);
            break;
        case cli::SOP_CMD_INLINE_DETACH:
            res = cmd_inline_detach(argc, argv);
            break;
        case cli::SOP_CMD_SIGN:
            res = cmd_sign(argc, argv);
            break;
        case cli::SOP_CMD_INLINE_SIGN:
            res = cmd_inline_sign(argc, argv);
            break;
        case cli::SOP_CMD_ENCRYPT:
            res = cmd_encrypt(argc, argv);
            break;
        case cli::SOP_CMD_DECRYPT:
            res = cmd_decrypt(argc, argv);
            break;
        case cli::SOP_CMD_GENERATE_KEY:
            res = cmd_generate_key(argc, argv);
            break;
        case cli::SOP_CMD_REVOKE_KEY:
            res = cmd_revoke_key(argc, argv);
            break;
        case cli::SOP_CMD_CERTIFY_USERID:
            res = cmd_certify_userid(argc, argv);
            break;
        case cli::SOP_CMD_MERGE_CERTS:
            res = cmd_merge_certs(argc, argv);
            break;
        case cli::SOP_CMD_CHANGE_KEY_PASSWORD:
            res = cmd_change_key_password(argc, argv);
            break;
        case cli::SOP_CMD_UPDATE_KEY:
            res = cmd_update_key(argc, argv);
            break;
        default:
            break;
        }
    } else {
        warn_msg("unsupported subcommand '%s'", argv[1]);
        print_usage(stderr);
    }
    if (res != SOP_OK) {
        fflush(stdout);
    }
    return res;
}

#ifndef _WIN32
int
main(int argc, char **argv)
{
    return rnpsop_main(argc, argv);
}
#else
/* Issue #2288: enter through wmain so the process receives UTF-16
 * arguments from the OS, then convert them to UTF-8 for the rest of
 * the CLI. MinGW builds also link with -municode (see CMakeLists). */
int
wmain(int argc, wchar_t *wargv[])
{
    win_console_utf8 console;
    try {
        std::vector<std::string> storage;
        storage.reserve(static_cast<size_t>(argc));
        for (int i = 0; i < argc; i++) {
            storage.push_back(wstr_to_utf8(wargv[i]));
        }
        std::vector<char *> argv_vec;
        argv_vec.reserve(static_cast<size_t>(argc) + 1);
        for (auto &s : storage) {
            argv_vec.push_back(&s[0]);
        }
        argv_vec.push_back(nullptr);
        return rnpsop_main(argc, argv_vec.data());
    } catch (std::exception &ex) {
        fprintf(stderr, "Error converting arguments ('%s')\n", ex.what());
        return rnpsop::SOP_UNSPECIFIED_FAILURE;
    }
}
#endif
