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
 *   rnpsop extract-cert [--no-armor] [--] [KEYS...]
 *   rnpsop armor
 *   rnpsop dearmor
 *   rnpsop inline-detach [--no-armor] --signatures-out=SIGNATURES
 *   rnpsop sign [--no-armor] [--micalg-out=MICALG]
 *               [--with-key-password=PASSWORD...] [--as={binary|text}] [--] KEYS [KEYS...]
 *   rnpsop inline-sign [--no-armor] [--with-key-password=PASSWORD...]
 *                      [--as={binary|text|clearsigned}] [--] KEYS [KEYS...]
 *   rnpsop encrypt [--as={binary|text}] [--no-armor] [--with-password=PASSWORD...]
 *                  [--sign-with=KEYS...] [--with-key-password=PASSWORD...]
 *                  [--profile=PROFILE] [--session-key-out=SESSIONKEY]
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
 *                     [--no-added-capabilities] [--with-key-password=PASSWORD...]
 *                     [--merge-certs=CERTS...]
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
#include <windows.h>
#else
#include <unistd.h>
#endif

#include <nlohmann/json.hpp>

#include "str-utils.h"
#include "crypto/alg_registry.h"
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
    SOP_UNSUPPORTED_SUBCOMMAND = 69,
    SOP_UNSUPPORTED_SPECIAL_PREFIX = 71,
    SOP_AMBIGUOUS_INPUT = 73,
    SOP_KEY_CANNOT_SIGN = 79,
    SOP_INCOMPATIBLE_OPTIONS = 83,
    SOP_UNSUPPORTED_PROFILE = 89,
    SOP_CERT_USERID_NO_MATCH = 107,
    SOP_KEY_CANNOT_CERTIFY = 109,
    SOP_PRIMARY_KEY_BAD = 103,
};

static const char *PROGRAM_NAME = "rnpsop";
/* highest version of the sopv interface which is covered completely */
static const char *SOPV_VERSION = "1.2";
static const char *SOP_SPEC = "~draft-dkg-openpgp-stateless-cli-16";

static bool g_debug = false;

static void
warn_msg(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "%s: ", PROGRAM_NAME);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static void
debug_msg(const char *fmt, ...)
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
    fprintf(
      fp,
      "Usage: %s <subcommand> [options]\n"
      "\n"
      "Stateless OpenPGP Command Line interface tool.\n"
      "\n"
      "Subcommands:\n"
      "  version [--extended|--backend|--sop-spec|--sopv]\n"
      "      Report version information.\n"
      "  list-profiles SUBCOMMAND\n"
      "      List the profiles supported by SUBCOMMAND.\n"
      "  verify [--not-before=DATE] [--not-after=DATE] [--] SIGNATURES CERTS [CERTS...]\n"
      "      Verify detached signatures over the DATA read from standard input.\n"
      "  inline-verify [--not-before=DATE] [--not-after=DATE]\n"
      "                [--verifications-out=VERIFICATIONS] [--] CERTS [CERTS...]\n"
      "      Verify an inline-signed message read from standard input and emit\n"
      "      the message body on standard output.\n"
      "  validate-userid [--addr-spec-only] [--validate-at=DATE] [--]\n"
      "                  USERID CERTS [CERTS...]\n"
      "      Validate that each standard input certificate has USERID bound by\n"
      "      a valid signature from one of the authority CERTS.\n"
      "  extract-cert [--no-armor] [--] [KEYS...]\n"
      "      Split Transferable Secret Keys into OpenPGP certificates.\n"
      "  armor\n"
      "      ASCII-armor an OpenPGP packet stream read from standard input.\n"
      "  dearmor\n"
      "      Remove ASCII armor from an OpenPGP stream read from standard input.\n"
      "  inline-detach [--no-armor] --signatures-out=SIGNATURES\n"
      "      Split an inline-signed message into its payload (on standard output)\n"
      "      and detached signature(s).\n"
      "  sign [--no-armor] [--micalg-out=MICALG]\n"
      "       [--with-key-password=PASSWORD...] [--as={binary|text}] [--] KEYS [KEYS...]\n"
      "      Create detached signatures over the DATA read from standard input.\n"
      "  inline-sign [--no-armor] [--with-key-password=PASSWORD...]\n"
      "              [--as={binary|text|clearsigned}] [--] KEYS [KEYS...]\n"
      "      Create an inline-signed message from the DATA read from standard input.\n"
      "  encrypt [--as={binary|text}] [--no-armor] [--with-password=PASSWORD...]\n"
      "          [--sign-with=KEYS...] [--with-key-password=PASSWORD...]\n"
      "          [--profile=PROFILE] [--session-key-out=SESSIONKEY]\n"
      "          [--for={storage|communications|any}] [--] [CERTS...]\n"
      "      Encrypt DATA read from standard input to certificates and/or passwords.\n"
      "  decrypt [--session-key-out=SESSIONKEY] [--with-session-key=SESSIONKEY...]\n"
      "          [--with-password=PASSWORD...] [--with-key-password=PASSWORD...]\n"
      "          [--verifications-out=VERIFICATIONS [--verify-with=CERTS...]\n"
      "           [--verify-not-before=DATE] [--verify-not-after=DATE]] [--] [KEYS...]\n"
      "      Decrypt CIPHERTEXT read from standard input.\n"
      "  generate-key [--no-armor] [--with-key-password=PASSWORD]\n"
      "               [--profile=PROFILE] [--signing-only] [--] [USERID...]\n"
      "      Generate a new OpenPGP key.\n"
      "  revoke-key [--no-armor] [--with-key-password=PASSWORD...]\n"
      "      Create revocation certificates for the standard input secret keys.\n"
      "  certify-userid [--no-armor] --userid=USERID [--userid=USERID...]\n"
      "                 [--with-key-password=PASSWORD...] [--no-require-self-sig]\n"
      "                 [--] KEYS [KEYS...]\n"
      "      Certify the requested User IDs of the standard input certificates.\n"
      "  merge-certs [--no-armor] [--] CERTS [CERTS...]\n"
      "      Merge certificates with the named certificates on standard input.\n"
      "  change-key-password [--no-armor] [--new-key-password=PASSWORD]\n"
      "                      [--old-key-password=PASSWORD...]\n"
      "      Change or remove the password of standard input secret keys.\n"
      "  update-key [--no-armor] [--signing-only] [--revoke-deprecated-keys]\n"
      "             [--no-added-capabilities] [--with-key-password=PASSWORD...]\n"
      "             [--merge-certs=CERTS...]\n"
      "      Refresh expiration dates and upgrade weak self-signature hashes of\n"
      "      standard input secret keys.\n"
      "\n"
      "DATE is an ISO-8601 timestamp, `now`, or `-` for no limit.\n"
      "Indirect inputs may use the @ENV:NAME and @FD:NUMBER designators, and\n"
      "indirect outputs may use the @FD:NUMBER designator.\n",
      PROGRAM_NAME);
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
    if (file_exists(arg)) {
        warn_msg("output file '%s' already exists", arg.c_str());
        return SOP_OUTPUT_EXISTS;
    }
    FILE *fp = fopen(arg.c_str(), "wb");
    if (!fp) {
        warn_msg("cannot open output file '%s'", arg.c_str());
        return SOP_UNSPECIFIED_FAILURE;
    }
    bool res = (fwrite(data.data(), 1, data.size(), fp) == data.size());
    if (fclose(fp) != 0) {
        res = false;
    }
    return res ? SOP_OK : SOP_UNSPECIFIED_FAILURE;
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

static std::string
json_escape(const std::string &s)
{
    std::string res = "\"";
    for (char c : s) {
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
            if ((unsigned char) c < 0x20) {
                char buf[8];
                snprintf(buf, sizeof(buf), "\\u%04x", (unsigned char) c);
                res += buf;
            } else {
                res += c;
            }
            break;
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

/* Check that the data is a well-formed OpenPGP packet stream. */
static bool
validate_openpgp_stream(const std::vector<uint8_t> &blob)
{
    if (blob.empty()) {
        return false;
    }
    RnpInput in;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true)) {
        return false;
    }
    RnpOutput out;
    if (rnp_output_to_null(&out.out)) {
        return false;
    }
    return !rnp_dump_packets_to_output(in.in, out.out, 0);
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
 * Import OpenPGP material into the FFI key store. Fails with SOP_BAD_DATA
 * if the material cannot be parsed or if it contains secret key material
 * (a KEYS object where CERTS are expected, section 7.2 of the draft).
 */
static int
import_certs(rnp_ffi_t ffi, const std::vector<uint8_t> &blob)
{
    RnpInput in;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    size_t sec_before = 0, sec_after = 0;
    if (rnp_get_secret_key_count(ffi, &sec_before)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_import_keys(
          ffi, in.in, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, NULL)) {
        debug_msg("failed to import OpenPGP certificates");
        return SOP_BAD_DATA;
    }
    if (rnp_get_secret_key_count(ffi, &sec_after)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (sec_after > sec_before) {
        warn_msg("certificate input contains secret key material");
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
    RnpInput in;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    size_t sec_before = 0, sec_after = 0;
    if (rnp_get_secret_key_count(ffi, &sec_before)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    char *results = NULL;
    if (rnp_import_keys(
          ffi, in.in, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, &results)) {
        rnp_buffer_destroy(results);
        warn_msg("failed to import OpenPGP certificates");
        return SOP_BAD_DATA;
    }
    if (rnp_get_secret_key_count(ffi, &sec_after)) {
        rnp_buffer_destroy(results);
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (sec_after > sec_before) {
        rnp_buffer_destroy(results);
        warn_msg("certificate input contains secret key material");
        return SOP_BAD_DATA;
    }
    if (!results) {
        return SOP_BAD_DATA;
    }
    int err = SOP_OK;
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
 * Import Transferable Secret Keys (or certificates) for
 * extract-cert. Returns the list of primary key fingerprints
 * found in the imported material.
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
        bool have_keys = false, have_secret = false;
        try {
            auto parsed = nlohmann::json::parse(results);
            if (parsed.is_object() && parsed.contains("keys") && parsed["keys"].is_array()) {
                for (const auto &item : parsed["keys"]) {
                    if (!item.is_object() || !item.contains("fingerprint") ||
                        !item["fingerprint"].is_string()) {
                        continue;
                    }
                    have_keys = true;
                    if (item.contains("secret") && item["secret"].is_string() &&
                        item["secret"].get<std::string>() != "none") {
                        have_secret = true;
                    }
                    std::string fpr = item["fingerprint"].get<std::string>();
                    RnpKey      key;
                    if (rnp_locate_key(ffi, "fingerprint", fpr.c_str(), &key.key)) {
                        continue;
                    }
                    bool is_sub = false;
                    if (!key.key || rnp_key_is_sub(key.key, &is_sub) || is_sub) {
                        /* skip subkeys : their public packets are exported
                         * together with the primary key */
                        continue;
                    }
                    primary_fprs.push_back(fpr);
                }
            }
        } catch (const std::exception &e) {
            warn_msg("failed to parse import results: %s", e.what());
            rnp_buffer_destroy(results);
            return SOP_UNSPECIFIED_FAILURE;
        }
        rnp_buffer_destroy(results);
        if (!have_keys || !have_secret) {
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

/*
 * Walk the signatures of a finished verification operation, keeping the
 * ones which satisfy the requirements of section 13.1 of the draft:
 * valid, made by a known signing-capable key, of type 0x00 or 0x01, and
 * created within the requested time window.
 */
static void
collect_verifications(rnp_op_verify_t            op,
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
        RnpKey key;
        if (rnp_op_verify_signature_get_key(sig, &key.key)) {
            continue;
        }
        char *fpr = NULL;
        if (!key.key || rnp_key_get_fprint(key.key, &fpr) || !fpr) {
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

/* Match the long option optname in arg, with either --opt=value or --opt value.
 * Returns 1 if matched (value is set), 0 if the option does not match, and
 * -1 if the option matched but its value is missing. */
static int
option_value(
  int argc, char **argv, int &idx, const char *arg, const char *optname, std::string &value)
{
    size_t optlen = strlen(optname);
    if (strncmp(arg, optname, optlen) != 0) {
        return 0;
    }
    if (arg[optlen] == '=') {
        value = arg + optlen + 1;
        return 1;
    }
    if (arg[optlen] != '\0') {
        return 0;
    }
    idx++;
    if (idx >= argc) {
        warn_msg("option %s requires a value", optname);
        return -1;
    }
    value = argv[idx];
    return 1;
}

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

static int
add_recipient_from_cert(rnp_op_encrypt_t   op,
                        rnp_ffi_t          ffi,
                        rnp_key_handle_t   primary,
                        const std::string &for_mode,
                        const std::string &cert_fpr)
{
    uint32_t want = KEY_FLAGS_ENCRYPT;
    if (for_mode == "communications") {
        want = KEY_FLAGS_COMMS;
    } else if (for_mode == "storage") {
        want = KEY_FLAGS_STORAGE;
    }

    bool saw_unsupported = false;
    bool saw_disallowed = false;
    bool supported = false;
    if (key_encryption_capable(primary, want, supported)) {
        if (supported) {
            if (!encryption_key_allowed(ffi, primary)) {
                saw_disallowed = true;
            } else {
                rnp_result_t ret = rnp_op_encrypt_add_recipient(op, primary);
                if (!ret) {
                    return SOP_OK;
                }
                if ((ret == RNP_ERROR_NO_SUITABLE_KEY) ||
                    (ret == RNP_ERROR_DEPRECATED_ALGORITHM)) {
                    if (ret == RNP_ERROR_DEPRECATED_ALGORITHM) {
                        saw_disallowed = true;
                    } else {
                        return SOP_CERT_CANNOT_ENCRYPT;
                    }
                } else {
                    return SOP_UNSPECIFIED_FAILURE;
                }
            }
        } else {
            saw_unsupported = true;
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
            if (!sub_supported) {
                saw_unsupported = true;
                continue;
            }
            if (!encryption_key_allowed(ffi, sub.key)) {
                saw_disallowed = true;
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
        RnpKey sub;
        if (rnp_key_get_subkey_at(primary, best_idx, &sub.key) || !sub.key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        rnp_result_t ret = rnp_op_encrypt_add_recipient(op, sub.key);
        if (!ret) {
            return SOP_OK;
        }
        if (ret == RNP_ERROR_DEPRECATED_ALGORITHM) {
            warn_msg("certificate %s requires an encryption algorithm disabled by the active "
                     "profile",
                     cert_fpr.c_str());
            return SOP_CERT_CANNOT_ENCRYPT;
        }
        if (ret == RNP_ERROR_NO_SUITABLE_KEY) {
            return SOP_CERT_CANNOT_ENCRYPT;
        }
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (saw_disallowed) {
        warn_msg("certificate %s requires an encryption algorithm disabled by the active "
                 "profile",
                 cert_fpr.c_str());
        return SOP_CERT_CANNOT_ENCRYPT;
    }
    if (saw_unsupported) {
        warn_msg("certificate %s requires an unsupported encryption algorithm",
                 cert_fpr.c_str());
        return SOP_UNSUPPORTED_ASYMMETRIC_ALGO;
    }
    warn_msg("certificate %s is not encryption-capable for --for=%s",
             cert_fpr.c_str(),
             for_mode.c_str());
    return SOP_CERT_CANNOT_ENCRYPT;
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

static bool
key_sigs_have_weak_hash(rnp_key_handle_t key, bool subkey, const std::string &primary_fpr)
{
    size_t count = 0;
    if (rnp_key_get_signature_count(key, &count)) {
        return false;
    }
    uint32_t latest = 0;
    bool     latest_weak = false;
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
            latest_weak = signature_hash_is_weak(sig.sig);
        }
    }
    return latest_weak;
}

static bool
uid_selfsigs_have_weak_hash(rnp_key_handle_t primary, const std::string &primary_fpr)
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
        bool     latest_weak = false;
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
                    latest_weak = signature_hash_is_weak(sig.sig);
                }
            }
        }
        rnp_uid_handle_destroy(uid);
        if (latest_weak) {
            return true;
        }
    }
    return false;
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

/* ---------- subcommands ---------- */

static int
cmd_version(int argc, char **argv)
{
    bool extended = false, backend = false, sopspec = false, sopv = false;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--extended") {
            extended = true;
        } else if (arg == "--backend") {
            backend = true;
        } else if (arg == "--sop-spec") {
            sopspec = true;
        } else if (arg == "--sopv") {
            sopv = true;
        } else if (arg == "--debug") {
            g_debug = true;
        } else {
            warn_msg("unsupported option '%s'", argv[i]);
            return SOP_UNSUPPORTED_OPTION;
        }
    }
    int flags = (int) extended + (int) backend + (int) sopspec + (int) sopv;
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
    return (sub == "version") || (sub == "list-profiles") || (sub == "verify") ||
           (sub == "inline-verify") || (sub == "validate-userid") || (sub == "extract-cert") ||
           (sub == "armor") || (sub == "dearmor") || (sub == "inline-detach") ||
           (sub == "sign") || (sub == "inline-sign") || (sub == "encrypt") ||
           (sub == "decrypt") || (sub == "generate-key") || (sub == "revoke-key") ||
           (sub == "certify-userid") || (sub == "merge-certs") ||
           (sub == "change-key-password") || (sub == "update-key");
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
    return profile_alg_supported(profile->generate_primary) &&
           profile_alg_supported(profile->generate_subkey);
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
    /* skip the universal --debug option */
    int first = 2;
    while ((first < argc) && (strcmp(argv[first], "--debug") == 0)) {
        first++;
    }
    if (first >= argc) {
        warn_msg("list-profiles requires a subcommand argument");
        return SOP_MISSING_ARG;
    }
    if ((first + 1) < argc) {
        warn_msg("unsupported option '%s'", argv[first + 1]);
        return SOP_UNSUPPORTED_OPTION;
    }
    std::string sub = argv[first];
    if (!is_known_subcommand(sub)) {
        warn_msg("unsupported subcommand '%s'", argv[first]);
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
    /* the other rnpsop subcommands do not accept a --profile option */
    warn_msg("subcommand '%s' does not accept a --profile option", argv[first]);
    return SOP_UNSUPPORTED_PROFILE;
}

static int
parse_time_window(int       argc,
                  char **   argv,
                  int &     idx,
                  uint64_t &not_before,
                  bool &    has_not_before,
                  bool &    given_not_before,
                  uint64_t &not_after,
                  bool &    has_not_after,
                  bool &    given_not_after)
{
    std::string value;
    bool        is_none = false;
    int         res = option_value(argc, argv, idx, argv[idx], "--not-before", value);
    if (res == 0) {
        res = option_value(argc, argv, idx, argv[idx], "--not-after", value);
        if (res == 0) {
            return 0; /* not our option */
        }
        if (res == -1) {
            return SOP_MISSING_ARG;
        }
        if (!parse_sop_date(value, is_none, not_after)) {
            warn_msg("invalid --not-after value '%s'", value.c_str());
            return SOP_BAD_DATA;
        }
        given_not_after = true;
        has_not_after = !is_none;
        return -1; /* consumed */
    }
    if (res == -1) {
        return SOP_MISSING_ARG;
    }
    if (!parse_sop_date(value, is_none, not_before)) {
        warn_msg("invalid --not-before value '%s'", value.c_str());
        return SOP_BAD_DATA;
    }
    given_not_before = true;
    has_not_before = !is_none;
    return -1; /* consumed */
}

static int
setup_cert_ffi(const std::vector<std::string> &      cert_args,
               RnpFfi &                              ffi,
               std::vector<std::vector<uint8_t>> &   blobs,
               std::vector<std::unique_ptr<RnpFfi>> &cert_ffis)
{
    blobs.resize(cert_args.size());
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
        err = import_certs(cert_ffis[i]->get(), blobs[i]);
        if (err != SOP_OK) {
            return err;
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
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--debug") == 0) {
            g_debug = true;
            continue;
        }
        if (argv[i][0] == '-') {
            warn_msg("unsupported option '%s'", argv[i]);
        } else {
            warn_msg("unexpected argument '%s'", argv[i]);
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
        if (!validate_openpgp_stream(bin)) {
            warn_msg("invalid OpenPGP data");
            return SOP_BAD_DATA;
        }
        return write_stdout(blob);
    }
    if (!validate_openpgp_stream(blob)) {
        warn_msg("invalid OpenPGP data");
        return SOP_BAD_DATA;
    }
    RnpInput  in;
    RnpOutput out;
    if (rnp_input_from_memory(&in.in, blob.data(), blob.size(), true) ||
        rnp_output_to_memory(&out.out, 0)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (rnp_enarmor(in.in, out.out, NULL)) {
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
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--debug") == 0) {
            g_debug = true;
            continue;
        }
        if (argv[i][0] == '-') {
            warn_msg("unsupported option '%s'", argv[i]);
        } else {
            warn_msg("unexpected argument '%s'", argv[i]);
        }
        return SOP_UNSUPPORTED_OPTION;
    }
    std::vector<uint8_t> blob;
    int                  err = read_stdin(blob);
    if (err != SOP_OK) {
        return err;
    }
    if (!starts_with_armor_header(blob) || is_cleartext_signed(blob)) {
        if (!validate_openpgp_stream(blob)) {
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
    if (!validate_openpgp_stream(bin)) {
        warn_msg("invalid OpenPGP data");
        return SOP_BAD_DATA;
    }
    return write_stdout(bin);
}

static int
cmd_inline_detach(int argc, char **argv)
{
    bool        armor = true;
    bool        dashdash = false;
    bool        has_sigout = false;
    std::string sigout;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            std::string value;
            int         res = option_value(argc, argv, i, argv[i], "--signatures-out", value);
            if (res == 1) {
                sigout = value;
                has_sigout = true;
                continue;
            }
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        warn_msg("unexpected argument '%s'", argv[i]);
        return SOP_UNSUPPORTED_OPTION;
    }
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
    int    ret = rnp_op_verify_execute(op);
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
    bool                     armor = true;
    bool                     dashdash = false;
    bool                     has_micalg = false;
    std::string              micalg_out;
    std::string              as = "binary";
    std::vector<std::string> key_args;
    std::vector<std::string> passwords;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            std::string value;
            int         res = option_value(argc, argv, i, argv[i], "--micalg-out", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                micalg_out = value;
                has_micalg = true;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--with-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                int err = read_password_option(value, passwords);
                if (err != SOP_OK) {
                    return err;
                }
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--as", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                if ((value != "binary") && (value != "text")) {
                    warn_msg("invalid --as value '%s'", value.c_str());
                    return SOP_BAD_DATA;
                }
                as = value;
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        key_args.push_back(arg);
    }
    if (key_args.empty()) {
        warn_msg("sign requires at least one KEYS argument");
        return SOP_MISSING_ARG;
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
    if (rnp_output_finish(out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (has_micalg) {
        err = write_output(micalg_out, "pgp-sha256");
        if (err != SOP_OK) {
            return err;
        }
    }
    return SOP_OK;
}

static int
cmd_inline_sign(int argc, char **argv)
{
    bool                     armor = true;
    bool                     dashdash = false;
    std::string              as = "binary";
    std::vector<std::string> key_args;
    std::vector<std::string> passwords;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            std::string value;
            int res = option_value(argc, argv, i, argv[i], "--with-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                int err = read_password_option(value, passwords);
                if (err != SOP_OK) {
                    return err;
                }
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--as", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                if ((value != "binary") && (value != "text") && (value != "clearsigned")) {
                    warn_msg("invalid --as value '%s'", value.c_str());
                    return SOP_BAD_DATA;
                }
                as = value;
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        key_args.push_back(arg);
    }
    if (key_args.empty()) {
        warn_msg("inline-sign requires at least one KEYS argument");
        return SOP_MISSING_ARG;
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
    if (rnp_output_finish(out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    return SOP_OK;
}

static int
cmd_encrypt(int argc, char **argv)
{
    bool                     armor = true;
    bool                     dashdash = false;
    bool                     has_password = false;
    bool                     has_profile = false;
    bool                     has_session_key_out = false;
    bool                     has_for = false;
    std::string              as = "binary";
    std::string              profile;
    std::string              for_mode = "any";
    std::string              session_key_out;
    std::vector<std::string> skesk_passwords;
    std::vector<std::string> key_passwords;
    std::vector<std::string> sign_args;
    std::vector<std::string> cert_args;

    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            std::string value;
            int         res = option_value(argc, argv, i, argv[i], "--as", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                if ((value != "binary") && (value != "text")) {
                    warn_msg("invalid --as value '%s'", value.c_str());
                    return SOP_BAD_DATA;
                }
                as = value;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--with-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                std::string pw;
                int         err = read_encrypt_password_option(value, pw);
                if (err != SOP_OK) {
                    return err;
                }
                skesk_passwords.push_back(pw);
                has_password = true;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--with-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                std::string pw;
                int         err = read_encrypt_password_option(value, pw);
                if (err != SOP_OK) {
                    return err;
                }
                key_passwords.push_back(pw);
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--sign-with", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                sign_args.push_back(value);
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--profile", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                profile = value;
                has_profile = true;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--session-key-out", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                session_key_out = value;
                has_session_key_out = true;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--for", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                if ((value != "storage") && (value != "communications") && (value != "any")) {
                    warn_msg("invalid --for value '%s'", value.c_str());
                    return SOP_BAD_DATA;
                }
                for_mode = value;
                has_for = true;
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        cert_args.push_back(arg);
    }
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
    if (cert_args.empty() && !has_password) {
        warn_msg("encrypt requires CERTS or --with-password");
        return SOP_MISSING_ARG;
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
    if (encrypt_profile && ((encrypt_profile->id == rnp::BuiltinProfile::Rfc4880) ||
                            (encrypt_profile->id == rnp::BuiltinProfile::LibrePgp))) {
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
        if (!fips_enabled &&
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
            RnpKey primary;
            if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &primary.key) ||
                !primary.key) {
                rnp_op_encrypt_destroy(op);
                return SOP_UNSPECIFIED_FAILURE;
            }
            err = add_recipient_from_cert(op, ffi.get(), primary.key, for_mode, fpr);
            if (err != SOP_OK) {
                rnp_op_encrypt_destroy(op);
                return err;
            }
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
    if (!cert_args.empty() && skesk_passwords.empty()) {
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
    return write_stdout(ciphertext);
}

static int
cmd_decrypt(int argc, char **argv)
{
    bool                     dashdash = false;
    bool                     has_session_key_out = false;
    bool                     has_verifications_out = false;
    bool                     has_verify_not_before = false;
    bool                     has_verify_not_after = false;
    bool                     given_verify_not_before = false;
    bool                     given_verify_not_after = false;
    std::string              session_key_out;
    std::string              verifications_out;
    uint64_t                 verify_not_before = 0;
    uint64_t                 verify_not_after = 0;
    std::vector<std::string> session_key_args;
    std::vector<std::string> skesk_passwords;
    std::vector<std::string> key_passwords;
    std::vector<std::string> verify_args;
    std::vector<std::string> key_args;

    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            std::string value;
            int         res = option_value(argc, argv, i, argv[i], "--session-key-out", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                session_key_out = value;
                has_session_key_out = true;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--with-session-key", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                session_key_args.push_back(value);
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--with-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                int err = read_password_option(value, skesk_passwords);
                if (err != SOP_OK) {
                    return err;
                }
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--with-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                int err = read_password_option(value, key_passwords);
                if (err != SOP_OK) {
                    return err;
                }
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--verifications-out", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                verifications_out = value;
                has_verifications_out = true;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--verify-out", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                warn_msg("--verify-out is deprecated, use --verifications-out");
                verifications_out = value;
                has_verifications_out = true;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--verify-with", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                verify_args.push_back(value);
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--verify-not-before", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                bool is_none = false;
                if (!parse_sop_date(value, is_none, verify_not_before)) {
                    warn_msg("invalid --verify-not-before value '%s'", value.c_str());
                    return SOP_BAD_DATA;
                }
                given_verify_not_before = true;
                has_verify_not_before = !is_none;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--verify-not-after", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                bool is_none = false;
                if (!parse_sop_date(value, is_none, verify_not_after)) {
                    warn_msg("invalid --verify-not-after value '%s'", value.c_str());
                    return SOP_BAD_DATA;
                }
                given_verify_not_after = true;
                has_verify_not_after = !is_none;
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        key_args.push_back(arg);
    }

    bool want_verify = has_verifications_out || !verify_args.empty() ||
                       given_verify_not_before || given_verify_not_after;
    if (want_verify && (!has_verifications_out || verify_args.empty())) {
        warn_msg("signature verification requires both --verifications-out and "
                 "--verify-with");
        return SOP_INCOMPLETE_VERIFICATION;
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
        if (rnp_op_verify_set_flags(op, RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT)) {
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
        if (last_res == RNP_SUCCESS) {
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
    const char *      primary_alg = profile.generate_primary;
    const char *      subkey_alg = profile.generate_subkey;
    rnp_op_generate_t op = NULL;
    rnp_op_generate_t subop = NULL;
    int               err = SOP_UNSPECIFIED_FAILURE;

    if (rnp_op_generate_create(&op, ffi, primary_alg) ||
        (profile.generate_primary_bits &&
         rnp_op_generate_set_bits(op, profile.generate_primary_bits)) ||
        (profile.generate_v6 && rnp_op_generate_set_v6_key(op)) ||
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
    for (size_t i = 1; i < userids.size(); i++) {
        if (rnp_key_add_uid(primary.key,
                            userids[i].c_str(),
                            NULL,
                            0,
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

static int
cmd_generate_key(int argc, char **argv)
{
    bool                     armor = true;
    bool                     signing_only = false;
    bool                     dashdash = false;
    bool                     has_password = false;
    bool                     has_profile = false;
    std::string              password;
    std::string              profile;
    std::vector<std::string> userids;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            if (arg == "--signing-only") {
                signing_only = true;
                continue;
            }
            std::string value;
            int         res = option_value(argc, argv, i, argv[i], "--profile", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                profile = value;
                has_profile = true;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--with-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                std::vector<uint8_t> blob;
                int                  err = read_input(value, blob);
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
                    password.assign((const char *) blob.data(), blob.size());
                } catch (const std::exception &e) {
                    warn_msg("failed to buffer password: %s", e.what());
                    return SOP_UNSPECIFIED_FAILURE;
                }
                has_password = true;
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        userids.push_back(arg);
    }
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
    if (userids.empty() && gen_profile->generate_requires_userid) {
        warn_msg("generate-key requires at least one USERID");
        return SOP_BAD_DATA;
    }
    RnpFfi ffi;
    if (!ffi.ok()) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    if (apply_profile_rules(ffi.get(), *gen_profile) != SOP_OK) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    RnpKey primary;
    if (!gen_profile->generate_v6) {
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
    bool                     armor = true;
    bool                     dashdash = false;
    std::vector<std::string> passwords;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            std::string value;
            int res = option_value(argc, argv, i, argv[i], "--with-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                int err = read_password_option(value, passwords);
                if (err != SOP_OK) {
                    return err;
                }
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        warn_msg("unexpected argument '%s'", argv[i]);
        return SOP_UNSUPPORTED_OPTION;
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

static int
certify_uid_for_target(rnp_key_handle_t   target,
                       const std::string &target_fpr,
                       rnp_key_handle_t   certkey,
                       const std::string &userid,
                       bool               require_self_sig)
{
    size_t count = 0;
    if (rnp_key_get_uid_count(target, &count)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    for (size_t idx = 0; idx < count; idx++) {
        rnp_uid_handle_t uid = NULL;
        if (rnp_key_get_uid_handle_at(target, idx, &uid) || !uid) {
            continue;
        }
        uint32_t type = 0;
        if (rnp_uid_get_type(uid, &type) || (type != RNP_USER_ID)) {
            rnp_uid_handle_destroy(uid);
            continue;
        }
        void * data = NULL;
        size_t size = 0;
        if (rnp_uid_get_data(uid, &data, &size) || !data) {
            rnp_uid_handle_destroy(uid);
            continue;
        }
        bool match = (size == userid.size()) && !memcmp(data, userid.data(), size);
        rnp_buffer_destroy(data);
        if (!match) {
            rnp_uid_handle_destroy(uid);
            continue;
        }
        if (require_self_sig && !uid_has_valid_selfsig(target_fpr, uid)) {
            rnp_uid_handle_destroy(uid);
            return SOP_CERT_USERID_NO_MATCH;
        }
        RnpSigHandle sig;
        if (rnp_key_certification_create(certkey, uid, NULL, &sig.sig) || !sig.sig) {
            rnp_uid_handle_destroy(uid);
            return SOP_KEY_CANNOT_CERTIFY;
        }
        rnp_result_t ret = rnp_key_signature_sign(sig.sig);
        rnp_uid_handle_destroy(uid);
        if (ret) {
            debug_msg("failed to sign certification: %s", rnp_result_to_string(ret));
            if (ret == RNP_ERROR_BAD_PASSWORD) {
                return SOP_KEY_IS_PROTECTED;
            }
            return SOP_KEY_CANNOT_CERTIFY;
        }
        return SOP_OK;
    }
    warn_msg("certificate %s has no matching user id", target_fpr.c_str());
    return SOP_CERT_USERID_NO_MATCH;
}

static int
cmd_certify_userid(int argc, char **argv)
{
    bool                     armor = true;
    bool                     dashdash = false;
    bool                     require_self_sig = true;
    std::vector<std::string> userids;
    std::vector<std::string> key_args;
    std::vector<std::string> passwords;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            if (arg == "--no-require-self-sig") {
                require_self_sig = false;
                continue;
            }
            std::string value;
            int         res = option_value(argc, argv, i, argv[i], "--userid", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                userids.push_back(value);
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--with-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                int err = read_password_option(value, passwords);
                if (err != SOP_OK) {
                    return err;
                }
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        key_args.push_back(arg);
    }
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
        for (const auto &certkey : certkeys) {
            for (const auto &uid : userids) {
                err = certify_uid_for_target(
                  target.key, target_fpr, certkey->key, uid, require_self_sig);
                if (err != SOP_OK) {
                    return err;
                }
            }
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
    bool                     armor = true;
    bool                     dashdash = false;
    bool                     has_new = false;
    std::string              new_password;
    std::vector<std::string> old_passwords;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            std::string value;
            int res = option_value(argc, argv, i, argv[i], "--new-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                int err = read_indirect_value(value, new_password);
                if (err != SOP_OK) {
                    return err;
                }
                has_new = true;
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--old-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                int err = read_password_option(value, old_passwords);
                if (err != SOP_OK) {
                    return err;
                }
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        warn_msg("unexpected argument '%s'", argv[i]);
        return SOP_UNSUPPORTED_OPTION;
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
    bool                     armor = true;
    bool                     signing_only = false;
    bool                     dashdash = false;
    std::vector<std::string> key_passwords;
    std::vector<std::string> merge_certs;

    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            if (arg == "--signing-only") {
                signing_only = true;
                continue;
            }
            if (arg == "--revoke-deprecated-keys") {
                continue;
            }
            if (arg == "--no-added-capabilities") {
                continue;
            }
            std::string value;
            int res = option_value(argc, argv, i, argv[i], "--with-key-password", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                int err = read_password_option(value, key_passwords);
                if (err != SOP_OK) {
                    return err;
                }
                continue;
            }
            res = option_value(argc, argv, i, argv[i], "--merge-certs", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                merge_certs.push_back(value);
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        warn_msg("unexpected argument '%s'", argv[i]);
        return SOP_UNSUPPORTED_OPTION;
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
        uint32_t primary_new_exp = 0;
        bool     primary_exp = key_expiration_needs_renewal(primary.key, primary_new_exp);
        std::vector<bool>     sub_exp(subkeys.size(), false);
        std::vector<uint32_t> sub_new_exp(subkeys.size(), 0);
        std::vector<bool>     sub_weak(subkeys.size(), false);
        bool                  any = primary_weak || primary_exp;
        for (size_t i = 0; i < subkeys.size(); i++) {
            sub_exp[i] = key_expiration_needs_renewal(subkeys[i]->key, sub_new_exp[i]);
            sub_weak[i] = key_sigs_have_weak_hash(subkeys[i]->key, true, fpr);
            any = any || sub_exp[i] || sub_weak[i];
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
                if (!sub_exp[i] && !sub_weak[i]) {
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
            if (primary_exp || primary_weak) {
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
                if (!sub_exp[i] && !sub_weak[i]) {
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

static int
cmd_merge_certs(int argc, char **argv)
{
    bool                     armor = true;
    bool                     dashdash = false;
    std::vector<std::string> cert_args;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        cert_args.push_back(arg);
    }
    std::vector<uint8_t> stdin_blob;
    int                  err = read_stdin(stdin_blob);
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
    }
    RnpOutput out;
    if (rnp_output_to_stdout(&out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
    for (const auto &fpr : input_fprs) {
        RnpKey key;
        if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &key.key) || !key.key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        uint32_t flags = RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS;
        if (armor) {
            flags |= RNP_KEY_EXPORT_ARMORED;
        }
        if (rnp_key_export(key.key, out.out, flags)) {
            warn_msg("failed to export certificate %s", fpr.c_str());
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
    uint64_t                 not_before = 0, not_after = 0;
    bool                     has_not_before = false, has_not_after = false;
    bool                     given_not_before = false, given_not_after = false;
    bool                     dashdash = false;
    std::vector<std::string> positional;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            int res = parse_time_window(argc,
                                        argv,
                                        i,
                                        not_before,
                                        has_not_before,
                                        given_not_before,
                                        not_after,
                                        has_not_after,
                                        given_not_after);
            if (res == -1) {
                continue;
            }
            if (res != 0) {
                return res;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        positional.push_back(arg);
    }
    /* SIGNATURES CERTS [CERTS...] */
    if (positional.empty()) {
        warn_msg("verify requires a SIGNATURES argument");
        return SOP_MISSING_ARG;
    }
    if (positional.size() < 2) {
        warn_msg("verify requires at least one CERTS argument");
        return SOP_MISSING_ARG;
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
    int                       ret = rnp_op_verify_execute(op);
    std::vector<Verification> verifications;
    collect_verifications(
      op, not_before, has_not_before, not_after, has_not_after, verifications);
    rnp_op_verify_destroy(op);
    if (verifications.empty()) {
        report_no_signature();
        debug_msg("verification result: %s", rnp_result_to_string(ret));
        if ((ret != RNP_SUCCESS) && (ret != RNP_ERROR_SIGNATURE_INVALID)) {
            /* the input was not a verifiable signed message at all */
            return SOP_BAD_DATA;
        }
        return SOP_NO_SIGNATURE;
    }
    emit_verifications(verifications, cert_args, cert_ffis);
    return SOP_OK;
}

static int
cmd_inline_verify(int argc, char **argv)
{
    uint64_t                 not_before = 0, not_after = 0;
    bool                     has_not_before = false, has_not_after = false;
    bool                     given_not_before = false, given_not_after = false;
    bool                     dashdash = false;
    std::string              verifications_out;
    bool                     has_verifications_out = false;
    std::vector<std::string> positional;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            int res = parse_time_window(argc,
                                        argv,
                                        i,
                                        not_before,
                                        has_not_before,
                                        given_not_before,
                                        not_after,
                                        has_not_after,
                                        given_not_after);
            if (res == -1) {
                continue;
            }
            if (res != 0) {
                return res;
            }
            std::string value;
            res = option_value(argc, argv, i, argv[i], "--verifications-out", value);
            if (res == 1) {
                verifications_out = value;
                has_verifications_out = true;
                continue;
            }
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        positional.push_back(arg);
    }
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
    int                       ret = rnp_op_verify_execute(op);
    std::vector<Verification> verifications;
    collect_verifications(
      op, not_before, has_not_before, not_after, has_not_after, verifications);
    rnp_op_verify_destroy(op);
    if (verifications.empty()) {
        report_no_signature();
        debug_msg("verification result: %s", rnp_result_to_string(ret));
        if ((ret != RNP_SUCCESS) && (ret != RNP_ERROR_SIGNATURE_INVALID)) {
            /* the input was not a verifiable inline-signed message at all */
            return SOP_BAD_DATA;
        }
        return SOP_NO_SIGNATURE;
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

static int
cmd_extract_cert(int argc, char **argv)
{
    bool                     armor = true;
    bool                     dashdash = false;
    std::vector<std::string> positional;
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--no-armor") {
                armor = false;
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        positional.push_back(arg);
    }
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
    if (rnp_output_to_stdout(&out.out)) {
        return SOP_UNSPECIFIED_FAILURE;
    }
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
            uint32_t flags = RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS;
            if (armor) {
                flags |= RNP_KEY_EXPORT_ARMORED;
            }
            if (rnp_key_export(key.key, out.out, flags)) {
                warn_msg("failed to export certificate for key %s", fpr.c_str());
                return SOP_UNSPECIFIED_FAILURE;
            }
        }
    }
    return SOP_OK;
}

static int
cmd_validate_userid(int argc, char **argv)
{
    bool                     addr_spec_only = false;
    bool                     dashdash = false;
    bool                     has_validate_at = false;
    bool                     validate_at_none = false;
    uint64_t                 validate_at = 0;
    std::vector<std::string> positional;

    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (!dashdash) {
            if (arg == "--") {
                dashdash = true;
                continue;
            }
            if (arg == "--debug") {
                g_debug = true;
                continue;
            }
            if (arg == "--addr-spec-only") {
                addr_spec_only = true;
                continue;
            }
            std::string value;
            int         res = option_value(argc, argv, i, argv[i], "--validate-at", value);
            if (res == -1) {
                return SOP_MISSING_ARG;
            }
            if (res == 1) {
                if (!parse_sop_date(value, validate_at_none, validate_at)) {
                    warn_msg("invalid --validate-at value '%s'", value.c_str());
                    return SOP_BAD_DATA;
                }
                has_validate_at = true;
                continue;
            }
            if (arg.compare(0, 2, "--") == 0) {
                warn_msg("unsupported option '%s'", argv[i]);
                return SOP_UNSUPPORTED_OPTION;
            }
        }
        positional.push_back(arg);
    }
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

    const std::string &userid = positional[0];
    for (const auto &fpr : target_fprs) {
        RnpKey key;
        if (rnp_locate_key(ffi.get(), "fingerprint", fpr.c_str(), &key.key) || !key.key) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        bool key_valid = false;
        if (rnp_key_is_valid(key.key, &key_valid) || !key_valid) {
            warn_msg("certificate %s is not valid", fpr.c_str());
            return SOP_CERT_USERID_NO_MATCH;
        }
        bool   matched = false;
        size_t uid_count = 0;
        if (rnp_key_get_uid_count(key.key, &uid_count)) {
            return SOP_UNSPECIFIED_FAILURE;
        }
        for (size_t ui = 0; (ui < uid_count) && !matched; ui++) {
            rnp_uid_handle_t uid = NULL;
            if (rnp_key_get_uid_handle_at(key.key, ui, &uid) || !uid) {
                continue;
            }
            uint32_t type = 0;
            if (!rnp_uid_get_type(uid, &type) && (type == RNP_USER_ID)) {
                bool revoked = false;
                if (!rnp_uid_is_revoked(uid, &revoked) && revoked) {
                    rnp_uid_handle_destroy(uid);
                    continue;
                }
                void * data = NULL;
                size_t size = 0;
                if (!rnp_uid_get_data(uid, &data, &size) && data) {
                    bool uid_match = false;
                    if (!addr_spec_only) {
                        uid_match =
                          (size == userid.size()) && !memcmp(data, userid.data(), size);
                    } else {
                        std::string uid_str((const char *) data, size);
                        std::string addr;
                        if (uid_addr_spec(uid_str, addr)) {
                            uid_match = (addr == userid);
                        }
                    }
                    rnp_buffer_destroy(data);
                    size_t sig_count = 0;
                    if (uid_match && !rnp_uid_get_signature_count(uid, &sig_count)) {
                        for (size_t si = 0; (si < sig_count) && !matched; si++) {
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
                            if (rnp_signature_is_valid(sig.sig, RNP_SIGNATURE_REVALIDATE) !=
                                RNP_SUCCESS) {
                                continue;
                            }
                            if (signer_in_authorities(sig.sig, authority_fprs)) {
                                matched = true;
                            }
                        }
                    }
                }
            }
            rnp_uid_handle_destroy(uid);
        }
        if (!matched) {
            warn_msg("certificate %s has no matching valid user id", fpr.c_str());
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
        return SOP_MISSING_ARG;
    }
    std::string sub = argv[1];
    if ((sub == "help") || (sub == "--help") || (sub == "-h")) {
        print_usage(stdout);
        return SOP_OK;
    }
    int res = SOP_UNSUPPORTED_SUBCOMMAND;
    if (sub == "version") {
        res = cmd_version(argc, argv);
    } else if (sub == "list-profiles") {
        res = cmd_list_profiles(argc, argv);
    } else if (sub == "verify") {
        res = cmd_verify(argc, argv);
    } else if (sub == "inline-verify") {
        res = cmd_inline_verify(argc, argv);
    } else if (sub == "extract-cert") {
        res = cmd_extract_cert(argc, argv);
    } else if (sub == "validate-userid") {
        res = cmd_validate_userid(argc, argv);
    } else if (sub == "armor") {
        res = cmd_armor(argc, argv);
    } else if (sub == "dearmor") {
        res = cmd_dearmor(argc, argv);
    } else if (sub == "inline-detach") {
        res = cmd_inline_detach(argc, argv);
    } else if (sub == "sign") {
        res = cmd_sign(argc, argv);
    } else if (sub == "inline-sign") {
        res = cmd_inline_sign(argc, argv);
    } else if (sub == "encrypt") {
        res = cmd_encrypt(argc, argv);
    } else if (sub == "decrypt") {
        res = cmd_decrypt(argc, argv);
    } else if (sub == "generate-key") {
        res = cmd_generate_key(argc, argv);
    } else if (sub == "revoke-key") {
        res = cmd_revoke_key(argc, argv);
    } else if (sub == "certify-userid") {
        res = cmd_certify_userid(argc, argv);
    } else if (sub == "merge-certs") {
        res = cmd_merge_certs(argc, argv);
    } else if (sub == "change-key-password") {
        res = cmd_change_key_password(argc, argv);
    } else if (sub == "update-key") {
        res = cmd_update_key(argc, argv);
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
