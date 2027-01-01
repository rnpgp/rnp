/*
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

#include "passphrase_split.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "types.h"
#include "crypto/hash.hpp"
#include "crypto/mem.h"
#include "crypto/rng.h"
#include "crypto/s2k.h"
#include "crypto/symmetric.h"
#include "logging.h"
#include "str-utils.h"

namespace rnp {
namespace passphrase_split {

namespace {

/* Constant-time GF(2^8) arithmetic with the AES polynomial x^8+x^4+x^3+x+1
 * (0x11b).  No secret-dependent branches or table lookups are used. */
inline uint8_t
gf_mul(uint8_t a, uint8_t b) noexcept
{
    uint8_t p = 0;
    for (unsigned i = 0; i < 8; i++) {
        uint8_t mask = static_cast<uint8_t>(-static_cast<int>(b & 1u));
        p ^= static_cast<uint8_t>(a & mask);
        uint8_t hi = static_cast<uint8_t>(a & 0x80u);
        a = static_cast<uint8_t>(a << 1);
        a ^= static_cast<uint8_t>(0x1bu & static_cast<uint8_t>(-static_cast<int>(hi >> 7)));
        b = static_cast<uint8_t>(b >> 1);
    }
    return p;
}

inline uint8_t
gf_pow(uint8_t a, uint8_t e) noexcept
{
    uint8_t res = 1;
    for (unsigned i = 0; i < 8; i++) {
        res = gf_mul(res, res);
        uint8_t bit = static_cast<uint8_t>((e >> (7 - i)) & 1u);
        uint8_t mask = static_cast<uint8_t>(-static_cast<int>(bit));
        uint8_t prod = gf_mul(res, a);
        res = static_cast<uint8_t>((res & static_cast<uint8_t>(~mask)) | (prod & mask));
    }
    return res;
}

inline uint8_t
gf_inv(uint8_t a) noexcept
{
    /* a^254 = a^-1 for non-zero a in GF(256); for zero the result is ignored. */
    return gf_pow(a, 254);
}

uint8_t
poly_eval(const uint8_t *coeffs, size_t count, uint8_t x) noexcept
{
    uint8_t val = coeffs[count - 1];
    for (size_t k = count - 1; k > 0; k--) {
        val = static_cast<uint8_t>(gf_mul(val, x) ^ coeffs[k - 1]);
    }
    return val;
}

bool
ct_equal(const uint8_t *a, const uint8_t *b, size_t len) noexcept
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

SecureBytes
secure_buffer(size_t len)
{
    std::vector<uint8_t> tmp(len, 0);
    return SecureBytes(std::move(tmp));
}

std::string
to_hex(const uint8_t *data, size_t len)
{
    return bin_to_hex(data, len, HexFormat::Lowercase);
}

std::string
to_hex(const std::vector<uint8_t> &data)
{
    return to_hex(data.data(), data.size());
}

bool
from_hex(const std::string &hex, size_t expected_len, std::vector<uint8_t> &out)
{
    if (hex.size() != expected_len * 2) {
        return false;
    }
    for (char c : hex) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            return false;
        }
    }
    out = hex_to_bin(hex);
    return out.size() == expected_len;
}

bool
parse_uint(const std::string &str, size_t &out)
{
    if (str.empty() || (str.size() > 12)) {
        return false;
    }
    size_t val = 0;
    for (char c : str) {
        if ((c < '0') || (c > '9')) {
            return false;
        }
        val = val * 10 + static_cast<size_t>(c - '0');
    }
    out = val;
    return true;
}

/* Serialized header lines (between the BEGIN marker and the Share line). */
std::string
header_lines(uint8_t                     version,
             const std::vector<uint8_t> &identifier,
             size_t                      threshold,
             size_t                      shares,
             size_t                      index,
             bool                        encrypted,
             size_t                      iterations,
             const std::vector<uint8_t> &salt,
             const std::vector<uint8_t> &iv)
{
    std::string out;
    out += "Version: " + std::to_string(version) + "\n";
    out += "Identifier: " + to_hex(identifier) + "\n";
    out += "Threshold: " + std::to_string(threshold) + "\n";
    out += "Shares: " + std::to_string(shares) + "\n";
    out += "Index: " + std::to_string(index) + "\n";
    out += std::string("Encryption: ") + (encrypted ? "AES256-CFB" : "none") + "\n";
    if (encrypted) {
        out += "S2K-Hash: SHA256\n";
        out += "S2K-Iterations: " + std::to_string(iterations) + "\n";
        out += "S2K-Salt: " + to_hex(salt) + "\n";
        out += "IV: " + to_hex(iv) + "\n";
    }
    return out;
}

bool
compute_checksum(const std::string &   header,
                 const uint8_t *       payload,
                 size_t                payload_len,
                 std::vector<uint8_t> &out)
{
    auto hash = Hash::create(PGP_HASH_SHA256);
    if (!hash) {
        return false;
    }
    hash->add(MAGIC, strlen(MAGIC));
    hash->add("\n", 1);
    hash->add(header.data(), header.size());
    hash->add(payload, payload_len);
    out = hash->finish();
    return out.size() == CHECKSUM_SIZE;
}

bool
encrypt_payload(const std::string &         passphrase,
                const std::vector<uint8_t> &salt,
                const std::vector<uint8_t> &iv,
                size_t                      iterations,
                const uint8_t *             plaintext,
                size_t                      len,
                std::vector<uint8_t> &      ciphertext)
{
    pgp_s2k_t s2k = {};
    s2k.usage = PGP_S2KU_ENCRYPTED_AND_HASHED;
    s2k.specifier = PGP_S2KS_ITERATED_AND_SALTED;
    s2k.hash_alg = PGP_HASH_SHA256;
    s2k.iterations = static_cast<unsigned>(iterations);
    memcpy(s2k.salt, salt.data(), S2K_SALT_SIZE);

    secure_array<uint8_t, SHARE_KEY_SIZE> key{};
    if (!pgp_s2k_derive_key(
          &s2k, const_cast<char *>(passphrase.c_str()), key.data(), SHARE_KEY_SIZE)) {
        return false;
    }

    pgp_crypt_t crypt = {};
    if (!pgp_cipher_cfb_start(&crypt, PGP_SA_AES_256, key.data(), iv.data())) {
        return false;
    }
    ciphertext.resize(len);
    pgp_cipher_cfb_encrypt(&crypt, ciphertext.data(), plaintext, len);
    pgp_cipher_cfb_finish(&crypt);
    return true;
}

bool
decrypt_payload(const std::string &         passphrase,
                const std::vector<uint8_t> &salt,
                const std::vector<uint8_t> &iv,
                size_t                      iterations,
                const uint8_t *             ciphertext,
                size_t                      len,
                uint8_t *                   plaintext)
{
    pgp_s2k_t s2k = {};
    s2k.usage = PGP_S2KU_ENCRYPTED_AND_HASHED;
    s2k.specifier = PGP_S2KS_ITERATED_AND_SALTED;
    s2k.hash_alg = PGP_HASH_SHA256;
    s2k.iterations = static_cast<unsigned>(iterations);
    memcpy(s2k.salt, salt.data(), S2K_SALT_SIZE);

    secure_array<uint8_t, SHARE_KEY_SIZE> key{};
    if (!pgp_s2k_derive_key(
          &s2k, const_cast<char *>(passphrase.c_str()), key.data(), SHARE_KEY_SIZE)) {
        return false;
    }

    pgp_crypt_t crypt = {};
    if (!pgp_cipher_cfb_start(&crypt, PGP_SA_AES_256, key.data(), iv.data())) {
        return false;
    }
    pgp_cipher_cfb_decrypt(&crypt, plaintext, ciphertext, len);
    pgp_cipher_cfb_finish(&crypt);
    return true;
}

struct parsed_share {
    size_t               threshold = 0;
    size_t               shares = 0;
    size_t               index = 0;
    std::vector<uint8_t> identifier;
    SecureBytes          payload; /* 256-byte share payload */
    /* Header-parsed fields needed to decrypt and verify the payload. */
    bool                 encrypted = false;
    size_t               iterations = 0;
    std::vector<uint8_t> salt;
    std::vector<uint8_t> iv;
    SecureBytes          share_data;
    std::vector<uint8_t> checksum;
    std::string          header;
};

std::vector<std::string>
split_lines(const std::string &doc)
{
    std::vector<std::string> lines;
    size_t                   pos = 0;
    while (pos < doc.size()) {
        size_t      nl = doc.find('\n', pos);
        std::string line =
          (nl == std::string::npos) ? doc.substr(pos) : doc.substr(pos, nl - pos);
        if (!line.empty() && (line.back() == '\r')) {
            line.pop_back();
        }
        lines.push_back(std::move(line));
        if (nl == std::string::npos) {
            break;
        }
        pos = nl + 1;
    }
    while (!lines.empty() && lines.back().empty()) {
        lines.pop_back();
    }
    return lines;
}

/* Wipes a string's buffer when it goes out of scope. */
struct WipingString {
    std::string &value;
    ~WipingString()
    {
        if (!value.empty()) {
            secure_wipe(&value[0], value.size());
        }
    }
};

/* Wipes all lines of a parsed share document; the Share field is secret material. */
struct WipingLines {
    std::vector<std::string> &lines;
    ~WipingLines()
    {
        for (auto &line : lines) {
            if (!line.empty()) {
                secure_wipe(&line[0], line.size());
            }
        }
    }
};

rnp_result_t
parse_share_header(const std::string &doc, parsed_share &out)
{
    std::vector<std::string> lines = split_lines(doc);
    WipingLines              line_wiper{lines};
    if ((lines.size() < 3) || (lines.front() != DOC_BEGIN) || (lines.back() != DOC_END)) {
        return RNP_ERROR_BAD_FORMAT;
    }

    std::vector<uint8_t> identifier;
    std::vector<uint8_t> salt;
    std::vector<uint8_t> iv;
    std::vector<uint8_t> checksum;
    std::vector<uint8_t> share_data_hex;
    SecureBytes          share_data;
    std::string          encryption;
    size_t               version = 0;
    size_t               iterations = 0;
    bool                 have_version = false;
    bool                 have_identifier = false;
    bool                 have_threshold = false;
    bool                 have_shares = false;
    bool                 have_index = false;
    bool                 have_encryption = false;
    bool                 have_s2k_hash = false;
    bool                 have_iterations = false;
    bool                 have_salt = false;
    bool                 have_iv = false;
    bool                 have_share = false;
    bool                 have_checksum = false;

    for (size_t i = 1; i + 1 < lines.size(); i++) {
        const std::string &line = lines[i];
        size_t             sep = line.find(": ");
        if (sep == std::string::npos) {
            return RNP_ERROR_BAD_FORMAT;
        }
        std::string  key = line.substr(0, sep);
        std::string  val = line.substr(sep + 2);
        WipingString val_wiper{val};
        if (key == "Version") {
            if (have_version || !parse_uint(val, version)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_version = true;
        } else if (key == "Identifier") {
            if (have_identifier || !from_hex(val, IDENTIFIER_SIZE, identifier)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_identifier = true;
        } else if (key == "Threshold") {
            if (have_threshold || !parse_uint(val, out.threshold)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_threshold = true;
        } else if (key == "Shares") {
            if (have_shares || !parse_uint(val, out.shares)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_shares = true;
        } else if (key == "Index") {
            if (have_index || !parse_uint(val, out.index)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_index = true;
        } else if (key == "Encryption") {
            if (have_encryption) {
                return RNP_ERROR_BAD_FORMAT;
            }
            encryption = val;
            have_encryption = true;
        } else if (key == "S2K-Hash") {
            if (have_s2k_hash || (val != "SHA256")) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_s2k_hash = true;
        } else if (key == "S2K-Iterations") {
            if (have_iterations || !parse_uint(val, iterations)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_iterations = true;
        } else if (key == "S2K-Salt") {
            if (have_salt || !from_hex(val, S2K_SALT_SIZE, salt)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_salt = true;
        } else if (key == "IV") {
            if (have_iv || !from_hex(val, IV_SIZE, iv)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_iv = true;
        } else if (key == "Share") {
            if (have_share || !from_hex(val, PAYLOAD_SIZE, share_data_hex)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            /* move into secure storage immediately, wiping the plain vector */
            share_data = SecureBytes(std::move(share_data_hex));
            have_share = true;
        } else if (key == "Checksum") {
            if (have_checksum || !from_hex(val, CHECKSUM_SIZE, checksum)) {
                return RNP_ERROR_BAD_FORMAT;
            }
            have_checksum = true;
        } else {
            return RNP_ERROR_BAD_FORMAT;
        }
    }

    bool encrypted = false;
    if (have_encryption && (encryption == "AES256-CFB")) {
        encrypted = true;
    } else if (!have_encryption || (encryption != "none")) {
        return RNP_ERROR_BAD_FORMAT;
    }

    if (!have_version || !have_identifier || !have_threshold || !have_shares || !have_index ||
        !have_share || !have_checksum) {
        return RNP_ERROR_BAD_FORMAT;
    }
    if (encrypted) {
        if (!have_s2k_hash || !have_iterations || !have_salt || !have_iv) {
            return RNP_ERROR_BAD_FORMAT;
        }
    } else if (have_s2k_hash || have_iterations || have_salt || have_iv) {
        return RNP_ERROR_BAD_FORMAT;
    }

    if (version != 1) {
        return RNP_ERROR_BAD_FORMAT;
    }
    if ((out.threshold < MIN_THRESHOLD) || (out.threshold > MAX_THRESHOLD) ||
        (out.shares < MIN_SHARES) || (out.shares > MAX_SHARES) ||
        (out.threshold > out.shares) || (out.index < 1) || (out.index > out.shares)) {
        return RNP_ERROR_BAD_FORMAT;
    }
    if (encrypted &&
        ((iterations < MIN_KDF_ITERATIONS) || (iterations > MAX_KDF_ITERATIONS))) {
        return RNP_ERROR_BAD_FORMAT;
    }

    out.header = header_lines(static_cast<uint8_t>(version),
                              identifier,
                              out.threshold,
                              out.shares,
                              out.index,
                              encrypted,
                              iterations,
                              salt,
                              iv);
    out.identifier = std::move(identifier);
    out.encrypted = encrypted;
    out.iterations = iterations;
    out.salt = std::move(salt);
    out.iv = std::move(iv);
    out.checksum = std::move(checksum);
    out.share_data = std::move(share_data);
    return RNP_SUCCESS;
}

rnp_result_t
parse_share_payload(parsed_share &out, const std::string &passphrase, bool has_passphrase)
{
    SecureBytes payload;
    if (out.encrypted) {
        std::vector<uint8_t> zeros(PAYLOAD_SIZE, 0);
        payload = SecureBytes(std::move(zeros));
        if (!has_passphrase) {
            return RNP_ERROR_BAD_PASSWORD;
        }
        if (!decrypt_payload(passphrase,
                             out.salt,
                             out.iv,
                             out.iterations,
                             out.share_data.data(),
                             PAYLOAD_SIZE,
                             payload.data())) {
            return RNP_ERROR_BAD_PASSWORD;
        }
    } else {
        if (out.share_data.size() != PAYLOAD_SIZE) {
            return RNP_ERROR_BAD_FORMAT;
        }
        payload = std::move(out.share_data);
    }

    std::vector<uint8_t> expected;
    if (!compute_checksum(out.header, payload.data(), payload.size(), expected)) {
        return RNP_ERROR_GENERIC;
    }
    if (!ct_equal(expected.data(), out.checksum.data(), CHECKSUM_SIZE)) {
        /* A wrong passphrase produces a checksum mismatch, so report it as a bad
         * password for protected shares and as corruption for plain ones. */
        return out.encrypted ? RNP_ERROR_BAD_PASSWORD : RNP_ERROR_BAD_FORMAT;
    }
    out.payload = std::move(payload);
    return RNP_SUCCESS;
}

} // namespace

rnp_result_t
split(const std::string &             secret,
      size_t                          shares,
      size_t                          threshold,
      const std::vector<std::string> &share_passwords,
      std::vector<std::string> &      out_shares)
{
    if (secret.empty() || (secret.size() > MAX_SECRET_LEN)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if ((shares < MIN_SHARES) || (shares > MAX_SHARES) || (threshold < MIN_THRESHOLD) ||
        (threshold > shares) || (threshold > MAX_THRESHOLD)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!share_passwords.empty() && (share_passwords.size() != shares)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    for (const auto &pw : share_passwords) {
        if (pw.size() > MAX_SECRET_LEN) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
    }

    RNG rng;

    /* Build the fixed-size secret package: length octet, secret bytes, and
     * random padding up to PAYLOAD_SIZE. */
    SecureBytes payload = secure_buffer(PAYLOAD_SIZE);
    payload.data()[0] = static_cast<uint8_t>(secret.size());
    memcpy(payload.data() + 1, secret.data(), secret.size());
    if (secret.size() + 1 < PAYLOAD_SIZE) {
        rng.get(payload.data() + 1 + secret.size(), PAYLOAD_SIZE - 1 - secret.size());
    }

    /* Random set identifier and random polynomial coefficients. */
    std::vector<uint8_t> identifier(IDENTIFIER_SIZE);
    rng.get(identifier.data(), identifier.size());

    size_t      coeff_extra = threshold - 1;
    SecureBytes random_coeffs = secure_buffer(coeff_extra * PAYLOAD_SIZE);
    rng.get(random_coeffs.data(), random_coeffs.size());

    size_t rounded_iterations = pgp_s2k_round_iterations(DEFAULT_KDF_ITERATIONS);
    if ((rounded_iterations < MIN_KDF_ITERATIONS) ||
        (rounded_iterations > MAX_KDF_ITERATIONS)) {
        rounded_iterations = DEFAULT_KDF_ITERATIONS;
    }

    out_shares.clear();
    out_shares.reserve(shares);
    for (size_t share_idx = 1; share_idx <= shares; share_idx++) {
        uint8_t              x = static_cast<uint8_t>(share_idx);
        SecureBytes          share_payload = secure_buffer(PAYLOAD_SIZE);
        std::vector<uint8_t> coeffs(threshold);
        for (size_t pos = 0; pos < PAYLOAD_SIZE; pos++) {
            coeffs[0] = payload.data()[pos];
            for (size_t k = 1; k < threshold; k++) {
                coeffs[k] = random_coeffs.data()[(k - 1) * PAYLOAD_SIZE + pos];
            }
            share_payload.data()[pos] = poly_eval(coeffs.data(), coeffs.size(), x);
        }
        secure_wipe(coeffs.data(), coeffs.size());

        std::string passphrase;
        if (!share_passwords.empty()) {
            passphrase = share_passwords[share_idx - 1];
        }
        bool encrypted = !passphrase.empty();

        std::vector<uint8_t> salt;
        std::vector<uint8_t> iv;
        std::vector<uint8_t> stored(share_payload.data(), share_payload.data() + PAYLOAD_SIZE);
        if (encrypted) {
            salt.resize(S2K_SALT_SIZE);
            iv.resize(IV_SIZE);
            rng.get(salt.data(), salt.size());
            rng.get(iv.data(), iv.size());
            std::vector<uint8_t> ciphertext;
            if (!encrypt_payload(passphrase,
                                 salt,
                                 iv,
                                 rounded_iterations,
                                 share_payload.data(),
                                 PAYLOAD_SIZE,
                                 ciphertext)) {
                secure_wipe(&passphrase[0], passphrase.size());
                return RNP_ERROR_GENERIC;
            }
            stored = std::move(ciphertext);
            secure_wipe(&passphrase[0], passphrase.size());
        }

        std::string          hdr = header_lines(1,
                                       identifier,
                                       threshold,
                                       shares,
                                       share_idx,
                                       encrypted,
                                       rounded_iterations,
                                       salt,
                                       iv);
        std::vector<uint8_t> checksum;
        if (!compute_checksum(hdr, share_payload.data(), PAYLOAD_SIZE, checksum)) {
            return RNP_ERROR_GENERIC;
        }

        std::string doc;
        doc.reserve(hdr.size() + PAYLOAD_SIZE * 2 + CHECKSUM_SIZE * 2 + 128);
        doc += DOC_BEGIN;
        doc += '\n';
        doc += hdr;
        doc += "Share: " + to_hex(stored) + "\n";
        doc += "Checksum: " + to_hex(checksum) + "\n";
        doc += DOC_END;
        doc += '\n';
        out_shares.push_back(std::move(doc));
    }

    return RNP_SUCCESS;
}

rnp_result_t
reconstruct(const std::vector<std::string> &shares,
            const std::vector<std::string> &share_passwords,
            SecureBytes &                   out_secret)
{
    if (shares.empty() || (shares.size() > MAX_SHARES)) {
        return RNP_ERROR_BAD_PARAMETERS;
    }
    if (!share_passwords.empty() && (share_passwords.size() != shares.size())) {
        return RNP_ERROR_BAD_PARAMETERS;
    }

    std::vector<parsed_share> parsed(shares.size());
    auto                      parse_payload = [&](size_t i) -> rnp_result_t {
        std::string passphrase;
        bool        has_passphrase = false;
        if (!share_passwords.empty()) {
            passphrase = share_passwords[i];
            has_passphrase = !passphrase.empty();
        }
        WipingString passphrase_wiper{passphrase};
        return parse_share_payload(parsed[i], passphrase, has_passphrase);
    };

    /* Parse the first share header and reject impossible thresholds before any
     * KDF work is spent on share payloads. */
    rnp_result_t res = parse_share_header(shares[0], parsed[0]);
    if (res != RNP_SUCCESS) {
        return res;
    }
    const parsed_share &first = parsed[0];
    if (parsed.size() < first.threshold) {
        return RNP_ERROR_NOT_ENOUGH_DATA;
    }
    bool seen_index[MAX_SHARES + 1] = {};
    seen_index[first.index] = true;
    res = parse_payload(0);
    if (res != RNP_SUCCESS) {
        return res;
    }

    /* Validate each following header (set identity and duplicate index) before
     * spending KDF work on its payload. */
    for (size_t i = 1; i < parsed.size(); i++) {
        res = parse_share_header(shares[i], parsed[i]);
        if (res != RNP_SUCCESS) {
            return res;
        }
        if ((parsed[i].identifier != first.identifier) ||
            (parsed[i].threshold != first.threshold) || (parsed[i].shares != first.shares)) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        if (seen_index[parsed[i].index]) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        seen_index[parsed[i].index] = true;
        res = parse_payload(i);
        if (res != RNP_SUCCESS) {
            return res;
        }
    }

    std::vector<uint8_t> xs(parsed.size());
    for (size_t i = 0; i < parsed.size(); i++) {
        xs[i] = static_cast<uint8_t>(parsed[i].index);
    }

    /* Precompute Lagrange basis coefficients at x = 0. */
    std::vector<uint8_t> coeffs(parsed.size(), 0);
    for (size_t i = 0; i < parsed.size(); i++) {
        uint8_t num = 1;
        uint8_t den = 1;
        for (size_t j = 0; j < parsed.size(); j++) {
            if (i == j) {
                continue;
            }
            num = gf_mul(num, xs[j]);
            den = gf_mul(den, static_cast<uint8_t>(xs[i] ^ xs[j]));
        }
        coeffs[i] = gf_mul(num, gf_inv(den));
    }

    SecureBytes payload = secure_buffer(PAYLOAD_SIZE);
    for (size_t pos = 0; pos < PAYLOAD_SIZE; pos++) {
        uint8_t acc = 0;
        for (size_t i = 0; i < parsed.size(); i++) {
            acc ^= gf_mul(parsed[i].payload.data()[pos], coeffs[i]);
        }
        payload.data()[pos] = acc;
    }

    /* Wipe per-share payload copies once reconstruction is complete. */
    for (auto &share : parsed) {
        secure_wipe(share.payload.data(), share.payload.size());
    }
    secure_wipe(coeffs.data(), coeffs.size());

    size_t secret_len = payload.data()[0];
    if ((secret_len == 0) || (secret_len > MAX_SECRET_LEN)) {
        return RNP_ERROR_BAD_FORMAT;
    }
    out_secret = SecureBytes(payload.data() + 1, payload.data() + 1 + secret_len);
    return RNP_SUCCESS;
}

} // namespace passphrase_split
} // namespace rnp
