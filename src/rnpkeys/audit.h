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

#ifndef RNP_KEYS_AUDIT_H_
#define RNP_KEYS_AUDIT_H_

#include <cstdint>
#include <string>
#include <vector>
#include <rnp/rnp.h>

namespace rnp {
namespace audit {

/** Severity of a finding, ordered from least to most severe. */
enum class Severity { Clean = 0, Warning = 1, Failure = 2 };

const char *severity_name(Severity severity) noexcept;

/** One audit finding. `check` is a stable machine-readable identifier. */
struct Finding {
    std::string check;
    Severity    severity = Severity::Warning;
    std::string fingerprint; /* affected primary key or subkey */
    std::string message;
    std::string remediation;
};

/** Audit result for one primary key and all of its subkeys. */
struct KeyReport {
    std::string              fingerprint;
    std::string              keyid;
    std::vector<std::string> userids;
    uint32_t                 version = 0;
    std::string              algorithm;
    bool                     has_bits = false;
    uint32_t                 bits = 0;
    bool                     has_curve = false;
    std::string              curve;
    uint32_t                 creation = 0;
    uint32_t                 expiration = 0;
    uint32_t                 key_flags = 0;
    std::vector<Finding>     findings;

    Severity severity() const noexcept;
};

/** Audit result for a set of keys. */
struct Report {
    std::vector<KeyReport> keys;

    size_t   warnings() const noexcept;
    size_t   failures() const noexcept;
    Severity severity() const noexcept;
};

/** Evaluate one primary key and its subkeys against the active security profile.
 *
 * @param ffi FFI handle with the key loaded.
 * @param primary handle of the primary key (subkeys are enumerated through it).
 * @param now evaluation timestamp, used for expiration and operation checks.
 * @param report on success receives the audit result for the key.
 * @return true on success, false if the key could not be inspected.
 */
bool audit_key(rnp_ffi_t ffi, rnp_key_handle_t primary, uint64_t now, KeyReport &report);

/** Render the report as human-readable text. */
std::string render_text(const Report &report);

/** Render the report as a JSON document (schema in docs/keyring-audit-schema.json). */
std::string render_json(const Report &report);

/** Whether a critical subpacket of this wire type is handled (and therefore allowed
 *  to be critical in the hashed area). Notation data (20) is reported separately. */
bool critical_subpacket_handled(uint8_t raw_type) noexcept;

/** Whether the subpacket wire type is Notation Data (20). */
bool critical_subpacket_is_notation(uint8_t raw_type) noexcept;

} // namespace audit
} // namespace rnp

#endif
