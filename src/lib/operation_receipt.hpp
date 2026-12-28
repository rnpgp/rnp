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
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef RNP_OPERATION_RECEIPT_HPP_
#define RNP_OPERATION_RECEIPT_HPP_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "crypto/hash.hpp"
#include "librepgp/stream-common.h"

namespace rnp {

/** Streaming SHA-256 accumulator and byte counter for operation receipts. */
class Digest {
  private:
    std::unique_ptr<Hash> hash_;
    uint64_t              bytes_{0};
    bool                  finished_{false};

  public:
    Digest();
    Digest(const Digest &) = delete;
    Digest &operator=(const Digest &) = delete;

    void reset();
    void add(const void *buf, size_t len);
    void finish();

    uint64_t
    bytes() const noexcept
    {
        return bytes_;
    }
    const std::string &
    sha256() const noexcept
    {
        return sha256_;
    }

  private:
    std::string sha256_;
};

/** Operation receipt payload recorded by the FFI operations. */
struct OperationReceipt {
    std::string              operation;
    std::string              mode;
    std::string              algorithm;
    std::string              hash;
    std::string              aead;
    std::vector<std::string> key_fingerprints;
    std::string              policy_profile;
    uint64_t                 started{0};
    uint64_t                 finished{0};
    std::string              input_sha256;
    uint64_t                 input_size{0};
    std::string              output_sha256;
    uint64_t                 output_size{0};
    bool                     has_source{false};
    std::string              source_sha256;
    uint64_t                 source_size{0};
    std::string              status{"success"};
    std::string              failure_reason;

    void
    reset()
    {
        *this = OperationReceipt();
    }

    /** Return the canonical JSON encoding of this receipt.
     *
     *  The encoding is UTF-8, compact (no insignificant whitespace), with
     *  object keys in lexicographic order and no trailing newline, so it is
     *  deterministic for a given set of field values. */
    std::string canonical_json() const;
};

/** Borrowed stream wrapper which hashes every byte read through it.
 *
 *  The wrapped source keeps its own lifetime and is not closed by this
 *  wrapper. The wrapper owns only its own cache and parameter block. */
class DigestSource {
  public:
    DigestSource() = default;
    DigestSource(const DigestSource &) = delete;
    DigestSource &operator=(const DigestSource &) = delete;
    ~DigestSource();

    bool wrap(pgp_source_t &inner, Digest &digest);
    pgp_source_t &
    get() noexcept
    {
        return src_;
    }
    /** Transfer ownership of the wrapper source handle to the caller. */
    pgp_source_t take();
    void         close();

  private:
    pgp_source_t src_{};
    bool         active_{false};
};

/** Borrowed destination wrapper which hashes every byte written through it.
 *
 *  Writes are forwarded to the wrapped destination with dst_write(), so the
 *  wrapped destination keeps its cache and ownership semantics. Call flush()
 *  to hash and forward any bytes still buffered in the wrapper. */
class DigestDest {
  public:
    DigestDest() = default;
    DigestDest(const DigestDest &) = delete;
    DigestDest &operator=(const DigestDest &) = delete;
    ~DigestDest();

    bool wrap(pgp_dest_t &inner, Digest &digest);
    pgp_dest_t &
    get() noexcept
    {
        return dst_;
    }
    rnp_result_t flush();
    void         close();

  private:
    pgp_dest_t dst_{};
    bool       active_{false};
};

} // namespace rnp

#endif
